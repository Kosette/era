use std::collections::HashMap;
use std::time::Duration;

use reqwest::Client;
use serde::Deserialize;
use tracing::{debug, warn};
use url::Url;
use zeroize::Zeroizing;

use crate::error::{ApiError, Result};
use crate::models::{
    AuthSession, CatalogItem, CloudSaveManifestRef, CloudSavesResponse, ExchangeCodeResponse,
    GameAsset, ManifestDownloadInfo,
};

const DEFAULT_USER_AGENT: &str =
    "UELauncher/11.0.1-14907503+++Portal+Release-Live Windows/10.0.19041.1.256.64bit";
const DEFAULT_CLIENT_ID: &str = "34a02cf8f4414e29b15921876da36f9a";
const DEFAULT_CLIENT_SECRET: &str = "daafbccc737745039dffe53d94fc76cf";

/// Hard upper bounds on HTTP response payloads to guard against memory exhaustion.
const MAX_API_JSON_BYTES: usize = 32 * 1024 * 1024;
const MAX_MANIFEST_DOWNLOAD_BYTES: usize = 256 * 1024 * 1024;
const MAX_PRESIGNED_BYTES: usize = 64 * 1024 * 1024;
const MAX_OWNERSHIP_TOKEN_BYTES: usize = 4 * 1024 * 1024;
const MAX_ERROR_BODY_CHARS: usize = 512;

#[derive(Debug, Clone)]
pub struct ApiEndpoints {
    pub oauth_base: String,
    pub launcher_base: String,
    pub catalog_base: String,
    pub ecommerce_base: String,
    pub datastorage_base: String,
}

impl Default for ApiEndpoints {
    fn default() -> Self {
        Self {
            oauth_base: "https://account-public-service-prod03.ol.epicgames.com".into(),
            launcher_base: "https://launcher-public-service-prod06.ol.epicgames.com".into(),
            catalog_base: "https://catalog-public-service-prod06.ol.epicgames.com".into(),
            ecommerce_base:
                "https://ecommerceintegration-public-service-ecomprod02.ol.epicgames.com".into(),
            datastorage_base:
                "https://datastorage-public-service-liveegs.live.use1a.on.epicgames.com".into(),
        }
    }
}

#[derive(Clone)]
pub struct EpicClient {
    http: Client,
    unauth_http: Client,
    endpoints: ApiEndpoints,
    client_id: String,
    client_secret: Zeroizing<String>,
    language_code: String,
    country_code: String,
    session: Option<AuthSession>,
}

impl EpicClient {
    pub fn new(timeout: Duration, language_code: String, country_code: String) -> Result<Self> {
        Self::with_endpoints(
            ApiEndpoints::default(),
            timeout,
            language_code,
            country_code,
        )
    }

    pub fn with_endpoints(
        endpoints: ApiEndpoints,
        timeout: Duration,
        language_code: String,
        country_code: String,
    ) -> Result<Self> {
        let http = Client::builder()
            .user_agent(DEFAULT_USER_AGENT)
            .connect_timeout(timeout)
            .timeout(timeout.max(Duration::from_secs(30)))
            .pool_max_idle_per_host(16)
            .build()?;

        let unauth_http = Client::builder()
            .user_agent(DEFAULT_USER_AGENT)
            .connect_timeout(timeout)
            .timeout(timeout.max(Duration::from_secs(60)))
            .pool_max_idle_per_host(16)
            .build()?;

        Ok(Self {
            http,
            unauth_http,
            endpoints,
            client_id: DEFAULT_CLIENT_ID.to_string(),
            client_secret: Zeroizing::new(DEFAULT_CLIENT_SECRET.to_string()),
            language_code,
            country_code,
            session: None,
        })
    }

    /// Returns the URL the user should open in a browser to obtain an authorization code.
    pub fn auth_url(&self) -> String {
        let redirect = format!(
            "https://www.epicgames.com/id/api/redirect?clientId={}&responseType=code",
            self.client_id
        );
        let mut url = Url::parse("https://www.epicgames.com/id/login").expect("valid static URL");
        url.query_pairs_mut().append_pair("redirectUrl", &redirect);
        url.into()
    }

    pub fn set_session(&mut self, session: AuthSession) {
        self.session = Some(session);
    }

    pub fn session(&self) -> Option<&AuthSession> {
        self.session.as_ref()
    }

    fn bearer(&self) -> Result<&str> {
        self.session
            .as_ref()
            .map(|s| s.access_token.expose())
            .filter(|t| !t.is_empty())
            .ok_or(ApiError::NotAuthenticated)
    }

    fn account_id(&self) -> Result<&str> {
        self.session
            .as_ref()
            .map(|s| s.account_id.as_str())
            .filter(|id| !id.is_empty())
            .ok_or(ApiError::NotAuthenticated)
    }

    /// Authenticates using a browser-copied OAuth2 authorization code.
    pub async fn login_with_auth_code(&mut self, code: &str) -> Result<AuthSession> {
        self.oauth_token(&[
            ("grant_type", "authorization_code"),
            ("code", code.trim()),
            ("token_type", "eg1"),
        ])
        .await
    }

    /// Authenticates using an Epic exchange token.
    pub async fn login_with_exchange_token(&mut self, token: &str) -> Result<AuthSession> {
        self.oauth_token(&[
            ("grant_type", "exchange_code"),
            ("exchange_code", token.trim()),
            ("token_type", "eg1"),
        ])
        .await
    }

    /// Refreshes an expired access token using the stored refresh token.
    pub async fn login_with_refresh_token(&mut self, refresh_token: &str) -> Result<AuthSession> {
        self.oauth_token(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("token_type", "eg1"),
        ])
        .await
    }

    async fn oauth_token(&mut self, form: &[(&str, &str)]) -> Result<AuthSession> {
        let url = build_url(
            &self.endpoints.oauth_base,
            &["account", "api", "oauth", "token"],
        )?;
        let resp = self
            .http
            .post(url)
            .basic_auth(&self.client_id, Some(self.client_secret.as_str()))
            .form(form)
            .send()
            .await?;

        let status = resp.status();
        let text = read_text_bounded(resp, MAX_API_JSON_BYTES).await?;

        if status.is_server_error() {
            return Err(ApiError::HttpStatus {
                status: status.as_u16(),
                body: truncate_error_body(&text),
            });
        }

        if let Ok(err_val) = serde_json::from_str::<EpicErrorBody>(&text)
            && let Some(code) = err_val.error_code
        {
            let message = err_val.error_message.unwrap_or_default();
            if code == "errors.com.epicgames.oauth.corrective_action_required" {
                return Err(ApiError::CorrectiveAction {
                    action: err_val.corrective_action.unwrap_or_default(),
                    url: err_val.continuation_url.unwrap_or_default(),
                    message,
                });
            }
            return Err(ApiError::AuthError { code, message });
        }

        if !status.is_success() {
            return Err(ApiError::HttpStatus {
                status: status.as_u16(),
                body: truncate_error_body(&text),
            });
        }

        let session: AuthSession = serde_json::from_str(&text)?;
        self.session = Some(session.clone());
        Ok(session)
    }

    /// Verifies that the currently loaded access token is still valid.
    pub async fn verify_session(&mut self) -> Result<AuthSession> {
        let token = self.bearer()?.to_string();
        let url = build_url(
            &self.endpoints.oauth_base,
            &["account", "api", "oauth", "verify"],
        )?;
        let resp = self.http.get(url).bearer_auth(&token).send().await?;

        let status = resp.status();
        let text = read_text_bounded(resp, MAX_API_JSON_BYTES).await?;

        if status.is_server_error() {
            return Err(ApiError::HttpStatus {
                status: status.as_u16(),
                body: truncate_error_body(&text),
            });
        }

        if let Ok(err_val) = serde_json::from_str::<EpicErrorBody>(&text)
            && let Some(code) = err_val.error_code
        {
            return Err(ApiError::AuthError {
                code,
                message: err_val.error_message.unwrap_or_default(),
            });
        }

        if !status.is_success() {
            return Err(ApiError::HttpStatus {
                status: status.as_u16(),
                body: truncate_error_body(&text),
            });
        }

        #[derive(Deserialize)]
        struct VerifyResp {
            #[serde(default)]
            expires_at: Option<chrono::DateTime<chrono::Utc>>,
            #[serde(default, alias = "displayName")]
            display_name: Option<String>,
            #[serde(default)]
            account_id: Option<String>,
        }

        let verified: VerifyResp = serde_json::from_str(&text)?;
        let session = self.session.as_mut().ok_or(ApiError::NotAuthenticated)?;
        if let Some(exp) = verified.expires_at {
            session.expires_at = exp;
        }
        if let Some(name) = verified.display_name {
            session.display_name = name;
        }
        if let Some(acc) = verified.account_id {
            session.account_id = acc;
        }
        Ok(session.clone())
    }

    /// Ensures the active session is valid, automatically refreshing via `refresh_token` if needed.
    /// Returns `(session, was_updated)` so the caller can persist the refreshed session.
    pub async fn ensure_valid_session(&mut self) -> Result<(AuthSession, bool)> {
        let current = self.session.clone().ok_or(ApiError::NotAuthenticated)?;
        if !current.access_token_needs_refresh() {
            match self.verify_session().await {
                Ok(s) => return Ok((s, false)),
                Err(ApiError::AuthError { .. }) => {
                    debug!("Access token rejected by verify endpoint; attempting refresh");
                }
                Err(e) => return Err(e),
            }
        }
        if current.refresh_token_expired() {
            return Err(ApiError::AuthError {
                code: "refresh_token_expired".into(),
                message: "Refresh token has expired; please run `era auth` again.".into(),
            });
        }
        let refreshed = self
            .login_with_refresh_token(current.refresh_token.expose())
            .await?;
        Ok((refreshed, true))
    }

    /// Best-effort server-side session revocation on logout.
    pub async fn invalidate_session(&self) -> Result<()> {
        let token = self.bearer()?;
        let url = build_url(
            &self.endpoints.oauth_base,
            &["account", "api", "oauth", "sessions", "kill", token],
        )?;
        let _ = self.http.delete(url).bearer_auth(token).send().await;
        Ok(())
    }

    /// Requests a short-lived one-time game launch exchange code.
    pub async fn get_game_exchange_code(&self) -> Result<ExchangeCodeResponse> {
        let token = self.bearer()?;
        let url = build_url(
            &self.endpoints.oauth_base,
            &["account", "api", "oauth", "exchange"],
        )?;
        let resp = self.http.get(url).bearer_auth(token).send().await?;
        check_json(resp).await
    }

    /// Fetches the binary Ownership Token (`.ovt`) required by DRM-protected titles.
    pub async fn get_ownership_token(
        &self,
        namespace: &str,
        catalog_item_id: &str,
    ) -> Result<Vec<u8>> {
        let token = self.bearer()?;
        let user_id = self.account_id()?;
        let url = build_url(
            &self.endpoints.ecommerce_base,
            &[
                "ecommerceintegration",
                "api",
                "public",
                "platforms",
                "EPIC",
                "identities",
                user_id,
                "ownershipToken",
            ],
        )?;
        let pair = format!("{namespace}:{catalog_item_id}");
        let resp = self
            .http
            .post(url)
            .bearer_auth(token)
            .form(&[("nsCatalogItemId", pair.as_str())])
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = read_text_bounded(resp, 64 * 1024).await.unwrap_or_default();
            return Err(ApiError::HttpStatus {
                status: status.as_u16(),
                body: truncate_error_body(&body),
            });
        }
        read_bytes_bounded(resp, MAX_OWNERSHIP_TOKEN_BYTES).await
    }

    /// Lists all owned installable game assets for the given platform (`Windows` or `Mac`).
    pub async fn get_game_assets(&self, platform: &str, label: &str) -> Result<Vec<GameAsset>> {
        let token = self.bearer()?;
        let url = build_url(
            &self.endpoints.launcher_base,
            &["launcher", "api", "public", "assets", platform],
        )?;
        let resp = self
            .http
            .get(url)
            .bearer_auth(token)
            .query(&[("label", label)])
            .send()
            .await?;
        check_json(resp).await
    }

    /// Batch-fetches catalog metadata for multiple item IDs within a single namespace.
    /// Chunks requests into groups of 50 to respect Epic's query string limits while
    /// dramatically reducing round-trips compared to per-item fetches.
    pub async fn get_catalog_items_bulk(
        &self,
        namespace: &str,
        catalog_item_ids: &[String],
    ) -> Result<HashMap<String, CatalogItem>> {
        let token = self.bearer()?;
        let url = build_url(
            &self.endpoints.catalog_base,
            &[
                "catalog",
                "api",
                "shared",
                "namespace",
                namespace,
                "bulk",
                "items",
            ],
        )?;
        let mut results = HashMap::new();

        for chunk in catalog_item_ids.chunks(50) {
            let mut query: Vec<(&str, &str)> = Vec::with_capacity(chunk.len() + 4);
            for id in chunk {
                query.push(("id", id.as_str()));
            }
            query.push(("includeDLCDetails", "true"));
            query.push(("includeMainGameDetails", "true"));
            query.push(("country", &self.country_code));
            query.push(("locale", &self.language_code));

            let resp = self
                .http
                .get(url.clone())
                .bearer_auth(token)
                .query(&query)
                .send()
                .await?;
            let batch: HashMap<String, CatalogItem> = check_json(resp).await?;
            results.extend(batch);
        }

        Ok(results)
    }

    /// Queries Epic's v2 Asset Manifest endpoint for CDN URLs, expected SHA-1, and v22+ secrets.
    pub async fn get_manifest_download_info(
        &self,
        namespace: &str,
        catalog_item_id: &str,
        app_name: &str,
        platform: &str,
        label: &str,
    ) -> Result<ManifestDownloadInfo> {
        let token = self.bearer()?;
        let url = build_url(
            &self.endpoints.launcher_base,
            &[
                "launcher",
                "api",
                "public",
                "assets",
                "v2",
                "platform",
                platform,
                "namespace",
                namespace,
                "catalogItem",
                catalog_item_id,
                "app",
                app_name,
                "label",
                label,
            ],
        )?;
        let resp = self.http.get(url).bearer_auth(token).send().await?;

        #[derive(Deserialize)]
        struct QueryParam {
            #[serde(default, deserialize_with = "crate::models::deserialize_null_default")]
            name: String,
            #[serde(default, deserialize_with = "crate::models::deserialize_null_default")]
            value: String,
        }
        #[derive(Deserialize)]
        struct ManifestEntry {
            #[serde(default, deserialize_with = "crate::models::deserialize_null_default")]
            uri: String,
            #[serde(
                rename = "queryParams",
                default,
                deserialize_with = "crate::models::deserialize_null_default"
            )]
            query_params: Vec<QueryParam>,
        }
        #[derive(Deserialize)]
        struct Element {
            #[serde(default, deserialize_with = "crate::models::deserialize_null_default")]
            hash: String,
            #[serde(rename = "isPreloaded", default)]
            is_preloaded: Option<bool>,
            #[serde(default)]
            secrets: Option<HashMap<String, Option<String>>>,
            #[serde(default, deserialize_with = "crate::models::deserialize_null_default")]
            manifests: Vec<ManifestEntry>,
        }
        #[derive(Deserialize)]
        struct ManifestApiResp {
            #[serde(default, deserialize_with = "crate::models::deserialize_null_default")]
            elements: Vec<Element>,
        }

        let body: ManifestApiResp = check_json(resp).await?;
        let elem = body
            .elements
            .into_iter()
            .next()
            .ok_or(ApiError::NoManifestUrls)?;

        let mut base_urls = Vec::new();
        let mut manifest_urls = Vec::new();
        for m in elem.manifests {
            if m.uri.is_empty() {
                continue;
            }
            let uri_no_query = m.uri.split('?').next().unwrap_or(&m.uri);
            if let Some((base, _)) = uri_no_query.rsplit_once('/') {
                let b = base.to_string();
                if !base_urls.contains(&b) {
                    base_urls.push(b);
                }
            }
            if m.query_params.is_empty() {
                manifest_urls.push(m.uri);
            } else {
                let qp: Vec<String> = m
                    .query_params
                    .into_iter()
                    .filter(|p| !p.name.is_empty())
                    .map(|p| format!("{}={}", p.name, p.value))
                    .collect();
                if qp.is_empty() {
                    manifest_urls.push(m.uri);
                } else {
                    let sep = if m.uri.contains('?') { '&' } else { '?' };
                    manifest_urls.push(format!("{}{}{}", m.uri, sep, qp.join("&")));
                }
            }
        }

        if manifest_urls.is_empty() {
            return Err(ApiError::NoManifestUrls);
        }

        let secrets = elem
            .secrets
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(k, v)| v.map(|val| (k.to_uppercase(), Zeroizing::new(val))))
            .collect();

        Ok(ManifestDownloadInfo {
            manifest_urls,
            base_urls,
            expected_sha1: elem.hash,
            is_preloaded: elem.is_preloaded.unwrap_or(false),
            secrets,
        })
    }

    /// Downloads the raw manifest bytes from CDN mirrors with automatic failover and
    /// mandatory SHA-1 verification against `expected_sha1`.
    pub async fn download_manifest_bytes(
        &self,
        info: &ManifestDownloadInfo,
        disable_https: bool,
    ) -> Result<Vec<u8>> {
        let mut last_err = String::from("no mirrors available");
        let mut last_mismatch: Option<(String, String)> = None;

        for raw_url in &info.manifest_urls {
            let url = if disable_https {
                raw_url.replacen("https://", "http://", 1)
            } else {
                raw_url.clone()
            };
            debug!(%url, "Downloading manifest from CDN");
            match self.unauth_http.get(&url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    let bytes = match read_bytes_bounded(resp, MAX_MANIFEST_DOWNLOAD_BYTES).await {
                        Ok(b) => b,
                        Err(e) => {
                            last_err = e.to_string();
                            warn!(error = %e, "CDN manifest body read failed; trying next mirror");
                            continue;
                        }
                    };
                    if !info.expected_sha1.is_empty() {
                        let actual = sha1_hex(&bytes);
                        if !actual.eq_ignore_ascii_case(&info.expected_sha1) {
                            warn!(
                                %url,
                                expected = %info.expected_sha1,
                                %actual,
                                "Manifest SHA-1 mismatch from CDN mirror; trying next mirror"
                            );
                            last_err = format!(
                                "SHA-1 mismatch from {url} (expected {}, got {actual})",
                                info.expected_sha1
                            );
                            last_mismatch = Some((info.expected_sha1.clone(), actual));
                            continue;
                        }
                    }
                    return Ok(bytes);
                }
                Ok(resp) => {
                    last_err = format!("HTTP {} from {}", resp.status(), url);
                    warn!("{last_err}; trying next CDN mirror");
                }
                Err(e) => {
                    last_err = format!("{e}");
                    warn!(error = %e, "CDN manifest download failed; trying next mirror");
                }
            }
        }
        if let Some((expected, actual)) = last_mismatch {
            return Err(ApiError::ManifestHashMismatch { expected, actual });
        }
        Err(ApiError::AllMirrorsFailed {
            last_error: last_err,
        })
    }

    /// Attempts to fetch an Epic optimized delta manifest between two build IDs.
    /// Returns `Ok(None)` if the CDN does not publish a delta for this transition (HTTP 404).
    pub async fn download_delta_manifest(
        &self,
        base_urls: &[String],
        old_build_id: &str,
        new_build_id: &str,
        disable_https: bool,
    ) -> Result<Option<Vec<u8>>> {
        if old_build_id.is_empty() || new_build_id.is_empty() || old_build_id == new_build_id {
            return Ok(None);
        }
        let delta_file = format!("{old_build_id}.delta");
        for raw_base in base_urls {
            let base = if disable_https {
                raw_base.replacen("https://", "http://", 1)
            } else {
                raw_base.clone()
            };
            let Ok(url) = build_url(&base, &["Deltas", new_build_id, &delta_file]) else {
                continue;
            };
            match self.unauth_http.get(url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    return Ok(Some(
                        read_bytes_bounded(resp, MAX_MANIFEST_DOWNLOAD_BYTES).await?,
                    ));
                }
                Ok(resp) if resp.status().as_u16() == 404 => return Ok(None),
                Ok(_) | Err(_) => continue,
            }
        }
        Ok(None)
    }

    /// Lists cloud save files (or only manifests if `manifests_only` is true).
    pub async fn get_cloud_saves(
        &self,
        app_name: Option<&str>,
        manifests_only: bool,
    ) -> Result<CloudSavesResponse> {
        let token = self.bearer()?;
        let user_id = self.account_id()?;
        let mut segments = vec!["api", "v1", "access", "egstore", "savesync", user_id];
        if let Some(app) = app_name.filter(|s| !s.is_empty()) {
            segments.push(app);
            if manifests_only {
                segments.push("manifests");
            }
        }
        segments.push("");
        let url = build_url(&self.endpoints.datastorage_base, &segments)?;
        let resp = self.http.get(url).bearer_auth(token).send().await?;
        check_json(resp).await
    }

    /// Parses cloud save manifests list into structured references sorted newest-first.
    pub async fn list_cloud_save_manifests(
        &self,
        app_name: Option<&str>,
    ) -> Result<Vec<CloudSaveManifestRef>> {
        let resp = self.get_cloud_saves(app_name, app_name.is_some()).await?;
        let mut out = Vec::new();
        for (remote_path, entry) in resp.files {
            if !remote_path.ends_with(".manifest") {
                continue;
            }
            let parts: Vec<&str> = remote_path.split('/').collect();
            if parts.len() < 5 {
                continue;
            }
            let manifest_name = parts[4].to_string();
            let last_modified = chrono::DateTime::parse_from_rfc3339(&entry.last_modified)
                .map(|dt| dt.with_timezone(&chrono::Utc))
                .ok()
                .or_else(|| {
                    let stem = manifest_name.strip_suffix(".manifest")?;
                    let naive =
                        chrono::NaiveDateTime::parse_from_str(stem, "%Y.%m.%d-%H.%M.%S").ok()?;
                    Some(chrono::DateTime::from_naive_utc_and_offset(
                        naive,
                        chrono::Utc,
                    ))
                })
                .unwrap_or_else(|| {
                    warn!(
                        path = %remote_path,
                        raw = %entry.last_modified,
                        "Failed to parse cloud save lastModified timestamp; falling back to UNIX epoch"
                    );
                    chrono::DateTime::UNIX_EPOCH
                });
            let app_name = parts[2].to_string();
            out.push(CloudSaveManifestRef {
                app_name,
                remote_path,
                manifest_name,
                last_modified,
                read_link: entry.read_link,
            });
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.last_modified));
        Ok(out)
    }

    /// Requests pre-signed write URLs for uploading cloud save chunks & manifest.
    pub async fn create_cloud_save_upload(
        &self,
        app_name: &str,
        filenames: &[String],
    ) -> Result<CloudSavesResponse> {
        let token = self.bearer()?;
        let user_id = self.account_id()?;
        let url = build_url(
            &self.endpoints.datastorage_base,
            &[
                "api", "v1", "access", "egstore", "savesync", user_id, app_name, "",
            ],
        )?;
        let resp = self
            .http
            .post(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "files": filenames }))
            .send()
            .await?;
        check_json(resp).await
    }

    /// Downloads raw bytes from an unauthenticated pre-signed URL (e.g., cloud save chunk).
    pub async fn download_presigned(&self, url: &str) -> Result<Vec<u8>> {
        let resp = self.unauth_http.get(url).send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = read_text_bounded(resp, 64 * 1024).await.unwrap_or_default();
            return Err(ApiError::HttpStatus {
                status: status.as_u16(),
                body: truncate_error_body(&body),
            });
        }
        read_bytes_bounded(resp, MAX_PRESIGNED_BYTES).await
    }

    /// Uploads raw bytes to an unauthenticated pre-signed PUT URL (cloud saves).
    pub async fn upload_presigned(&self, url: &str, data: Vec<u8>) -> Result<()> {
        let resp = self.unauth_http.put(url).body(data).send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = read_text_bounded(resp, 64 * 1024).await.unwrap_or_default();
            return Err(ApiError::HttpStatus {
                status: status.as_u16(),
                body: truncate_error_body(&body),
            });
        }
        Ok(())
    }

    pub async fn delete_cloud_save_file(&self, remote_path: &str) -> Result<()> {
        let token = self.bearer()?;
        let mut segments = vec!["api", "v1", "data", "egstore"];
        for seg in remote_path.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return Err(ApiError::InvalidUrl(format!(
                    "parent traversal rejected in remote path: {remote_path}"
                )));
            }
            segments.push(seg);
        }
        let url = build_url(&self.endpoints.datastorage_base, &segments)?;
        let resp = self.http.delete(url).bearer_auth(token).send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = read_text_bounded(resp, 64 * 1024).await.unwrap_or_default();
            return Err(ApiError::HttpStatus {
                status: status.as_u16(),
                body: truncate_error_body(&body),
            });
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct EpicErrorBody {
    #[serde(rename = "errorCode")]
    error_code: Option<String>,
    #[serde(rename = "errorMessage")]
    error_message: Option<String>,
    #[serde(rename = "correctiveAction")]
    corrective_action: Option<String>,
    #[serde(rename = "continuationUrl")]
    continuation_url: Option<String>,
}

fn build_url(base: &str, segments: &[&str]) -> Result<Url> {
    let mut url = Url::parse(base).map_err(|e| ApiError::InvalidUrl(format!("{base}: {e}")))?;
    {
        let mut path_segments = url
            .path_segments_mut()
            .map_err(|_| ApiError::InvalidUrl(format!("base URL cannot be a base: {base}")))?;
        path_segments.pop_if_empty();
        for seg in segments {
            path_segments.push(seg);
        }
    }
    Ok(url)
}

async fn read_bytes_bounded(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(ApiError::ResponseTooLarge { limit: max_bytes });
    }
    let initial_cap = resp
        .content_length()
        .map(|n| (n as usize).min(max_bytes).min(1024 * 1024))
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ApiError::ResponseTooLarge { limit: max_bytes });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn read_text_bounded(resp: reqwest::Response, max_bytes: usize) -> Result<String> {
    let bytes = read_bytes_bounded(resp, max_bytes).await?;
    Ok(String::from_utf8(bytes)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

fn truncate_error_body(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.chars().count() <= MAX_ERROR_BODY_CHARS {
        return trimmed.to_string();
    }
    let prefix: String = trimmed.chars().take(MAX_ERROR_BODY_CHARS).collect();
    format!("{prefix}… (truncated)")
}

async fn check_json<T: for<'de> Deserialize<'de>>(resp: reqwest::Response) -> Result<T> {
    let status = resp.status();
    let text = read_text_bounded(resp, MAX_API_JSON_BYTES).await?;
    if !status.is_success() {
        return Err(ApiError::HttpStatus {
            status: status.as_u16(),
            body: truncate_error_body(&text),
        });
    }
    Ok(serde_json::from_str(&text)?)
}

fn sha1_hex(data: &[u8]) -> String {
    use sha1::{Digest, Sha1};
    hex::encode(Sha1::digest(data))
}
