pub mod client;
pub mod error;
pub mod models;

pub use client::{ApiEndpoints, EpicClient};
pub use error::{ApiError, Result};
pub use models::{
    AuthSession, CatalogItem, CloudSaveEntry, CloudSaveManifestRef, CloudSavesResponse,
    ExchangeCodeResponse, GameAsset, ManifestDownloadInfo, SecretString,
};

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use chrono::Utc;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    fn test_endpoints(uri: &str) -> ApiEndpoints {
        ApiEndpoints {
            oauth_base: uri.to_string(),
            launcher_base: uri.to_string(),
            catalog_base: uri.to_string(),
            ecommerce_base: uri.to_string(),
            datastorage_base: uri.to_string(),
        }
    }

    #[tokio::test]
    async fn oauth_login_and_manifest_download_verify() {
        let server = MockServer::start().await;

        let exp = (Utc::now() + chrono::Duration::hours(2)).to_rfc3339();
        let ref_exp = (Utc::now() + chrono::Duration::days(30)).to_rfc3339();

        Mock::given(method("POST"))
            .and(path("/account/api/oauth/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "secret_access_123",
                "expires_at": exp,
                "refresh_token": "secret_refresh_456",
                "refresh_expires_at": ref_exp,
                "account_id": "acc_001",
                "displayName": "TestPlayer",
                "client_id": "cid",
                "token_type": "bearer"
            })))
            .mount(&server)
            .await;

        let manifest_body = b"hello manifest bytes";
        let manifest_sha = {
            use sha1::{Digest, Sha1};
            hex::encode(Sha1::digest(manifest_body))
        };

        Mock::given(method("GET"))
            .and(path("/launcher/api/public/assets/v2/platform/Windows/namespace/ns1/catalogItem/cat1/app/App1/label/Live"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "elements": [{
                    "hash": manifest_sha,
                    "isPreloaded": false,
                    "manifests": [
                        { "uri": format!("{}/cdn1/test.manifest", server.uri()), "queryParams": [] },
                        { "uri": format!("{}/cdn2/test.manifest", server.uri()), "queryParams": [] }
                    ]
                }]
            })))
            .mount(&server)
            .await;

        // First CDN mirror fails with 503; second succeeds -> must failover seamlessly!
        Mock::given(method("GET"))
            .and(path("/cdn1/test.manifest"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/cdn2/test.manifest"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(manifest_body.to_vec()))
            .mount(&server)
            .await;

        let mut client = EpicClient::with_endpoints(
            test_endpoints(&server.uri()),
            Duration::from_secs(5),
            "en".into(),
            "US".into(),
        )
        .unwrap();

        let session = client.login_with_auth_code("demo_code").await.unwrap();
        assert_eq!(session.account_id, "acc_001");
        assert_eq!(session.display_name, "TestPlayer");
        // Verify Debug redacts tokens!
        let dbg = format!("{session:?}");
        assert!(!dbg.contains("secret_access_123"));
        assert!(!dbg.contains("secret_refresh_456"));
        assert!(dbg.contains("[REDACTED]"));

        let info = client
            .get_manifest_download_info("ns1", "cat1", "App1", "Windows", "Live")
            .await
            .unwrap();
        assert_eq!(info.base_urls.len(), 2);

        let downloaded = client.download_manifest_bytes(&info, false).await.unwrap();
        assert_eq!(downloaded, manifest_body);
    }

    #[tokio::test]
    async fn rejects_corrupted_manifest_hash() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/bad.manifest"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"tampered".to_vec()))
            .mount(&server)
            .await;

        let client = EpicClient::with_endpoints(
            test_endpoints(&server.uri()),
            Duration::from_secs(5),
            "en".into(),
            "US".into(),
        )
        .unwrap();
        let info = ManifestDownloadInfo {
            manifest_urls: vec![format!("{}/bad.manifest", server.uri())],
            base_urls: vec![server.uri()],
            expected_sha1: "0000000000000000000000000000000000000000".into(),
            is_preloaded: false,
            secrets: Default::default(),
        };
        let err = client
            .download_manifest_bytes(&info, false)
            .await
            .unwrap_err();
        assert!(matches!(err, ApiError::ManifestHashMismatch { .. }));
    }

    #[tokio::test]
    async fn manifest_download_fails_over_on_sha1_mismatch() {
        let server = MockServer::start().await;
        let valid_body = b"authentic manifest payload";
        let valid_sha = {
            use sha1::{Digest, Sha1};
            hex::encode(Sha1::digest(valid_body))
        };

        // Mirror 1 returns 200 OK with corrupted bytes; Mirror 2 returns authentic bytes.
        Mock::given(method("GET"))
            .and(path("/mirror1/app.manifest"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"corrupted bytes".to_vec()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/mirror2/app.manifest"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(valid_body.to_vec()))
            .mount(&server)
            .await;

        let client = EpicClient::with_endpoints(
            test_endpoints(&server.uri()),
            Duration::from_secs(5),
            "en".into(),
            "US".into(),
        )
        .unwrap();
        let info = ManifestDownloadInfo {
            manifest_urls: vec![
                format!("{}/mirror1/app.manifest", server.uri()),
                format!("{}/mirror2/app.manifest", server.uri()),
            ],
            base_urls: vec![server.uri()],
            expected_sha1: valid_sha,
            is_preloaded: false,
            secrets: Default::default(),
        };

        let bytes = client.download_manifest_bytes(&info, false).await.unwrap();
        assert_eq!(bytes, valid_body);
    }

    #[tokio::test]
    async fn expired_session_auto_refreshes_via_refresh_token() {
        let server = MockServer::start().await;
        let fresh_exp = (Utc::now() + chrono::Duration::hours(2)).to_rfc3339();
        let fresh_ref_exp = (Utc::now() + chrono::Duration::days(30)).to_rfc3339();

        Mock::given(method("POST"))
            .and(path("/account/api/oauth/token"))
            .and(wiremock::matchers::body_string_contains(
                "grant_type=refresh_token",
            ))
            .and(wiremock::matchers::body_string_contains(
                "refresh_token=old_refresh_tok",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "fresh_access_tok",
                "expires_at": fresh_exp,
                "refresh_token": "fresh_refresh_tok",
                "refresh_expires_at": fresh_ref_exp,
                "account_id": "acc_001",
                "displayName": "TestPlayer",
                "client_id": "cid",
                "token_type": "bearer"
            })))
            .mount(&server)
            .await;

        let mut client = EpicClient::with_endpoints(
            test_endpoints(&server.uri()),
            Duration::from_secs(5),
            "en".into(),
            "US".into(),
        )
        .unwrap();
        client.set_session(AuthSession {
            access_token: SecretString::new("expired_access_tok"),
            expires_at: Utc::now() - chrono::Duration::minutes(10),
            refresh_token: SecretString::new("old_refresh_tok"),
            refresh_expires_at: Some(Utc::now() + chrono::Duration::days(10)),
            account_id: "acc_001".into(),
            display_name: "TestPlayer".into(),
            client_id: "cid".into(),
            token_type: "bearer".into(),
        });

        let (refreshed, updated) = client.ensure_valid_session().await.unwrap();
        assert!(updated);
        assert_eq!(refreshed.access_token.expose(), "fresh_access_tok");
        assert_eq!(refreshed.refresh_token.expose(), "fresh_refresh_tok");
    }

    #[tokio::test]
    async fn cloud_save_upload_handles_explicit_null_metadata_fields() {
        let server = MockServer::start().await;

        // Epic DataStorage returns explicit JSON nulls for hash/lastModified/readLink/size
        // on newly created cloud save upload slots.
        Mock::given(method("POST"))
            .and(path("/api/v1/access/egstore/savesync/acc_001/DemoApp/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "files": {
                    "savesync/acc_001/DemoApp/ChunksV4/01/abc.chunk": {
                        "readLink": null,
                        "writeLink": "https://upload.example/chunk?sig=1",
                        "hash": null,
                        "lastModified": null,
                        "size": null
                    },
                    "savesync/acc_001/DemoApp/manifests/2026.12.17-14.03.38.manifest": {
                        "readLink": null,
                        "writeLink": "https://upload.example/manifest?sig=2",
                        "hash": null,
                        "lastModified": null,
                        "size": 0
                    }
                }
            })))
            .mount(&server)
            .await;

        // Also test list_cloud_save_manifests when Epic returns `"lastModified": null`
        // (should recover timestamp from the manifest filename instead of 1970).
        Mock::given(method("GET"))
            .and(path(
                "/api/v1/access/egstore/savesync/acc_001/DemoApp/manifests/",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "files": {
                    "savesync/acc_001/DemoApp/manifests/2026.12.17-14.03.38.manifest": {
                        "readLink": "https://download.example/manifest",
                        "writeLink": null,
                        "hash": null,
                        "lastModified": null,
                        "size": 128
                    }
                }
            })))
            .mount(&server)
            .await;

        let mut client = EpicClient::with_endpoints(
            test_endpoints(&server.uri()),
            Duration::from_secs(5),
            "en".into(),
            "US".into(),
        )
        .unwrap();
        client.set_session(AuthSession {
            access_token: SecretString::new("valid_tok"),
            expires_at: Utc::now() + chrono::Duration::hours(2),
            refresh_token: SecretString::new("ref_tok"),
            refresh_expires_at: Some(Utc::now() + chrono::Duration::days(10)),
            account_id: "acc_001".into(),
            display_name: "TestPlayer".into(),
            client_id: "cid".into(),
            token_type: "bearer".into(),
        });

        let upload = client
            .create_cloud_save_upload(
                "DemoApp",
                &[
                    "ChunksV4/01/abc.chunk".into(),
                    "manifests/2026.12.17-14.03.38.manifest".into(),
                ],
            )
            .await
            .unwrap();
        assert_eq!(upload.files.len(), 2);
        let chunk_entry = &upload.files["savesync/acc_001/DemoApp/ChunksV4/01/abc.chunk"];
        assert_eq!(
            chunk_entry.write_link.as_deref(),
            Some("https://upload.example/chunk?sig=1")
        );
        assert!(chunk_entry.read_link.is_none());
        assert_eq!(chunk_entry.hash, "");
        assert_eq!(chunk_entry.last_modified, "");
        assert_eq!(chunk_entry.size, 0);

        let manifests = client
            .list_cloud_save_manifests(Some("DemoApp"))
            .await
            .unwrap();
        assert_eq!(manifests.len(), 1);
        assert_eq!(
            manifests[0]
                .last_modified
                .format("%Y.%m.%d-%H.%M.%S")
                .to_string(),
            "2026.12.17-14.03.38"
        );
    }

    #[tokio::test]
    async fn epic_api_models_tolerate_explicit_json_nulls() {
        // CatalogItem & CustomAttribute with explicit nulls
        let item: CatalogItem = serde_json::from_value(serde_json::json!({
            "id": "cat1",
            "title": "Null Tolerant Game",
            "description": null,
            "namespace": null,
            "developer": null,
            "categories": null,
            "customAttributes": {
                "FolderName": { "type": null, "value": "GameDir" },
                "EmptyAttr": { "type": "STRING", "value": null }
            },
            "dlcItemList": null,
            "mainGameItem": null,
            "releaseInfo": null
        }))
        .unwrap();
        assert_eq!(item.title, "Null Tolerant Game");
        assert_eq!(item.developer, "");
        assert_eq!(item.folder_name(), Some("GameDir"));
        assert_eq!(item.attr("EmptyAttr"), Some(""));

        // GameAsset with explicit nulls
        let asset: GameAsset = serde_json::from_value(serde_json::json!({
            "appName": "AppX",
            "assetId": null,
            "buildVersion": null,
            "catalogItemId": null,
            "labelName": null,
            "namespace": null,
            "metadata": null,
            "sidecarRvn": null
        }))
        .unwrap();
        assert_eq!(asset.app_name, "AppX");
        assert_eq!(asset.sidecar_rev, 0);

        // CloudSavesResponse with `"files": null`
        let empty_saves: CloudSavesResponse =
            serde_json::from_value(serde_json::json!({ "files": null })).unwrap();
        assert!(empty_saves.files.is_empty());

        // Manifest download info with null queryParams / null hash / null secret value
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/launcher/api/public/assets/v2/platform/Windows/namespace/ns/catalogItem/cat/app/AppX/label/Live"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "elements": [{
                    "hash": null,
                    "isPreloaded": null,
                    "secrets": { "k1": "v1", "k2": null },
                    "manifests": [
                        { "uri": "https://cdn.example/m.manifest", "queryParams": null }
                    ]
                }]
            })))
            .mount(&server)
            .await;

        let mut client = EpicClient::with_endpoints(
            test_endpoints(&server.uri()),
            Duration::from_secs(5),
            "en".into(),
            "US".into(),
        )
        .unwrap();
        client.set_session(AuthSession {
            access_token: SecretString::new("tok"),
            expires_at: Utc::now() + chrono::Duration::hours(1),
            refresh_token: SecretString::new("ref"),
            refresh_expires_at: None,
            account_id: "acc".into(),
            display_name: "U".into(),
            client_id: "c".into(),
            token_type: "bearer".into(),
        });

        let info = client
            .get_manifest_download_info("ns", "cat", "AppX", "Windows", "Live")
            .await
            .unwrap();
        assert_eq!(info.expected_sha1, "");
        assert_eq!(info.manifest_urls, vec!["https://cdn.example/m.manifest"]);
        assert_eq!(info.secrets.len(), 1);
        assert_eq!(info.secrets.get("K1").map(|s| s.as_str()), Some("v1"));
    }
}
