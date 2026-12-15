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
}
