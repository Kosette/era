use std::collections::HashMap;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A string wrapper that redacts itself in `Debug` and zeroes memory on drop.
#[derive(Clone, Default, Eq, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"[REDACTED]\"")
    }
}

impl From<String> for SecretString {
    fn from(s: String) -> Self {
        Self(s)
    }
}

/// Authenticated Epic OAuth2 session payload persisted securely on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSession {
    pub access_token: SecretString,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub refresh_token: SecretString,
    #[serde(default)]
    pub refresh_expires_at: Option<DateTime<Utc>>,
    pub account_id: String,
    #[serde(default, alias = "displayName")]
    pub display_name: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub token_type: String,
}

impl AuthSession {
    /// Returns true if the access token is expired or within 5 minutes of expiring.
    pub fn access_token_needs_refresh(&self) -> bool {
        let margin = chrono::Duration::minutes(5);
        Utc::now() + margin >= self.expires_at
    }

    /// Returns true if the refresh token itself has expired.
    pub fn refresh_token_expired(&self) -> bool {
        match self.refresh_expires_at {
            Some(exp) => Utc::now() >= exp,
            None => self.refresh_token.is_empty(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExchangeCodeResponse {
    pub code: SecretString,
    #[serde(rename = "expiresInSeconds", default)]
    pub expires_in_seconds: u64,
}

/// Asset entry returned by `/launcher/api/public/assets/{platform}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameAsset {
    #[serde(rename = "appName", alias = "app_name")]
    pub app_name: String,
    #[serde(rename = "assetId", alias = "asset_id", default)]
    pub asset_id: String,
    #[serde(rename = "buildVersion", alias = "build_version", default)]
    pub build_version: String,
    #[serde(rename = "catalogItemId", alias = "catalog_item_id", default)]
    pub catalog_item_id: String,
    #[serde(rename = "labelName", alias = "label_name", default)]
    pub label_name: String,
    #[serde(default)]
    pub namespace: String,
    #[serde(default)]
    pub metadata: serde_json::Value,
    #[serde(rename = "sidecarRvn", alias = "sidecar_rev", default)]
    pub sidecar_rev: u64,
}

/// Catalog item metadata returned by `/catalog/api/shared/namespace/{ns}/bulk/items`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogItem {
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub namespace: String,
    #[serde(default)]
    pub developer: String,
    #[serde(default)]
    pub categories: Vec<CategoryEntry>,
    #[serde(rename = "customAttributes", default)]
    pub custom_attributes: HashMap<String, CustomAttribute>,
    #[serde(rename = "dlcItemList", default)]
    pub dlc_item_list: Vec<serde_json::Value>,
    #[serde(rename = "mainGameItem", default)]
    pub main_game_item: Option<serde_json::Value>,
    #[serde(rename = "releaseInfo", default)]
    pub release_info: Vec<serde_json::Value>,
}

impl CatalogItem {
    pub fn attr(&self, key: &str) -> Option<&str> {
        self.custom_attributes.get(key).map(|a| a.value.as_str())
    }

    pub fn is_dlc(&self) -> bool {
        self.main_game_item.is_some()
    }

    pub fn can_run_offline(&self) -> bool {
        self.attr("CanRunOffline")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(true)
    }

    pub fn requires_ownership_token(&self) -> bool {
        self.attr("OwnershipToken")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    }

    pub fn folder_name(&self) -> Option<&str> {
        self.attr("FolderName")
    }

    pub fn additional_command_line(&self) -> Option<&str> {
        self.attr("AdditionalCommandLine")
    }

    pub fn cloud_save_folder(&self, platform: &str) -> Option<&str> {
        if platform.eq_ignore_ascii_case("Mac") {
            self.attr("CloudSaveFolder_MAC")
                .or_else(|| self.attr("CloudSaveFolder"))
        } else {
            self.attr("CloudSaveFolder")
        }
    }

    pub fn cloud_include_list(&self) -> Vec<String> {
        self.attr("CloudIncludeList")
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn cloud_exclude_list(&self) -> Vec<String> {
        self.attr("CloudExcludeList")
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn third_party_store(&self) -> Option<&str> {
        self.attr("ThirdPartyManagedApp")
            .or_else(|| self.attr("ThirdPartyManagedProvider"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryEntry {
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomAttribute {
    #[serde(rename = "type", default)]
    pub attr_type: String,
    #[serde(default)]
    pub value: String,
}

/// Parsed response from Epic's Asset Manifest v2 endpoint.
#[derive(Clone)]
pub struct ManifestDownloadInfo {
    pub manifest_urls: Vec<String>,
    pub base_urls: Vec<String>,
    pub expected_sha1: String,
    pub is_preloaded: bool,
    pub secrets: HashMap<String, Zeroizing<String>>,
}

impl fmt::Debug for ManifestDownloadInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManifestDownloadInfo")
            .field("manifest_urls_count", &self.manifest_urls.len())
            .field("base_urls", &self.base_urls)
            .field("expected_sha1", &self.expected_sha1)
            .field("is_preloaded", &self.is_preloaded)
            .field("secrets_count", &self.secrets.len())
            .finish()
    }
}

/// Cloud save file entry returned by Epic's DataStorage service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudSaveEntry {
    #[serde(rename = "readLink", default)]
    pub read_link: Option<String>,
    #[serde(rename = "writeLink", default)]
    pub write_link: Option<String>,
    #[serde(default)]
    pub hash: String,
    #[serde(rename = "lastModified", default)]
    pub last_modified: String,
    #[serde(default)]
    pub size: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CloudSavesResponse {
    #[serde(default)]
    pub files: HashMap<String, CloudSaveEntry>,
}

/// High-level cloud save manifest summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudSaveManifestRef {
    pub app_name: String,
    pub remote_path: String,
    pub manifest_name: String,
    pub last_modified: DateTime<Utc>,
    pub read_link: Option<String>,
}
