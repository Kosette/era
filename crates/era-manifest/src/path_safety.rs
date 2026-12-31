//! Strict path validation to prevent path traversal (`..`), absolute path writes,
//! Windows drive-letter escapes, null-byte injection, and escaping symlinks.

use std::path::{Component, Path, PathBuf};

use crate::error::{ManifestError, Result};

const MAX_PATH_COMPONENTS: usize = 128;

fn is_windows_reserved_name(segment: &str) -> bool {
    let stem = segment
        .split('.')
        .next()
        .unwrap_or(segment)
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    match upper.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" => true,
        s if s.len() == 4 && (s.starts_with("COM") || s.starts_with("LPT")) => {
            matches!(s.as_bytes()[3], b'1'..=b'9')
        }
        _ => false,
    }
}

fn validate_path_segment(raw: &str, segment: &str) -> Result<()> {
    if segment
        .bytes()
        .any(|b| matches!(b, b'<' | b'>' | b':' | b'"' | b'|' | b'?' | b'*'))
    {
        return Err(ManifestError::UnsafePath {
            path: raw.to_string(),
            reason: "path segment contains forbidden Windows character or ADS separator",
        });
    }
    if segment.ends_with('.') || segment.ends_with(' ') {
        return Err(ManifestError::UnsafePath {
            path: raw.to_string(),
            reason: "path segment ends with trailing dot or space",
        });
    }
    if is_windows_reserved_name(segment) {
        return Err(ManifestError::UnsafePath {
            path: raw.to_string(),
            reason: "Windows reserved device name is forbidden",
        });
    }
    Ok(())
}

/// Validates and normalizes a relative path coming from an untrusted manifest
/// (game manifest, delta manifest, or cloud save manifest).
///
/// Guarantees:
/// - No null bytes or ASCII control characters
/// - Always relative (no leading `/`, `\`, UNC prefix, or Windows drive `C:`)
/// - Contains no `..` traversal components
/// - No Windows ADS (`:`), reserved device names (`CON`, `NUL`, `COM1`..`9`, `LPT1`..`9`),
///   illegal filename characters (`< > : " | ? *`), or trailing dots/spaces
/// - Non-empty normalized path
pub fn validate_relative_path(raw: &str) -> Result<PathBuf> {
    if raw.is_empty() {
        return Err(ManifestError::UnsafePath {
            path: raw.to_string(),
            reason: "path is empty",
        });
    }

    if raw.bytes().any(|b| b == 0 || b < 0x20) {
        return Err(ManifestError::UnsafePath {
            path: raw.to_string(),
            reason: "path contains null byte or control characters",
        });
    }

    // Normalize Windows separators to forward slash for consistent parsing across OSes.
    let normalized = raw.replace('\\', "/");

    if normalized.starts_with('/') {
        return Err(ManifestError::UnsafePath {
            path: raw.to_string(),
            reason: "absolute paths are forbidden",
        });
    }

    // Reject Windows drive-letter prefixes (e.g., "C:/foo" or "C:foo") even on Linux.
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ManifestError::UnsafePath {
            path: raw.to_string(),
            reason: "Windows drive prefixes are forbidden",
        });
    }

    let mut out = PathBuf::new();
    let mut depth = 0usize;

    for segment in normalized.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(ManifestError::UnsafePath {
                path: raw.to_string(),
                reason: "parent directory traversal ('..') is forbidden",
            });
        }
        validate_path_segment(raw, segment)?;
        depth += 1;
        if depth > MAX_PATH_COMPONENTS {
            return Err(ManifestError::UnsafePath {
                path: raw.to_string(),
                reason: "path nesting exceeds safety limit",
            });
        }
        out.push(segment);
    }

    if out.as_os_str().is_empty() {
        return Err(ManifestError::UnsafePath {
            path: raw.to_string(),
            reason: "normalized path is empty",
        });
    }

    // Double-check via std::path::Component on host OS.
    for comp in out.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(ManifestError::UnsafePath {
                    path: raw.to_string(),
                    reason: "unexpected non-normal path component",
                });
            }
        }
    }

    Ok(out)
}

/// Validates that a symlink at `link_rel` pointing to `target` does not escape the
/// installation root directory (neither absolute nor traversing above root).
pub fn validate_symlink_target(link_rel: &Path, target: &str) -> Result<PathBuf> {
    if target.is_empty() {
        return Err(ManifestError::UnsafePath {
            path: target.to_string(),
            reason: "empty symlink target",
        });
    }
    if target.bytes().any(|b| b == 0 || b < 0x20) {
        return Err(ManifestError::UnsafePath {
            path: target.to_string(),
            reason: "symlink target contains null or control characters",
        });
    }

    let normalized = target.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(ManifestError::UnsafePath {
            path: target.to_string(),
            reason: "absolute symlink targets are forbidden",
        });
    }
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ManifestError::UnsafePath {
            path: target.to_string(),
            reason: "drive-prefixed symlink targets are forbidden",
        });
    }

    // Lexically simulate resolving `target` relative to `link_rel.parent()`.
    let mut stack: Vec<&str> = link_rel
        .parent()
        .map(|p| {
            p.components()
                .filter_map(|c| match c {
                    Component::Normal(os) => os.to_str(),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if stack.pop().is_none() {
                return Err(ManifestError::UnsafePath {
                    path: target.to_string(),
                    reason: "symlink target escapes installation root",
                });
            }
        } else {
            validate_path_segment(target, seg)?;
            stack.push(seg);
            if stack.len() > MAX_PATH_COMPONENTS {
                return Err(ManifestError::UnsafePath {
                    path: target.to_string(),
                    reason: "symlink target nesting exceeds safety limit",
                });
            }
        }
    }

    Ok(PathBuf::from(normalized))
}

/// Sanitizes an arbitrary identifier (e.g., app_name or version) for use as a single
/// safe filename component on Linux, macOS, and Windows.
pub fn sanitize_filename_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('.');
    if trimmed.is_empty() {
        "unnamed".to_string()
    } else if is_windows_reserved_name(trimmed) {
        format!("_{trimmed}")
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_normal_paths() {
        assert_eq!(
            validate_relative_path("Engine/Binaries/Win64/Game.exe").unwrap(),
            PathBuf::from("Engine/Binaries/Win64/Game.exe")
        );
        assert_eq!(
            validate_relative_path(r"Dir\Sub\file.pak").unwrap(),
            PathBuf::from("Dir/Sub/file.pak")
        );
        assert_eq!(
            validate_relative_path("./foo/./bar.txt").unwrap(),
            PathBuf::from("foo/bar.txt")
        );
    }

    #[test]
    fn rejects_traversal_and_absolute() {
        assert!(validate_relative_path("../etc/passwd").is_err());
        assert!(validate_relative_path("a/b/../../../etc/passwd").is_err());
        assert!(validate_relative_path("/etc/passwd").is_err());
        assert!(validate_relative_path(r"\Windows\System32").is_err());
        assert!(validate_relative_path("C:/Windows/win.ini").is_err());
        assert!(validate_relative_path("foo\0bar").is_err());
        assert!(validate_relative_path("").is_err());
        assert!(validate_relative_path(".").is_err());
    }

    #[test]
    fn validates_symlink_escape() {
        let link = Path::new("App.app/Contents/MacOS/bin");
        assert!(validate_symlink_target(link, "../Resources/real_bin").is_ok());
        assert!(validate_symlink_target(link, "../../../../etc/passwd").is_err());
        assert!(validate_symlink_target(link, "/usr/bin/sh").is_err());
    }

    #[test]
    fn rejects_windows_ads_reserved_names_illegal_chars_and_trailing_dots_spaces() {
        // NTFS Alternate Data Streams & embedded colons
        assert!(validate_relative_path("dir/game.exe:evil").is_err());
        assert!(validate_relative_path("file.txt:$DATA").is_err());
        // Reserved Windows DOS device names (with and without extensions)
        assert!(validate_relative_path("CON").is_err());
        assert!(validate_relative_path("sub/nul.pak").is_err());
        assert!(validate_relative_path("sub/COM1.dat").is_err());
        assert!(validate_relative_path("dir/lpt9").is_err());
        // Illegal Windows characters
        assert!(validate_relative_path("dir/bad<name>.txt").is_err());
        assert!(validate_relative_path("dir/bad*glob.txt").is_err());
        assert!(validate_relative_path("dir/bad|pipe.txt").is_err());
        assert!(validate_relative_path("dir/bad?q.txt").is_err());
        assert!(validate_relative_path("dir/bad\"quote.txt").is_err());
        // Trailing dots or spaces
        assert!(validate_relative_path("dir./file.txt").is_err());
        assert!(validate_relative_path("dir/file.txt ").is_err());
        assert!(validate_relative_path("dir/file.").is_err());
        // Symlink targets also reject Windows-unsafe segments
        let link = Path::new("dir/sub/link");
        assert!(validate_symlink_target(link, "../NUL.txt").is_err());
        assert!(validate_symlink_target(link, "../target:ads").is_err());
        assert!(validate_symlink_target(link, "../target.").is_err());
        // Filename sanitizer avoids Windows reserved names
        assert_eq!(sanitize_filename_component("CON"), "_CON");
        assert_eq!(sanitize_filename_component("nul.txt"), "_nul.txt");
        assert_eq!(sanitize_filename_component("normal_game"), "normal_game");
    }
}
