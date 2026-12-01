//! 更新包内符号链接的边界规则。
//!
//! Windows 更新包不允许出现符号链接/reparse point；POSIX 上只保留目标为
//! 相对路径且不逃逸更新根目录的链接（macOS `.app` framework 的
//! `Versions/Current` 等结构需要这种链接）。与 C++ relayup 的 `fs_links.h` 对齐。

use crate::error::{Error, ErrorCode, Result};
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path};

#[cfg(unix)]
pub const PAYLOAD_SYMLINKS_ALLOWED: bool = true;
#[cfg(not(unix))]
pub const PAYLOAD_SYMLINKS_ALLOWED: bool = false;

/// 校验链接目标：必须是非空相对路径，不得包含反斜杠/盘符/绝对路径，
/// 并且相对于链接所在目录解析后不能逃逸更新根目录，也不能指向自身。
pub fn validate_link_target(link_relative: &Path, target: &Path, stage: &str) -> Result<()> {
    if target.as_os_str().is_empty() {
        return Err(invalid(stage, "符号链接目标为空"));
    }
    let text = target.to_str().ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidManifest,
            stage,
            "符号链接目标不是 UTF-8 路径",
        )
    })?;
    if text.contains('\\') {
        return Err(invalid(
            stage,
            format!("符号链接目标不允许包含反斜杠：{text}"),
        ));
    }
    if target.is_absolute()
        || target
            .components()
            .any(|part| matches!(part, Component::RootDir | Component::Prefix(_)))
    {
        return Err(invalid(
            stage,
            format!("符号链接目标必须是相对路径：{text}"),
        ));
    }

    let resolved = resolve(
        link_relative.parent().unwrap_or_else(|| Path::new("")),
        target,
        stage,
    )?;
    if resolved.is_empty() {
        return Err(invalid(stage, "符号链接目标为空"));
    }
    let link_parts = normalize(link_relative);
    if resolved == link_parts {
        return Err(invalid(stage, format!("符号链接不能指向自身：{text}")));
    }
    Ok(())
}

fn resolve(parent: &Path, target: &Path, stage: &str) -> Result<Vec<OsString>> {
    let mut parts = normalize(parent);
    for component in target.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                if parts.pop().is_none() {
                    return Err(invalid(
                        stage,
                        format!("符号链接目标逃逸更新根目录：{}", target.display()),
                    ));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(invalid(
                    stage,
                    format!("符号链接目标必须是相对路径：{}", target.display()),
                ))
            }
        }
    }
    Ok(parts)
}

fn normalize(path: &Path) -> Vec<OsString> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_os_string()),
            Component::ParentDir => {
                parts.pop();
            }
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
        }
    }
    parts
}

fn invalid(stage: &str, message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidManifest, stage, message.into())
}

fn unsupported(stage: &str, message: impl Into<String>) -> Error {
    Error::new(ErrorCode::Unsupported, stage, message.into())
}

/// 复制一个符号链接到 `destination`，保持相对目标不变。
pub fn copy_symlink(source: &Path, destination: &Path, relative: &Path, stage: &str) -> Result<()> {
    if !PAYLOAD_SYMLINKS_ALLOWED {
        return Err(unsupported(
            stage,
            format!("当前平台更新包不允许符号链接：{}", source.display()),
        ));
    }
    let target = fs::read_link(source).map_err(|error| {
        Error::new(
            ErrorCode::Internal,
            stage,
            format!("读取符号链接失败：{}: {error}", source.display()),
        )
    })?;
    make_symlink(relative, &target, destination, stage)
}

/// 校验并在 `destination` 创建指向 `target` 的符号链接。
pub fn make_symlink(
    link_relative: &Path,
    target: &Path,
    destination: &Path,
    stage: &str,
) -> Result<()> {
    if !PAYLOAD_SYMLINKS_ALLOWED {
        return Err(unsupported(
            stage,
            format!("当前平台更新包不允许符号链接：{}", destination.display()),
        ));
    }
    validate_link_target(link_relative, target, stage)?;
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    remove_existing(destination)?;
    create_link(target, destination).map_err(|error| {
        Error::new(
            ErrorCode::InvalidManifest,
            stage,
            format!(
                "创建符号链接失败：{} -> {}: {error}",
                destination.display(),
                target.display()
            ),
        )
    })
}

fn remove_existing(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
            fs::remove_dir_all(path)?;
        }
        Ok(_) => fs::remove_file(path)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[cfg(unix)]
fn create_link(target: &Path, destination: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, destination)
}

#[cfg(not(unix))]
fn create_link(_target: &Path, _destination: &Path) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "symbolic links are not supported on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_safe_relative_targets() {
        assert!(validate_link_target(
            Path::new("Frameworks/A.framework/Versions/Current"),
            Path::new("A"),
            "test"
        )
        .is_ok());
        assert!(validate_link_target(Path::new("a/link"), Path::new("../b"), "test").is_ok());
    }

    #[test]
    fn rejects_absolute_backslash_and_escaping_targets() {
        for target in ["/etc/passwd", "C:\\Windows", "a\\b", "../../escape"] {
            assert!(
                validate_link_target(Path::new("dir/link"), Path::new(target), "test").is_err(),
                "{target} should be rejected"
            );
        }
        assert!(validate_link_target(Path::new("link"), Path::new(""), "test").is_err());
        assert!(validate_link_target(Path::new("link"), Path::new("link"), "test").is_err());
    }

    #[cfg(windows)]
    #[test]
    // 断言平台常量为假本身是编译期事实，此处刻意锁定 Windows 的取值。
    #[allow(clippy::assertions_on_constants)]
    fn windows_rejects_every_symlink_with_unsupported() {
        assert!(!PAYLOAD_SYMLINKS_ALLOWED);
        let root = tempfile::tempdir().unwrap();
        let error = make_symlink(
            Path::new("dir/link"),
            Path::new("target"),
            &root.path().join("link"),
            "test",
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Unsupported);
        let error = copy_symlink(
            &root.path().join("missing"),
            &root.path().join("dst"),
            Path::new("dst"),
            "test",
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Unsupported);
    }
}
