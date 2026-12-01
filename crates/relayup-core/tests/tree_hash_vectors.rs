use base64::Engine;
use relayup_core::error::ErrorCode;
use relayup_core::hash::sha256_tree;
use serde::Deserialize;
use std::ffi::OsString;
use std::fs;
use std::path::Path;

const VECTORS: &str = include_str!("vectors/tree_hash_vectors.json");

#[derive(Deserialize)]
struct Document {
    schema: u32,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    platforms: Vec<String>,
    #[serde(default)]
    requires_case_sensitive_fs: bool,
    entries: Vec<Entry>,
    expected: Expected,
}

#[derive(Deserialize)]
struct Entry {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    path_b64: Option<String>,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    content_b64: Option<String>,
    #[serde(default)]
    target: Option<String>,
}

#[derive(Deserialize)]
struct Expected {
    #[serde(default)]
    cpp: Option<String>,
    #[serde(default)]
    rust: Option<String>,
    #[serde(default)]
    rust_error: Option<String>,
}

fn current_platforms() -> Vec<&'static str> {
    let mut platforms = Vec::new();
    if cfg!(unix) {
        platforms.push("unix");
    }
    if cfg!(target_os = "linux") {
        platforms.push("linux");
    }
    if cfg!(target_os = "macos") {
        platforms.push("macos");
    }
    if cfg!(windows) {
        platforms.push("windows");
    }
    platforms
}

fn decode(value: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .expect("invalid base64 in vector")
}

fn entry_path(entry: &Entry) -> OsString {
    if let Some(path) = &entry.path {
        return OsString::from(path);
    }
    let bytes = decode(entry.path_b64.as_deref().expect("missing path/path_b64"));
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(bytes)
    }
    #[cfg(not(unix))]
    {
        let _ = bytes;
        panic!("path_b64 is only supported on unix in this test");
    }
}

fn materialize(root: &Path, entries: &[Entry]) {
    for entry in entries {
        let full = root.join(entry_path(entry));
        match entry.kind.as_str() {
            "dir" => fs::create_dir_all(&full).expect("create dir"),
            "file" => {
                fs::create_dir_all(full.parent().unwrap()).expect("create parent");
                fs::write(&full, decode(entry.content_b64.as_deref().expect("file content")))
                    .expect("write file");
            }
            "symlink" => {
                fs::create_dir_all(full.parent().unwrap()).expect("create parent");
                #[cfg(unix)]
                std::os::unix::fs::symlink(
                    entry.target.as_deref().expect("symlink target"),
                    &full,
                )
                .expect("create symlink");
                #[cfg(not(unix))]
                panic!("symlink vectors must be limited to unix");
            }
            other => panic!("unknown entry type {other}"),
        }
    }
}

fn count_entries(root: &Path) -> usize {
    let mut count = 0;
    for entry in fs::read_dir(root).expect("read tree") {
        let entry = entry.expect("read entry");
        count += 1;
        if entry.file_type().expect("file type").is_dir() {
            count += count_entries(&entry.path());
        }
    }
    count
}

#[test]
fn tree_hash_vectors_match_rust_convention() {
    let document: Document = serde_json::from_str(VECTORS).expect("parse vectors");
    assert_eq!(document.schema, 1, "vector schema must be 1");

    let current = current_platforms();
    let mut ran = 0;
    for vector in &document.vectors {
        if !vector.platforms.is_empty()
            && !vector
                .platforms
                .iter()
                .any(|platform| current.contains(&platform.as_str()))
        {
            continue;
        }
        // 同时校验 C++ 期望值存在，保证文件仍可被 C++ 侧直接消费。
        assert!(
            vector.expected.cpp.is_some(),
            "vector {} is missing expected.cpp",
            vector.name
        );

        let root = tempfile::tempdir().expect("tempdir");
        materialize(root.path(), &vector.entries);
        if vector.requires_case_sensitive_fs && count_entries(root.path()) != vector.entries.len() {
            eprintln!(
                "skip {}: filesystem is case-insensitive ({})",
                vector.name, vector.description
            );
            continue;
        }

        let actual = sha256_tree(root.path());
        match (&vector.expected.rust, actual) {
            (Some(expected), Ok(actual)) => {
                assert_eq!(&actual, expected, "vector {} hash mismatch", vector.name);
            }
            (None, Err(error)) => {
                let expected = vector.expected.rust_error.as_deref().unwrap_or("Unsupported");
                match expected {
                    "Unsupported" => assert_eq!(
                        error.code,
                        ErrorCode::Unsupported,
                        "vector {} error mismatch",
                        vector.name
                    ),
                    other => panic!("vector {} expects unsupported code {other}", vector.name),
                }
            }
            (Some(expected), Err(error)) => {
                panic!(
                    "vector {} expected {expected}, got error {:?}: {}",
                    vector.name, error.code, error.message
                );
            }
            (None, Ok(actual)) => {
                panic!(
                    "vector {} expected an error, got hash {actual}",
                    vector.name
                );
            }
        }
        ran += 1;
    }
    assert!(ran > 0, "no tree hash vector ran on this platform");
}

#[test]
fn every_vector_records_both_conventions() {
    let document: Document = serde_json::from_str(VECTORS).expect("parse vectors");
    for vector in &document.vectors {
        assert!(
            vector.expected.cpp.is_some(),
            "vector {} is missing expected.cpp",
            vector.name
        );
        assert!(
            vector.expected.rust.is_some() || vector.expected.rust_error.is_some(),
            "vector {} is missing expected.rust/rust_error",
            vector.name
        );
    }
}
