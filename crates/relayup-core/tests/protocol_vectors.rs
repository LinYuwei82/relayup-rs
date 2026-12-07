//! Byte-identical comparison against the shared C++ protocol vectors
//! (`tests/vectors/protocol_vectors.json`, mirrored from the relayup C++
//! repository). Any change to health v2 or helper v4 serialization must keep
//! these green or update the vector file in both repositories together.

use relayup_core::health::health_message;
use relayup_core::helper::{helper_reply_json, helper_request_json, HelperRequest};
use relayup_core::journal::{self, JournalState};
use relayup_core::manifest::InstallMode;
use serde_json::Value;
use std::path::Path;

fn vectors() -> Value {
    let raw = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/protocol_vectors.json"),
    )
    .expect("protocol_vectors.json must be vendored next to the tree hash vectors");
    serde_json::from_slice(&raw).expect("protocol vectors are valid JSON")
}

#[test]
fn health_messages_match_the_cpp_reference_byte_for_byte() {
    for case in vectors()["health_messages"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let message = health_message(
            case["action"].as_str().unwrap(),
            case["update_id"].as_str().unwrap(),
            case["nonce"].as_str().unwrap(),
            case["build"].as_u64().unwrap(),
            case["pid"].as_u64().unwrap(),
            case["reason"].as_str().unwrap(),
        );
        assert_eq!(message, case["expected"].as_str().unwrap(), "case {name}");
    }
}

#[test]
fn helper_replies_match_the_cpp_reference_byte_for_byte() {
    for case in vectors()["helper_replies"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let reply = helper_reply_json(
            case["ok"].as_bool().unwrap(),
            case["code"].as_str().unwrap(),
            case["message"].as_str().unwrap(),
        );
        assert_eq!(reply, case["expected"].as_str().unwrap(), "case {name}");
    }
}

#[test]
fn helper_requests_match_the_cpp_reference_byte_for_byte() {
    for case in vectors()["helper_requests"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let block = &case["journal"];
        let mut journal = journal::Journal::new(
            block["product"].as_str().unwrap(),
            block["from_version"].as_str().unwrap(),
            block["from_build"].as_u64().unwrap(),
            block["to_version"].as_str().unwrap(),
            block["to_build"].as_u64().unwrap(),
            block["artifact_sha256"].as_str().unwrap(),
            block["artifact_size"].as_u64().unwrap(),
            match block["install_mode"].as_str().unwrap() {
                "tree" => InstallMode::Tree,
                "file" => InstallMode::File,
                other => panic!("unknown install_mode {other}"),
            },
            block["manifest_raw"].as_str().unwrap().as_bytes(),
            block["manifest_signature"].as_str().unwrap(),
            block["manifest_key_id"].as_str().unwrap(),
            block["health_nonce"].as_str().unwrap(),
        );
        // The semantic block names the on-wire member payload_file, which is
        // the in-memory payload_name.
        journal.payload_name = block["payload_file"].as_str().unwrap().to_string();
        journal.preserved_paths = block["preserved_paths"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .map(|item| item.as_str().unwrap().to_string())
                    .collect()
            })
            .unwrap_or_default();
        journal.preserved_carried = block["preserved_carried"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .map(|item| item.as_str().unwrap().to_string())
                    .collect()
            })
            .unwrap_or_default();
        journal.revision = block["revision"].as_u64().unwrap();
        journal.state = match block["state"].as_str().unwrap() {
            "prepared" => JournalState::Prepared,
            other => panic!("unknown state {other}"),
        };
        assert_eq!(
            journal.update_id,
            block["update_id"].as_str().unwrap(),
            "case {name}: derived update_id must match the vector"
        );
        let request = HelperRequest {
            journal,
            payload_path: Path::new(case["payload_path"].as_str().unwrap()).to_path_buf(),
        };
        let text = helper_request_json(&request).unwrap();
        assert_eq!(text, case["expected"].as_str().unwrap(), "case {name}");
    }
}
