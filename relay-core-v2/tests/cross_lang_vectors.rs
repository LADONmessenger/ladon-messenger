//! The Swift client pins the cross-language vectors in
//! `LadonApp/Crypto/V2/LadonV2CrossLangVectors.swift` (`LadonV2RustVectors`).
//! This test runs the emitter and fails when its output and those constants
//! disagree — in either direction — so a wire change on one side alone turns
//! `cargo test` red instead of passing silently (audit B08-01/F9-02).

use std::collections::BTreeMap;
use std::process::Command;

const SWIFT_VECTORS: &str =
    include_str!("../../LadonApp/Crypto/V2/LadonV2CrossLangVectors.swift");

/// Swift names whose snake_case differs from the emitter's key.
const ALIASES: &[(&str, &str)] = &[
    ("exitIdFromPk77", "exit_id_from_pk_77"),
    ("bundleSigningBlake3", "bundle_signing_input_blake3"),
    ("sealedKReq", "sealed_k_req"),
    ("sealedKResp", "sealed_k_resp"),
];

/// `"key": value` pairs of the emitter's flat JSON object.
fn emitter_output() -> BTreeMap<String, String> {
    let out = Command::new(env!("CARGO_BIN_EXE_emit_test_vectors"))
        .output()
        .expect("emit_test_vectors runs");
    assert!(out.status.success(), "emit_test_vectors failed");
    let text = String::from_utf8(out.stdout).expect("utf-8");
    text.lines()
        .filter_map(|l| {
            let l = l.trim().trim_end_matches(',');
            let (k, v) = l.split_once(':')?;
            Some((k.trim().trim_matches('"').to_string(), v.trim().trim_matches('"').to_string()))
        })
        .collect()
}

/// `static let name = "hex"` / `= 123` inside `enum LadonV2RustVectors`.
fn swift_constants() -> BTreeMap<String, String> {
    let start = SWIFT_VECTORS.find("enum LadonV2RustVectors").expect("LadonV2RustVectors");
    let body = &SWIFT_VECTORS[start..];
    let body = &body[..body.find("\n}\n").expect("end of enum")];
    body.lines()
        .filter_map(|l| {
            let rest = l.trim().strip_prefix("static let ")?;
            let (name, value) = rest.split_once('=')?;
            let name = name.split(':').next()?.trim().to_string();
            Some((name, value.trim().trim_matches('"').to_string()))
        })
        .collect()
}

fn snake(name: &str) -> String {
    if let Some((_, key)) = ALIASES.iter().find(|(n, _)| *n == name) {
        return key.to_string();
    }
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_uppercase() {
            out.push('_');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn swift_constants_match_the_emitter() {
    let rust = emitter_output();
    let swift = swift_constants();
    assert!(swift.len() >= 20, "too few Swift constants parsed: {}", swift.len());

    for (name, value) in &swift {
        let key = snake(name);
        let emitted = rust.get(&key).unwrap_or_else(|| panic!("Swift {name}: emitter has no {key}"));
        assert_eq!(emitted, value, "Swift {name} != emitter {key}");
    }
    let pinned: Vec<String> = swift.keys().map(|n| snake(n)).collect();
    for key in rust.keys().filter(|k| k.as_str() != "format_version") {
        assert!(pinned.contains(key), "emitter {key} is not pinned in LadonV2RustVectors");
    }
}
