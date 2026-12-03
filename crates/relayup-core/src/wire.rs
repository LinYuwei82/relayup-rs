use serde_json::Value;

/// Byte-for-byte port of the C++ reference `json::dump` (src/mini_json.cpp):
/// object keys sorted by byte order, one member per line, `": "` separators,
/// `indent` spaces of nesting per level (0 for wire messages, 2 for journal
/// files) and a single trailing newline. Cross-implementation protocol
/// vectors pin this spelling, so any change here must be mirrored in
/// `tests/vectors/protocol_vectors.json`.
pub fn dump(value: &Value, indent: usize) -> String {
    let mut out = String::new();
    dump_value(&mut out, value, indent, 0);
    out.push('\n');
    out
}

fn write_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn dump_value(out: &mut String, value: &Value, indent: usize, depth: usize) {
    let pad = " ".repeat(indent * depth);
    let child_pad = " ".repeat(indent * (depth + 1));
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        Value::Number(number) => out.push_str(&number.to_string()),
        Value::String(text) => write_string(out, text),
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            for (index, item) in items.iter().enumerate() {
                out.push_str(&child_pad);
                dump_value(out, item, indent, depth + 1);
                if index + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&pad);
            out.push(']');
        }
        Value::Object(object) => {
            if object.is_empty() {
                out.push_str("{}");
                return;
            }
            let mut keys: Vec<&String> = object.keys().collect();
            keys.sort();
            out.push_str("{\n");
            for (index, key) in keys.iter().enumerate() {
                out.push_str(&child_pad);
                write_string(out, key);
                out.push_str(": ");
                dump_value(out, &object[*key], indent, depth + 1);
                if index + 1 < keys.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&pad);
            out.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn objects_are_sorted_with_wire_indent() {
        let text = dump(&json!({"b":1,"a":"x"}), 0);
        assert_eq!(text, "{\n\"a\": \"x\",\n\"b\": 1\n}\n");
    }

    #[test]
    fn nested_blocks_indent_per_level() {
        let text = dump(&json!({"outer":{"inner":[1,2]}}), 2);
        assert_eq!(
            text,
            "{\n  \"outer\": {\n    \"inner\": [\n      1,\n      2\n    ]\n  }\n}\n"
        );
    }

    #[test]
    fn empty_containers_stay_inline() {
        assert_eq!(
            dump(&json!({"a":{},"b":[]}), 0),
            "{\n\"a\": {},\n\"b\": []\n}\n"
        );
    }

    #[test]
    fn control_characters_use_reference_escapes() {
        let text = dump(&json!({"k": "a\u{1}\"\\\n\t\r\u{8}\u{b}\u{c}b"}), 0);
        assert!(text.contains("\\u0001"), "{text}");
        assert!(text.contains("\\\""), "{text}");
        assert!(text.contains("\\\\"), "{text}");
        assert!(text.contains("\\b"), "{text}");
        assert!(text.contains("\\u000b"), "{text}");
        assert!(text.contains("\\f"), "{text}");
    }

    #[test]
    fn integers_print_without_suffix() {
        let text = dump(&json!({"big": 18446744073709551615u64, "small": 7}), 0);
        assert!(text.contains("18446744073709551615"), "{text}");
    }
}
