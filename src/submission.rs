//! The registry's write preflight (`validateWritePreflight` in
//! `internal/validators/validators.go`): local checks every publish runs before
//! any registry, malware or DNS lookup. Ported from
//! `internal/validators/submission_size.go` (size limits) and
//! `internal/validators/package.go` (dot segments, the ownership-check cap).
//! Its fourth rule, `remote-host-lookup-limit` (remote_url.go), is not ported:
//! Preflight doesn't check remotes.

use std::collections::HashSet;

use serde_json::Value;

/// `maxServerJSONBytes` in submission_size.go.
pub const MAX_SERVER_JSON_BYTES: usize = 128 * 1024;
/// `maxNestedStringBytes` in submission_size.go.
pub const MAX_NESTED_STRING_BYTES: usize = 4 * 1024;
/// `maxExtensionSize` in `validatePublisherExtensions` (validators.go).
pub const MAX_EXTENSION_BYTES: usize = 4 * 1024;
/// `maxPackageOwnershipChecks` in package.go.
pub const MAX_PACKAGE_OWNERSHIP_CHECKS: usize = 16;

/// The length of `v` as Go's `json.Marshal` writes it: compact, map keys sorted
/// (serde_json's default map is sorted too), and `<`, `>`, `&`, U+2028 and
/// U+2029 escaped as `\uXXXX`. Numbers are written as serde_json writes them,
/// which can differ from Go's float formatting by a few bytes.
pub fn go_json_len(v: &Value) -> usize {
    let s = serde_json::to_string(v).unwrap_or_default();
    s.len()
        + s.chars()
            .map(|c| match c {
                '<' | '>' | '&' => 5,         // 1 byte → 6
                '\u{2028}' | '\u{2029}' => 3, // 3 bytes → 6
                _ => 0,
            })
            .sum::<usize>()
}

/// `validateSubmissionSize`: the first size problem, as the registry reports it
/// (a path and a message, never the submitted value), or `None`.
///
/// The registry measures its typed `ServerJSON`; this measures the file as
/// written. They can differ: the typed copy drops fields it doesn't know, writes
/// required fields left out (`"name":""`), and Go formats some numbers longer
/// than serde_json (`0.000002`, not `2e-6`). Near a limit, the two counts can
/// disagree either way.
pub fn submission_size_problem(v: &Value) -> Option<(String, String)> {
    let publisher = "_meta[\"io.modelcontextprotocol.registry/publisher-provided\"]";
    if let Some(ext) = v.pointer("/_meta/io.modelcontextprotocol.registry~1publisher-provided") {
        let n = go_json_len(ext);
        if n > MAX_EXTENSION_BYTES {
            return Some((
                publisher.into(),
                format!(
                    "_meta.io.modelcontextprotocol.registry/publisher-provided extension exceeds 4KB limit ({n} bytes)"
                ),
            ));
        }
    }
    let n = go_json_len(v);
    if n > MAX_SERVER_JSON_BYTES {
        return Some((
            "$".into(),
            format!("serialized server.json is {n} bytes (limit {MAX_SERVER_JSON_BYTES})"),
        ));
    }
    // JSON escaping can only lengthen a string, so no nested string can be over
    // the limit when the whole is not.
    if n <= MAX_NESTED_STRING_BYTES {
        return None;
    }
    elements("packages", v.get("packages"), package_size)
        .or_else(|| elements("remotes", v.get("remotes"), transport_size))
}

type SizeProblem = Option<(String, String)>;

/// `checkElements`: the first problem in an array, its path prefixed with
/// `field[i]`.
fn elements(field: &str, arr: Option<&Value>, check: fn(&Value) -> SizeProblem) -> SizeProblem {
    let arr = arr.and_then(Value::as_array)?;
    arr.iter()
        .enumerate()
        .find_map(|(i, e)| check(e).map(|(path, msg)| under(&format!("{field}[{i}]"), path, msg)))
}

/// `submissionSizeError.under`.
fn under(prefix: &str, path: String, msg: String) -> (String, String) {
    let path = if path.is_empty() {
        prefix.to_string()
    } else {
        format!("{prefix}.{path}")
    };
    (path, format!("{prefix}: {msg}"))
}

fn str_len(v: &Value, key: &str) -> usize {
    v.get(key).and_then(Value::as_str).map_or(0, str::len)
}

/// `checkFields`: the first named string over the limit.
fn fields(v: &Value, names: &[(&str, &str)]) -> SizeProblem {
    names.iter().find_map(|(label, key)| {
        let n = str_len(v, key);
        (n > MAX_NESTED_STRING_BYTES).then(|| {
            (
                (*label).to_string(),
                format!("{label} is {n} bytes (limit {MAX_NESTED_STRING_BYTES})"),
            )
        })
    })
}

/// `checkPackageSize`.
fn package_size(p: &Value) -> SizeProblem {
    fields(
        p,
        &[
            ("registryType", "registryType"),
            ("registryBaseUrl", "registryBaseUrl"),
            ("identifier", "identifier"),
            ("version", "version"),
            ("fileSha256", "fileSha256"),
            ("runtimeHint", "runtimeHint"),
        ],
    )
    .or_else(|| {
        p.get("transport")
            .and_then(transport_size)
            .map(|(path, msg)| under("transport", path, msg))
    })
    .or_else(|| elements("runtimeArguments", p.get("runtimeArguments"), argument_size))
    .or_else(|| elements("packageArguments", p.get("packageArguments"), argument_size))
    .or_else(|| {
        elements(
            "environmentVariables",
            p.get("environmentVariables"),
            key_value_size,
        )
    })
}

/// `checkTransportSize`.
fn transport_size(t: &Value) -> SizeProblem {
    fields(t, &[("type", "type"), ("url", "url")])
        .or_else(|| elements("headers", t.get("headers"), key_value_size))
        .or_else(|| variable_sizes(t.get("variables")))
}

/// `checkArgumentSize`.
fn argument_size(a: &Value) -> SizeProblem {
    fields(
        a,
        &[
            ("type", "type"),
            ("name", "name"),
            ("valueHint", "valueHint"),
        ],
    )
    .or_else(|| input_with_variables_size(a))
}

/// `checkKeyValueSize`.
fn key_value_size(kv: &Value) -> SizeProblem {
    fields(kv, &[("name", "name")]).or_else(|| input_with_variables_size(kv))
}

/// `checkInputWithVariablesSize`.
fn input_with_variables_size(i: &Value) -> SizeProblem {
    input_size(i).or_else(|| variable_sizes(i.get("variables")))
}

/// `checkVariableSizes`: user-supplied variable names stay out of the message.
fn variable_sizes(vars: Option<&Value>) -> SizeProblem {
    let vars = vars.and_then(Value::as_object)?;
    vars.iter().find_map(|(name, input)| {
        if name.len() > MAX_NESTED_STRING_BYTES {
            return Some((
                "variables".to_string(),
                format!(
                    "variable name is {} bytes (limit {MAX_NESTED_STRING_BYTES})",
                    name.len()
                ),
            ));
        }
        input_size(input).map(|(path, msg)| under("variables[*]", path, msg))
    })
}

/// `checkInputSize`.
fn input_size(i: &Value) -> SizeProblem {
    fields(
        i,
        &[
            ("description", "description"),
            ("format", "format"),
            ("value", "value"),
            ("default", "default"),
            ("placeholder", "placeholder"),
        ],
    )
    .or_else(|| {
        let choices = i.get("choices").and_then(Value::as_array)?;
        choices.iter().enumerate().find_map(|(k, c)| {
            let n = c.as_str().map_or(0, str::len);
            (n > MAX_NESTED_STRING_BYTES).then(|| {
                // The array index identifies the string itself.
                under(
                    &format!("choices[{k}]"),
                    String::new(),
                    format!("choice is {n} bytes (limit {MAX_NESTED_STRING_BYTES})"),
                )
            })
        })
    })
}

/// `packageDotSegmentFields`: the fields of a package that are exactly `.` or
/// `..`. The identifier for every registry type; the version for npm, PyPI,
/// NuGet (without its `+build` part) and cargo only.
pub fn dot_segment_fields(p: &Value) -> Vec<&'static str> {
    let dot = |s: &str| s == "." || s == "..";
    let mut out = Vec::new();
    if dot(p.get("identifier").and_then(Value::as_str).unwrap_or("")) {
        out.push("identifier");
    }
    let version = p.get("version").and_then(Value::as_str).unwrap_or("");
    let version = match p.get("registryType").and_then(Value::as_str).unwrap_or("") {
        "nuget" => version.split('+').next().unwrap_or(""),
        "npm" | "pypi" | "cargo" => version,
        _ => return out,
    };
    if dot(version) {
        out.push("version");
    }
    out
}

/// `ownershipCheckIndices`: the index of the first package over the cap of
/// distinct ownership checks, keyed as the registry keys them.
pub fn ownership_limit_index(packages: &[Value]) -> Option<usize> {
    let key = |p: &Value| {
        [
            "registryType",
            "registryBaseUrl",
            "identifier",
            "version",
            "fileSha256",
        ]
        .map(|k| p.get(k).and_then(Value::as_str).unwrap_or("").to_string())
    };
    let mut seen = HashSet::new();
    for (i, p) in packages.iter().enumerate() {
        let k = key(p);
        if seen.contains(&k) {
            continue;
        }
        if seen.len() == MAX_PACKAGE_OWNERSHIP_CHECKS {
            return Some(i);
        }
        seen.insert(k);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn go_json_len_escapes_as_go_does() {
        // `<>&` are 6 bytes each in Go's output: `"<>&"`.
        assert_eq!(go_json_len(&json!("<>&")), 2 + 18);
        assert_eq!(
            go_json_len(&json!({"b": 1, "a": 2})),
            r#"{"a":2,"b":1}"#.len()
        );
    }

    #[test]
    fn a_nested_string_over_4k_is_named_by_path_not_value() {
        let big = "x".repeat(MAX_NESTED_STRING_BYTES + 1);
        let v = json!({ "packages": [ {}, { "identifier": "ok",
            "packageArguments": [ { "type": "named", "name": "--a", "value": "fine" },
                                  { "type": "named", "name": "--b", "description": big } ] } ] });
        let (path, msg) = submission_size_problem(&v).unwrap();
        assert_eq!(path, "packages[1].packageArguments[1].description");
        assert!(
            msg.ends_with("description is 4097 bytes (limit 4096)"),
            "{msg}"
        );
        assert!(!msg.contains("xxxx"));
    }

    #[test]
    fn exactly_at_the_limits_passes() {
        let at = "x".repeat(MAX_NESTED_STRING_BYTES);
        let v = json!({ "remotes": [ { "type": "sse", "url": "https://example.com",
            "headers": [ { "name": "X", "value": at } ] } ] });
        assert_eq!(submission_size_problem(&v), None);
    }

    #[test]
    fn variable_names_and_values_stay_out_of_messages() {
        let big = "s".repeat(MAX_NESTED_STRING_BYTES + 1);
        let v = json!({ "remotes": [ { "type": "sse", "url": "https://example.com/{t}",
            "variables": { "t": { "default": big } } } ] });
        let (path, msg) = submission_size_problem(&v).unwrap();
        assert_eq!(path, "remotes[0].variables[*].default");
        assert!(!msg.contains("sss"));
        let mut long_name = serde_json::Map::new();
        long_name.insert("n".repeat(MAX_NESTED_STRING_BYTES + 1), json!({}));
        let v = json!({ "remotes": [ { "type": "sse", "url": "https://example.com",
            "variables": long_name } ] });
        assert_eq!(
            submission_size_problem(&v).unwrap().0,
            "remotes[0].variables"
        );
    }

    #[test]
    fn the_whole_file_and_the_publisher_extension_have_limits() {
        let v = json!({ "description": "d".repeat(MAX_SERVER_JSON_BYTES) });
        assert_eq!(submission_size_problem(&v).unwrap().0, "$");
        let v = json!({ "_meta": { "io.modelcontextprotocol.registry/publisher-provided":
            { "k": "v".repeat(MAX_EXTENSION_BYTES) } } });
        let (path, msg) = submission_size_problem(&v).unwrap();
        assert!(path.starts_with("_meta"), "{path}");
        assert!(msg.contains("exceeds 4KB limit"), "{msg}");
    }

    /// `TestNestedStringByteLimit` (submission_size_test.go), case for case:
    /// 2048 `é` are 4096 bytes and pass; one more byte fails, and the message
    /// never carries the value.
    #[test]
    fn nested_string_byte_limit_registry_cases() {
        let cases = [
            (
                "package identifier",
                r#"{"packages":[{"identifier":"%s"}]}"#,
            ),
            (
                "package transport URL",
                r#"{"packages":[{"transport":{"url":"%s"}}]}"#,
            ),
            (
                "package transport variable",
                r#"{"packages":[{"transport":{"variables":{"host":{"default":"%s"}}}}]}"#,
            ),
            (
                "package transport header",
                r#"{"packages":[{"transport":{"headers":[{"value":"%s"}]}}]}"#,
            ),
            (
                "runtime argument hint",
                r#"{"packages":[{"runtimeArguments":[{"valueHint":"%s"}]}]}"#,
            ),
            (
                "package argument name",
                r#"{"packages":[{"packageArguments":[{"name":"%s"}]}]}"#,
            ),
            (
                "argument variable choice",
                r#"{"packages":[{"packageArguments":[{"variables":{"arg":{"choices":["ok","%s"]}}}]}]}"#,
            ),
            (
                "environment description",
                r#"{"packages":[{"environmentVariables":[{"description":"%s"}]}]}"#,
            ),
            (
                "environment variable name",
                r#"{"packages":[{"environmentVariables":[{"variables":{"%s":{}}}]}]}"#,
            ),
            (
                "remote variable placeholder",
                r#"{"remotes":[{"variables":{"host":{"placeholder":"%s"}}}]}"#,
            ),
            (
                "remote header name",
                r#"{"remotes":[{"headers":[{"name":"%s"}]}]}"#,
            ),
            (
                "remote header variable value",
                r#"{"remotes":[{"headers":[{"variables":{"key":{"value":"%s"}}}]}]}"#,
            ),
        ];
        let field = "é".repeat(2048);
        for (name, body) in cases {
            let at: Value = serde_json::from_str(&body.replace("%s", &field)).unwrap();
            assert_eq!(submission_size_problem(&at), None, "{name}: at the limit");
            let over: Value =
                serde_json::from_str(&body.replace("%s", &format!("{field}x"))).unwrap();
            let (_, msg) = submission_size_problem(&over).expect(name);
            assert!(msg.contains("4097 bytes (limit 4096)"), "{name}: {msg}");
            assert!(!msg.contains(&field), "{name}: value printed");
        }
    }

    #[test]
    fn dot_segments_by_registry_type() {
        assert_eq!(
            dot_segment_fields(
                &json!({"registryType": "cargo", "identifier": "..", "version": "."})
            ),
            ["identifier", "version"]
        );
        assert_eq!(
            dot_segment_fields(
                &json!({"registryType": "nuget", "identifier": "x", "version": "..+build"})
            ),
            ["version"]
        );
        // OCI and MCPB: the identifier only.
        assert_eq!(
            dot_segment_fields(&json!({"registryType": "oci", "identifier": "x", "version": ".."})),
            Vec::<&str>::new()
        );
        assert_eq!(
            dot_segment_fields(
                &json!({"registryType": "mcpb", "identifier": ".", "version": ".."})
            ),
            ["identifier"]
        );
        assert!(
            dot_segment_fields(
                &json!({"registryType": "npm", "identifier": "...", "version": "1.0.0"})
            )
            .is_empty()
        );
    }

    #[test]
    fn the_seventeenth_distinct_package_is_over_the_cap() {
        let pkg = |i: usize| json!({"registryType": "cargo", "identifier": format!("c{i}"), "version": "1.0.0"});
        let mut ps: Vec<Value> = (0..16).map(pkg).collect();
        assert_eq!(ownership_limit_index(&ps), None);
        // A duplicate doesn't count.
        ps.push(pkg(3));
        assert_eq!(ownership_limit_index(&ps), None);
        ps.push(pkg(16));
        assert_eq!(ownership_limit_index(&ps), Some(17));
    }

    /// `TestPackageOwnershipLimitOnWriteAndValidate` / `TestDistinctPackageOwnershipChecks`:
    /// the key is type, base URL, identifier, version and hash; a launch detail
    /// (runtimeHint, env) is the same check; the 17th distinct one is refused.
    #[test]
    fn ownership_key_matches_the_registry() {
        let base = json!({"registryType": "npm", "identifier": "compromised", "version": "3.0.0"});
        let mut launch = base.clone();
        launch["runtimeHint"] = json!("npx");
        launch["environmentVariables"] = json!([{"name": "MODE"}]);
        let mut ps = vec![base.clone(), launch];
        for i in 0..15 {
            let mut p = base.clone();
            p["identifier"] = json!(format!("pkg-{i}"));
            ps.push(p);
        }
        // 1 + 15 distinct = 16: at the cap.
        assert_eq!(ownership_limit_index(&ps), None);
        let mut hash = base.clone();
        hash["fileSha256"] = json!("a".repeat(64));
        ps.push(hash);
        assert_eq!(ownership_limit_index(&ps), Some(17));
    }
}
