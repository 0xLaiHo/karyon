use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use serde::Deserialize;
use serde_json::Value;

fn workspace_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("schema crate must be two directories below the workspace root")
}

// Cargo resolves member globs, renamed dependencies, workspace inheritance and
// target-specific dependency tables. --no-deps needs no registry or network.
#[derive(Deserialize)]
struct WorkspaceMetadata {
    packages: Vec<Member>,
}

#[derive(Deserialize)]
struct Member {
    manifest_path: PathBuf,
    dependencies: Vec<Dependency>,
    targets: Vec<Target>,
}

#[derive(Deserialize)]
struct Dependency {
    name: String,
}

#[derive(Deserialize)]
struct Target {
    kind: Vec<String>,
    src_path: PathBuf,
}

fn workspace_metadata() -> &'static WorkspaceMetadata {
    static METADATA: OnceLock<WorkspaceMetadata> = OnceLock::new();
    METADATA.get_or_init(|| {
        let output = Command::new(env!("CARGO"))
            .args([
                "metadata",
                "--no-deps",
                "--locked",
                "--offline",
                "--format-version=1",
            ])
            .current_dir(workspace_root())
            .output()
            .expect("run cargo metadata");
        assert!(
            output.status.success(),
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("parse cargo metadata")
    })
}

// The Python SDK requires Python 3.11+, which includes a standard TOML parser.
// Use it for documents not covered by Cargo's metadata (including unused
// workspace dependency declarations). The schema crate has no TOML dependency.
fn read_toml(relative_path: &str) -> Value {
    const IMPORT: &str = "try:\n import tomllib\nexcept ImportError:\n import tomli as tomllib\n";
    static PYTHON: OnceLock<(&str, &[&str])> = OnceLock::new();
    let (program, args) = PYTHON.get_or_init(|| {
        [
            ("python3", &[][..]),
            ("py", &["-3"][..]),
            ("python", &[][..]),
            ("python3.11", &[][..]),
        ]
        .into_iter()
        .find(|(program, args)| {
            Command::new(program)
                .args(*args)
                .args(["-I", "-c", IMPORT])
                .output()
                .is_ok_and(|output| output.status.success())
        })
        .expect("TOML checks require Python 3 with tomllib (3.11+) or its tomli backport")
    });
    const PARSE: &str = r#"
import json, sys
with open(sys.argv[1], 'rb') as source:
    json.dump(tomllib.load(source), sys.stdout, default=str)
"#;
    let output = Command::new(program)
        .args(*args)
        .args(["-I", "-c", &format!("{IMPORT}{PARSE}"), relative_path])
        .current_dir(workspace_root())
        .output()
        .expect("run Python TOML parser");
    assert!(
        output.status.success(),
        "cannot read {relative_path}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("parse JSON from tomllib")
}

#[test]
fn no_forbidden_heavy_dependencies() {
    const FORBIDDEN: &[&str] = &[
        "kube",
        "k8s-openapi",
        "bollard",
        "etcd-client",
        "sqlx",
        "redis",
        "prost",
        "tonic",
    ];
    let check = |name: &str, path: &Path| {
        assert!(
            !FORBIDDEN.contains(&name),
            "{} contains forbidden dependency {name}",
            path.display()
        );
    };
    let manifest = read_toml("Cargo.toml");
    if let Some(deps) = manifest["workspace"]["dependencies"].as_object() {
        for (alias, spec) in deps {
            check(
                spec.get("package").and_then(Value::as_str).unwrap_or(alias),
                Path::new("Cargo.toml"),
            );
        }
    }
    for member in &workspace_metadata().packages {
        for dep in &member.dependencies {
            check(&dep.name, &member.manifest_path);
        }
    }
    for package in read_toml("Cargo.lock")["package"]
        .as_array()
        .expect("lockfile packages")
    {
        check(
            package["name"].as_str().expect("package name"),
            Path::new("Cargo.lock"),
        );
    }
}

#[test]
fn sdk_dependency_policies() {
    let root = workspace_root();
    let go = std::fs::read_to_string(root.join("sdks/go/go.mod")).expect("read go.mod");
    for line in go.lines() {
        let statement = line.split("//").next().unwrap_or_default().trim_start();
        let directive = statement
            .split(|c: char| c.is_whitespace() || c == '(')
            .next();
        assert_ne!(
            directive,
            Some("require"),
            "go.mod must use only the standard library: {line}"
        );
    }

    let ts: Value = serde_json::from_slice(
        &std::fs::read(root.join("sdks/typescript/package.json")).expect("read package.json"),
    )
    .expect("parse TypeScript package.json");
    if let Some(deps) = ts.get("dependencies") {
        assert!(
            deps.as_object().is_some_and(|table| table.is_empty()),
            "TypeScript SDK must have zero runtime dependencies, found {deps}"
        );
    }
    assert!(
        ts["engines"]["node"]
            .as_str()
            .is_some_and(|range| range.contains(">=22")),
        "TypeScript SDK engines.node must contain >=22"
    );

    let python = read_toml("sdks/python/pyproject.toml");
    let names: BTreeSet<_> = python["project"]["dependencies"]
        .as_array()
        .expect("Python project.dependencies array")
        .iter()
        .map(|requirement| {
            let requirement = requirement
                .as_str()
                .expect("PEP 508 requirement")
                .trim_start();
            let end = requirement
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
                .unwrap_or(requirement.len());
            requirement[..end].to_ascii_lowercase()
        })
        .collect();
    assert_eq!(
        names,
        BTreeSet::from(["httpx".to_owned(), "pydantic".to_owned()]),
        "Python SDK runtime dependencies"
    );
}

#[test]
fn all_workspace_crates_deny_unwrap_used() {
    const LINT: &str = "#![cfg_attr(not(test), deny(clippy::unwrap_used))]";
    for member in &workspace_metadata().packages {
        for target in &member.targets {
            if target.kind.iter().any(|kind| {
                matches!(
                    kind.as_str(),
                    "lib" | "bin" | "cdylib" | "dylib" | "rlib" | "staticlib" | "proc-macro"
                )
            }) {
                let source = std::fs::read_to_string(&target.src_path)
                    .unwrap_or_else(|error| panic!("read {}: {error}", target.src_path.display()));
                assert!(
                    source.lines().any(|line| line.trim() == LINT),
                    "{} must contain {LINT}",
                    target.src_path.display()
                );
            }
        }
    }
}

mod rust_source {
    // Keep literals atomic and discard comments so their punctuation cannot change call boundaries.
    pub(super) fn tokens(mut source: &str) -> Vec<&str> {
        let mut result = Vec::new();
        while !source.trim_start().is_empty() {
            source = source.trim_start();
            if source.starts_with("//") {
                source = source.split_once('\n').map_or("", |(_, rest)| rest);
                continue;
            }
            if let Some(mut rest) = source.strip_prefix("/*") {
                let mut depth = 1;
                while depth > 0 {
                    let next = rest.find("*/").expect("unterminated block comment");
                    if let Some(inner) = rest[..next].find("/*") {
                        depth += 1;
                        rest = &rest[inner + 2..];
                    } else {
                        depth -= 1;
                        rest = &rest[next + 2..];
                    }
                }
                source = rest;
                continue;
            }
            let bytes = source.as_bytes();
            let end = if let Some(raw) = source
                .strip_prefix("br")
                .or_else(|| source.strip_prefix("cr"))
                .or_else(|| source.strip_prefix('r'))
                .filter(|s| s.trim_start_matches('#').starts_with('"'))
            {
                let hashes = &raw[..raw.len() - raw.trim_start_matches('#').len()];
                let open = source.len() - raw.len() + hashes.len() + 1;
                let closing = format!("\"{hashes}");
                open + source[open..]
                    .find(&closing)
                    .expect("unterminated raw string")
                    + closing.len()
            } else if bytes[0] == b'"'
                || (bytes[0] == b'\''
                    && (bytes.get(2) == Some(&b'\'') || bytes.get(1) == Some(&b'\\')))
            {
                let mut i = 1;
                while bytes[i] != bytes[0] {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
                i + 1
            } else if bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_' {
                bytes
                    .iter()
                    .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
                    .count()
            } else {
                source.chars().next().expect("nonempty source").len_utf8()
            };
            result.push(&source[..end]);
            source = &source[end..];
        }
        result
    }

    pub(super) fn group_end(tokens: &[&str], open: usize) -> usize {
        let close = match tokens[open] {
            "(" => ")",
            "{" => "}",
            "[" => "]",
            "<" => ">",
            other => panic!("expected a delimiter, found {other}"),
        };
        let mut depth = 1;
        for (index, token) in tokens.iter().enumerate().skip(open + 1) {
            if *token == close {
                depth -= 1;
                if depth == 0 {
                    return index;
                }
            } else if *token == tokens[open] {
                depth += 1;
            }
        }
        panic!("unclosed {}", tokens[open]);
    }
}

mod overlay {
    use super::rust_source::{group_end, tokens};
    use super::workspace_root;

    fn assert_mount_options(body: &[&str]) {
        // Bind the error check to the effective options guard in this function's body.
        let option = tokens(r#"if index_on { "index=on" } else { "index=off" }"#);
        assert!(
            body.windows(option.len()).any(|w| w == option),
            "missing explicit index=off option"
        );
        let guard = tokens(r#"if !index_on && effective.split(',').any(|o| o == "index=on") {"#);
        let block = body
            .windows(guard.len())
            .position(|w| w == guard)
            .expect("missing kernel-effective index=on guard")
            + guard.len()
            - 1;
        assert!(
            body[block..group_end(body, block)]
                .windows(3)
                .any(|w| w == ["return", "Err", "("]),
            "unexpected kernel index=on must return an error"
        );
    }

    fn check_calls(source: &str, file: &str) -> usize {
        let code = tokens(source);
        let mut definitions = 0;
        let mut i = 0;
        while i < code.len() {
            if code[i] == "fn"
                && matches!(
                    code.get(i + 1),
                    Some(&"mount_overlay_explicit" | &"mount_overlay_for_index_control_test")
                )
            {
                let block = (i + 2..code.len())
                    .find(|&j| code[j] == "{")
                    .expect("missing fn body");
                let end = group_end(&code, block);
                if code[i + 1] == "mount_overlay_explicit" {
                    assert_mount_options(&code[block + 1..end]);
                    definitions += 1;
                }
                i = end + 1;
                continue;
            }
            if code[i] == "mount_overlay_explicit" && code.get(i + 1) == Some(&"(") {
                let end = group_end(&code, i + 1);
                let mut args = Vec::new();
                let mut start = i + 2;
                let mut j = start;
                while j < end {
                    match code[j] {
                        "(" | "{" | "[" => j = group_end(&code, j),
                        "<" if j >= 2 && code[j - 2..j] == [":", ":"] => j = group_end(&code, j),
                        "," => {
                            args.push(&code[start..j]);
                            start = j + 1;
                        }
                        _ => {}
                    }
                    j += 1;
                }
                if start < end {
                    args.push(&code[start..end]);
                }
                assert_eq!(args.len(), 5, "{file}: unexpected mount signature {args:?}");
                assert_eq!(
                    args[4],
                    ["false"],
                    "{file}: production mount sets index_on to {:?}",
                    args[4]
                );
            }
            i += 1;
        }
        definitions
    }

    #[test]
    fn overlayfs_production_mounts_force_index_off() {
        let mut mount_definitions = 0;
        for file in ["overlay.rs", "overlay_recovery.rs"] {
            let path = workspace_root()
                .join("crates/karyon-substrate/src/linux")
                .join(file);
            let source = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            mount_definitions += check_calls(&source, file);
        }
        assert!(
            mount_definitions > 0,
            "mount_overlay_explicit definition missing"
        );
    }
}

mod state_engine {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::rust_source::{group_end, tokens};
    use super::workspace_root;

    fn production_tokens<'a>(
        source: &'a str,
        file: &Path,
        external_tests: &mut BTreeSet<PathBuf>,
    ) -> Vec<&'a str> {
        let code = tokens(source);
        let mut production = Vec::new();
        let mut i = 0;
        while i < code.len() {
            if code[i..].starts_with(&["#", "!", "[", "cfg", "(", "test", ")", "]"]) {
                // An inner cfg(test) gates the whole enclosing module.
                while i < code.len() && code[i] != "}" {
                    i = if code[i] == "{" {
                        group_end(&code, i) + 1
                    } else {
                        i + 1
                    };
                }
                continue;
            }
            let start = i;
            let mut test_only = false;
            let mut path = None;
            while code[i..].starts_with(&["#", "["]) {
                let end = group_end(&code, i + 1);
                match &code[i + 2..end] {
                    ["cfg", "(", "test", ")"] => test_only = true,
                    ["path", "=", literal] => path = Some(literal.trim_matches('"')),
                    _ => {}
                }
                i = end + 1;
            }
            if !test_only {
                i = (i + 1).min(code.len());
                production.extend_from_slice(&code[start..i]);
                continue;
            }
            // Skip this item only. Production definitions may follow a test module.
            let item = i;
            let mut declaration = false;
            while i < code.len() {
                match code[i] {
                    "{" | "}" | ";" => break,
                    "," if !declaration => break,
                    "fn" | "mod" | "struct" | "enum" | "impl" | "trait" | "type" | "use"
                    | "static" | "const" => declaration = true,
                    "(" | "[" => i = group_end(&code, i),
                    _ => {}
                }
                i += 1;
            }
            if i == code.len() || code[i] == "}" {
                continue;
            }
            if code[i] == "{" {
                i = group_end(&code, i);
            } else if let [.., "mod", name] = &code[item..i] {
                let parent = file.parent().expect("module directory");
                if let Some(path) = path {
                    external_tests.insert(parent.join(path));
                } else {
                    let module_dir = match file.file_stem().and_then(|s| s.to_str()) {
                        Some("lib" | "main" | "mod") => parent.to_owned(),
                        _ => file.with_extension(""),
                    };
                    external_tests.insert(module_dir.join(format!("{name}.rs")));
                    external_tests.insert(module_dir.join(name).join("mod.rs"));
                }
            }
            i += 1;
        }
        production
    }

    fn rewrites_command_log(token: &str) -> bool {
        let Some((prefix, content)) = token.split_once('"') else {
            return false;
        };
        let Some((content, _)) = content.rsplit_once('"') else {
            return false;
        };
        let mut sql = String::new();
        let mut chars = content.chars().peekable();
        while let Some(c) = chars.next() {
            if prefix.is_empty() && c == '\\' {
                match chars.next() {
                    Some('n' | 'r' | 't') => sql.push(' '),
                    Some('\n' | '\r') => while chars.next_if(|c| c.is_whitespace()).is_some() {},
                    Some(c) => sql.push(c),
                    None => unreachable!("lexer yields complete strings"),
                }
            } else {
                sql.push(c);
            }
        }
        let normalized = sql
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        let identifier = |c: char| c.is_alphanumeric() || c == '_';
        ["update command_log", "delete from command_log"]
            .iter()
            .any(|pattern| {
                normalized.match_indices(pattern).any(|(at, _)| {
                    !normalized[..at].ends_with(identifier)
                        && !normalized[at + pattern.len()..].starts_with(identifier)
                })
            })
    }

    #[test]
    fn command_log_is_append_only() {
        let mut dirs = vec![workspace_root().join("crates/karyon-control/src")];
        let mut external_tests = BTreeSet::new();
        let mut writes = Vec::new();
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(&dir).expect("read control source directory") {
                let path = entry.expect("read control source entry").path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    let source = fs::read_to_string(&path).expect("read Rust source");
                    for token in production_tokens(&source, &path, &mut external_tests) {
                        if rewrites_command_log(token) {
                            writes.push((path.clone(), token.to_owned()));
                        }
                    }
                }
            }
        }
        for (path, sql) in writes {
            assert!(
                external_tests.contains(&path),
                "{} rewrites command_log: {sql}",
                path.display()
            );
        }
    }

    #[test]
    fn state_engine_apply_is_deterministic() {
        let path = workspace_root().join("crates/karyon-control/src/store.rs");
        let source = fs::read_to_string(&path).expect("read StateEngine source");
        let code = production_tokens(&source, &path, &mut BTreeSet::new());
        for call in [
            ["SystemTime", ":", ":", "now"],
            ["Uuid", ":", ":", "new_v4"],
        ] {
            assert!(
                !code.windows(call.len()).any(|w| w == call),
                "{} uses {} in production code",
                path.display(),
                call.concat()
            );
        }
    }
}

mod vocabulary {
    use karyon_schema::openapi::KaryonApiDoc;
    use utoipa::OpenApi;

    const FORBIDDEN: &[&str] = &[
        "Sandbox",
        "DummyKey",
        "FakeApiKey",
        "WarmPod",
        "TemplateVm",
        "AuthProxy",
        "LlmGateway",
    ];

    fn forbidden_term(name: &str) -> Option<&'static str> {
        let mut words = Vec::new();
        for part in name
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|s| !s.is_empty())
        {
            let bytes = part.as_bytes();
            let mut start = 0;
            for i in 1..bytes.len() {
                // Split "fakeAPIKey" into "fake", "API", "Key".
                if bytes[i].is_ascii_uppercase()
                    && (!bytes[i - 1].is_ascii_uppercase()
                        || bytes.get(i + 1).is_some_and(u8::is_ascii_lowercase))
                {
                    words.push(&part[start..i]);
                    start = i;
                }
            }
            words.push(&part[start..]);
        }
        for i in 0..words.len() {
            let mut term = String::new();
            for word in &words[i..] {
                term.push_str(word);
                if let Some(&forbidden) = FORBIDDEN.iter().find(|s| term.eq_ignore_ascii_case(s)) {
                    return Some(forbidden);
                }
            }
        }
        None
    }

    #[test]
    fn glossary_terms_match_word_boundaries() {
        for name in [
            "CreateFakeAPIKeyRequest",
            "warm_pod",
            "LLM-gateway",
            "{dummykey}",
        ] {
            assert!(forbidden_term(name).is_some(), "{name}");
        }
        for name in [
            "IdempotencyKey",
            "Podium",
            "Sandboxed",
            "AuthenticationProxy",
        ] {
            assert!(forbidden_term(name).is_none(), "{name}");
        }
    }

    #[test]
    fn openapi_schema_uses_glossary_vocabulary() {
        let doc = serde_json::to_value(KaryonApiDoc::openapi()).expect("serialize OpenAPI");
        let schemas = doc["components"]["schemas"]
            .as_object()
            .expect("OpenAPI schemas");
        let paths = doc["paths"].as_object().expect("OpenAPI paths");

        for name in schemas.keys() {
            if let Some(term) = forbidden_term(name) {
                panic!("schema {name:?} contains the forbidden glossary term {term:?}");
            }
        }
        for path in paths.keys() {
            for segment in path.split('/') {
                if let Some(term) = forbidden_term(segment) {
                    panic!("path {path:?} contains the forbidden glossary term {term:?}");
                }
            }
        }
    }
}

#[test]
fn repo_hygiene_no_windows_reserved_names_and_lf_scripts() {
    const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", ".venv", ".pytest_cache"];
    let mut dirs = vec![workspace_root().to_owned()];
    while let Some(dir) = dirs.pop() {
        let children = std::fs::read_dir(&dir)
            .unwrap_or_else(|error| panic!("read directory {}: {error}", dir.display()));
        for entry in children {
            let entry = entry.expect("read directory entry");
            let path = entry.path();
            let kind = entry.file_type().expect("inspect directory entry");
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if kind.is_dir() && SKIP_DIRS.contains(&name.as_ref()) {
                continue;
            }
            // Windows also reserves device names followed by multiple extensions.
            let stem = name
                .split('.')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();
            assert!(
                !matches!(
                    stem.as_bytes(),
                    b"con"
                        | b"prn"
                        | b"aux"
                        | b"nul"
                        | [b'c', b'o', b'm', b'1'..=b'9']
                        | [b'l', b'p', b't', b'1'..=b'9']
                ),
                "Windows reserved name: {}",
                path.display()
            );
            if kind.is_dir() {
                dirs.push(path);
            } else if (name.ends_with(".sh") || name.ends_with(".service")) && path.is_file() {
                let bytes = std::fs::read(&path)
                    .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
                assert!(
                    !bytes.contains(&b'\r'),
                    "carriage return in {}",
                    path.display()
                );
            }
        }
    }
}

mod markdown {
    use std::fs;
    use std::path::Path;

    // Consume one inline link destination and its optional title. The remainder
    // starts after the closing parenthesis so bracket text in a title is inert.
    fn destination(input: &str) -> Option<(String, &str)> {
        let input = input.trim_start();
        let angle = input.starts_with('<');
        let mut chars = input.strip_prefix('<').unwrap_or(input).chars();
        let mut path = String::new();
        let mut depth = 0;
        loop {
            let ch = chars.next()?;
            match ch {
                '\\' if chars
                    .as_str()
                    .starts_with(|c: char| c.is_ascii_punctuation()) =>
                {
                    path.push(chars.next()?);
                    continue;
                }
                '>' if angle => break,
                '<' | '\n' | '\r' if angle => return None,
                '(' if !angle => depth += 1,
                ')' if !angle && depth == 0 => return Some((path, chars.as_str())),
                ')' if !angle => depth -= 1,
                c if !angle && c.is_whitespace() && depth == 0 => break,
                _ => {}
            }
            path.push(ch);
        }
        let tail = chars.as_str().trim_start();
        if let Some(rest) = tail.strip_prefix(')') {
            return Some((path, rest));
        }
        let mut title = tail.chars();
        let close = match title.next()? {
            c @ ('\"' | '\'') => c,
            '(' => ')',
            _ => return None,
        };
        while let Some(ch) = title.next() {
            if ch == '\\'
                && title
                    .as_str()
                    .starts_with(|c: char| c.is_ascii_punctuation())
            {
                title.next();
            } else if ch == close {
                return Some((path, title.as_str().trim_start().strip_prefix(')')?));
            }
        }
        None
    }

    fn inline_links(mut text: &str, links: &mut Vec<String>) {
        let mut brackets = 0usize;
        while let Some(at) = text.find(['[', ']', '\\', '`']) {
            let symbol = text.as_bytes()[at];
            text = &text[at + 1..];
            match symbol {
                b'\\' if text.starts_with(|c: char| c.is_ascii_punctuation()) => text = &text[1..],
                b'[' => brackets += 1,
                b']' if brackets > 0 => {
                    brackets -= 1;
                    if let Some((path, rest)) = text.strip_prefix('(').and_then(destination) {
                        links.push(path);
                        text = rest;
                    }
                }
                b'`' => {
                    let extra = text.bytes().take_while(|&c| c == b'`').count();
                    text = &text[extra..];
                    let mut search = text;
                    while let Some(start) = search.find('`') {
                        let run = &search[start..];
                        let width = run.bytes().take_while(|&c| c == b'`').count();
                        search = &run[width..];
                        if width == extra + 1 {
                            text = search;
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn links(source: &str) -> Vec<String> {
        let mut result = Vec::new();
        let mut paragraph = String::new();
        let mut fence = None;
        for line in source.lines() {
            let start = line.trim_start_matches(' ');
            let marker = start.chars().next().unwrap_or(' ');
            let width = start
                .bytes()
                .take_while(|&c| matches!(c, b'`' | b'~') && char::from(c) == marker)
                .count();
            let can_fence = line.len() - start.len() <= 3 && width >= 3;
            if let Some((open, minimum)) = fence {
                if can_fence
                    && marker == open
                    && width >= minimum
                    && start[width..].trim().is_empty()
                {
                    fence = None;
                }
            } else if can_fence && (marker == '~' || !start[width..].contains('`')) {
                fence = Some((marker, width));
                inline_links(&paragraph, &mut result);
                paragraph.clear();
            } else if line.trim().is_empty() {
                inline_links(&paragraph, &mut result);
                paragraph.clear();
            } else {
                paragraph.push_str(line);
                paragraph.push('\n');
            }
        }
        inline_links(&paragraph, &mut result);
        result
    }

    fn relative_path(target: &str) -> Option<String> {
        let path = target.split(['#', '?']).next()?;
        let scheme = path.split_once(':').is_some_and(|(prefix, _)| {
            prefix.starts_with(|c: char| c.is_ascii_alphabetic())
                && prefix
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        });
        if path.is_empty() || path.starts_with('/') || scheme {
            return None;
        }
        let mut bytes = Vec::new();
        let mut rest = path.as_bytes();
        while let Some((&byte, tail)) = rest.split_first() {
            let escaped = match rest {
                [b'%', high, low, ..] => char::from(*high)
                    .to_digit(16)
                    .zip(char::from(*low).to_digit(16)),
                _ => None,
            };
            if let Some((high, low)) = escaped {
                bytes.push((high * 16 + low) as u8);
                rest = &rest[3..];
                continue;
            }
            bytes.push(byte);
            rest = tail;
        }
        Some(String::from_utf8(bytes).expect("UTF-8 in percent-encoded Markdown link"))
    }

    #[test]
    fn markdown_destination_syntax() {
        let source = r#"````md
[example](missing.md)
```
[also code](absent.md)
````
~~~
[code](missing.md)
~~~
\[literal](ignored) `` `[inline](ignored)` `` [nested [label]](guide(v2).md#intro)
[space](<part one.md> "Title [a](ignored)") [escape](a\(b\).md) [unit](a%20b.md)
[remote](https://example.org) [email](mailto:a@b) [anchor](#intro)"#;
        let paths: Vec<_> = links(source)
            .iter()
            .filter_map(|link| relative_path(link))
            .collect();
        assert_eq!(paths, ["guide(v2).md", "part one.md", "a(b).md", "a b.md"]);
    }

    #[test]
    fn active_markdown_relative_links_resolve() {
        let root = super::workspace_root();
        let mut docs: Vec<_> = ["AGENTS.md", "GLOSSARY.md", "README.md", "README.zh-CN.md"]
            .iter()
            .map(|name| root.join(name))
            .filter(|path| path.exists())
            .collect();
        let adr = root.join("docs/adr");
        let mut dirs = Vec::new();
        if adr.exists() {
            dirs.push(adr);
        }
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(&dir).expect("read ADR directory") {
                let entry = entry.expect("read ADR entry");
                let path = entry.path();
                if entry.file_type().expect("inspect ADR entry").is_dir() {
                    dirs.push(path);
                } else if path.extension().is_some_and(|ext| ext == "md") {
                    docs.push(path);
                }
            }
        }
        for doc in docs {
            let parent = doc.parent().expect("document parent");
            let source =
                fs::read_to_string(&doc).unwrap_or_else(|e| panic!("read {}: {e}", doc.display()));
            for link in links(&source) {
                if let Some(path) = relative_path(&link) {
                    let resolved = parent.join(Path::new(&path));
                    assert!(
                        resolved.exists(),
                        "{}: link {link:?} resolves to missing {}",
                        doc.display(),
                        resolved.display()
                    );
                }
            }
        }
    }
}
