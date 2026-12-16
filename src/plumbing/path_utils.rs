// [LAYER: PLUMBING]
//! Pure path normalization, directory depth, relative import resolution, and fuzzy matching utilities.

use std::collections::HashSet;

pub fn normalize_slashes(raw: &str) -> String {
    raw.replace('\\', "/")
}

pub fn extension_of(path: &str) -> String {
    let clean = normalize_slashes(path);
    let file_name = clean.rsplit('/').next().unwrap_or(&clean);
    match file_name.rfind('.') {
        Some(idx) if idx > 0 => format!(".{}", file_name[idx + 1..].to_ascii_lowercase()),
        _ => String::new(),
    }
}

pub fn compute_directory_depth(relative_path: &str) -> usize {
    let clean = normalize_slashes(relative_path);
    let trimmed = clean.trim_start_matches("./").trim_matches('/');
    if trimmed.is_empty() {
        return 0;
    }
    let parts: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    parts.len().saturating_sub(1)
}

pub fn count_parent_traversals(specifier: &str) -> usize {
    let clean = normalize_slashes(specifier);
    clean
        .split('/')
        .take_while(|seg| *seg == ".." || *seg == ".")
        .filter(|seg| *seg == "..")
        .count()
}

pub fn is_relative_specifier(specifier: &str) -> bool {
    specifier.starts_with("./")
        || specifier.starts_with("../")
        || specifier == "."
        || specifier == ".."
}

pub fn resolve_relative_specifier(from_file: &str, specifier: &str) -> Option<String> {
    if !is_relative_specifier(specifier) {
        return None;
    }
    let clean_from = normalize_slashes(from_file);
    let mut stack: Vec<&str> = clean_from
        .trim_start_matches("./")
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    // Remove filename
    if !stack.is_empty() {
        stack.pop();
    }
    let clean_spec = normalize_slashes(specifier);
    for seg in clean_spec.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            other => stack.push(other),
        }
    }
    Some(stack.join("/"))
}

const RESOLVE_EXTENSIONS: &[&str] = &[
    ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".rs", ".py", ".go", ".json",
];

const BARREL_FILES: &[&str] = &[
    "index.ts",
    "index.tsx",
    "index.mts",
    "index.js",
    "index.jsx",
    "index.mjs",
    "index.cjs",
    "mod.rs",
    "__init__.py",
];

/// Resolves a relative import or Rust `crate::`/`super::` import against the workspace file set.
pub fn resolve_workspace_import_target(
    from_file: &str,
    specifier: &str,
    known_files: &HashSet<String>,
) -> Option<String> {
    // Rust crate:: / super:: / self:: resolution
    if let Some(target) = resolve_rust_module_specifier(from_file, specifier, known_files) {
        return Some(target);
    }

    // Standard relative specifier
    let base = if is_relative_specifier(specifier) {
        resolve_relative_specifier(from_file, specifier)?
    } else if let Some(alias) = resolve_zone_alias_specifier(specifier) {
        alias
    } else {
        return None;
    };

    if known_files.contains(&base) {
        return Some(base);
    }

    // Handle TypeScript NodeNext `.js`/`.mjs`/`.cjs`/`.jsx` -> `.ts`/`.tsx`/`.mts`/`.cts` mapping
    let nodenext_mappings: &[(&str, &[&str])] = &[
        (".js", &[".ts", ".tsx", ".mts", ".mjs"]),
        (".mjs", &[".mts", ".ts"]),
        (".cjs", &[".cts", ".ts"]),
        (".jsx", &[".tsx", ".ts"]),
    ];
    for (suffix, targets) in nodenext_mappings {
        if let Some(stem) = base.strip_suffix(suffix) {
            for ext in *targets {
                let candidate = format!("{stem}{ext}");
                if known_files.contains(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }

    for ext in RESOLVE_EXTENSIONS {
        let candidate = format!("{base}{ext}");
        if known_files.contains(&candidate) {
            return Some(candidate);
        }
    }

    for barrel in BARREL_FILES {
        let candidate = format!("{base}/{barrel}");
        if known_files.contains(&candidate) {
            return Some(candidate);
        }
    }

    None
}

fn resolve_zone_alias_specifier(specifier: &str) -> Option<String> {
    const ALIASES: &[(&str, &str)] = &[
        ("@domain/", "src/domain/"),
        ("@core/", "src/core/"),
        ("@infrastructure/", "src/infrastructure/"),
        ("@infra/", "src/infrastructure/"),
        ("@plumbing/", "src/plumbing/"),
        ("@utils/", "src/plumbing/"),
        ("@ui/", "src/ui/"),
    ];
    for (prefix, replacement) in ALIASES {
        if let Some(rest) = specifier.strip_prefix(prefix) {
            return Some(format!("{replacement}{rest}"));
        }
    }
    None
}

fn resolve_rust_module_specifier(
    from_file: &str,
    specifier: &str,
    known_files: &HashSet<String>,
) -> Option<String> {
    if !from_file.ends_with(".rs") {
        return None;
    }
    let raw = specifier.trim();
    let base_parts: Vec<String> = if let Some(rest) = raw.strip_prefix("crate::") {
        let mut parts = vec!["src".to_string()];
        parts.extend(rest.split("::").map(|s| s.to_string()));
        parts
    } else if let Some(rest) = raw.strip_prefix("super::") {
        let clean = normalize_slashes(from_file);
        let mut stack: Vec<String> = clean.split('/').map(|s| s.to_string()).collect();
        // Pop file name
        if !stack.is_empty() {
            stack.pop();
        }
        // If not mod.rs/lib.rs/main.rs, super is parent dir already; for mod.rs pop one more
        if clean.ends_with("/mod.rs") && !stack.is_empty() {
            stack.pop();
        }
        let mut rem = rest;
        while let Some(next) = rem.strip_prefix("super::") {
            if !stack.is_empty() {
                stack.pop();
            }
            rem = next;
        }
        stack.extend(rem.split("::").map(|s| s.to_string()));
        stack
    } else if let Some(rest) = raw.strip_prefix("self::") {
        let clean = normalize_slashes(from_file);
        let mut stack: Vec<String> = clean.split('/').map(|s| s.to_string()).collect();
        if !stack.is_empty() {
            stack.pop();
        }
        stack.extend(rest.split("::").map(|s| s.to_string()));
        stack
    } else {
        return None;
    };

    // Try progressively shorter prefixes because `crate::domain::models::Zone` refers to `src/domain/models.rs`
    for len in (2..=base_parts.len()).rev() {
        let joined = base_parts[..len].join("/");
        let as_file = format!("{joined}.rs");
        if known_files.contains(&as_file) {
            return Some(as_file);
        }
        let as_mod = format!("{joined}/mod.rs");
        if known_files.contains(&as_mod) {
            return Some(as_mod);
        }
    }
    None
}

pub fn matches_glob_pattern(clean_path: &str, pattern: &str) -> bool {
    let clean_pat = normalize_slashes(pattern).trim_matches('/').to_string();
    if !clean_pat.contains('*') {
        return clean_path == clean_pat || clean_path.starts_with(&format!("{clean_pat}/"));
    }
    let path_segs: Vec<&str> = clean_path.split('/').filter(|s| !s.is_empty()).collect();
    let pat_segs: Vec<&str> = clean_pat.split('/').filter(|s| !s.is_empty()).collect();
    glob_segments_match(&path_segs, &pat_segs)
}

fn glob_segments_match(path: &[&str], pat: &[&str]) -> bool {
    if pat.is_empty() {
        return true;
    }
    if pat[0] == "**" {
        if pat.len() == 1 {
            return true;
        }
        for i in 0..=path.len() {
            if glob_segments_match(&path[i..], &pat[1..]) {
                return true;
            }
        }
        return false;
    }
    if path.is_empty() {
        return false;
    }
    if segment_wildcard_match(path[0], pat[0]) {
        glob_segments_match(&path[1..], &pat[1..])
    } else {
        false
    }
}

fn segment_wildcard_match(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn is_barrel_file_name(rel_path: &str) -> bool {
    let clean = normalize_slashes(rel_path);
    let fname = clean.rsplit('/').next().unwrap_or(&clean);
    let stem = fname.split('.').next().unwrap_or("");
    matches!(stem, "index" | "__init__" | "mod")
}

pub fn is_test_file_path(rel_path: &str) -> bool {
    let lower = normalize_slashes(rel_path).to_ascii_lowercase();
    if lower.starts_with("tests/")
        || lower.starts_with("test/")
        || lower.starts_with("__tests__/")
        || lower.contains("/tests/")
        || lower.contains("/test/")
        || lower.contains("/__tests__/")
    {
        return true;
    }
    let fname = lower.rsplit('/').next().unwrap_or(&lower);
    fname.contains(".test.")
        || fname.contains(".tests.")
        || fname.contains(".spec.")
        || fname.contains("_test.")
        || fname.contains("_tests.")
        || fname.contains("_spec.")
}

pub fn is_example_or_doc_path(rel_path: &str) -> bool {
    let clean = normalize_slashes(rel_path);
    clean.starts_with("examples/")
        || clean.starts_with("workflows/")
        || clean.starts_with("spec/")
        || clean.starts_with("docs/")
        || clean.starts_with("benches/")
}

pub fn is_entrypoint_script_path(rel_path: &str) -> bool {
    let clean = normalize_slashes(rel_path);
    clean.starts_with("bin/") || clean.starts_with("scripts/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_relative_and_rust_imports() {
        let mut files = HashSet::new();
        files.insert("src/domain/models.rs".to_string());
        files.insert("src/domain/interfaces/mod.rs".to_string());
        files.insert("src/plumbing/math.ts".to_string());

        assert_eq!(
            resolve_workspace_import_target(
                "src/core/engine.rs",
                "crate::domain::models::Zone",
                &files
            ),
            Some("src/domain/models.rs".to_string())
        );
        assert_eq!(
            resolve_workspace_import_target(
                "src/core/engine.rs",
                "crate::domain::interfaces",
                &files
            ),
            Some("src/domain/interfaces/mod.rs".to_string())
        );
        assert_eq!(
            resolve_workspace_import_target("src/core/app.ts", "../plumbing/math.js", &files),
            Some("src/plumbing/math.ts".to_string())
        );
    }

    #[test]
    fn counts_parent_traversals() {
        assert_eq!(count_parent_traversals("../../../../foo"), 4);
        assert_eq!(count_parent_traversals("../../../foo"), 3);
        assert_eq!(count_parent_traversals("./local"), 0);
    }
}
