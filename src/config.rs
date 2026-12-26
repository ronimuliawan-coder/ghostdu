use crate::fs::entry::{sanitize_control_chars, DeleteSafety, FileEntry, PathCursor};
use crate::fs::exclude::ExcludeMatcher;
use crate::fs::validate_exclude_patterns;
use std::collections::HashSet;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// Maximum accepted size for `config.toml` (64 KiB).
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigSort {
    Size,
    SizeAsc,
    Name,
    Items,
    Age,
    AgeAsc,
}

impl ConfigSort {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "size" => Ok(Self::Size),
            "size-asc" => Ok(Self::SizeAsc),
            "name" => Ok(Self::Name),
            "items" => Ok(Self::Items),
            "age" => Ok(Self::Age),
            "age-asc" => Ok(Self::AgeAsc),
            other => Err(format!(
                "Invalid config sort '{other}': expected size, size-asc, name, items, age, or age-asc"
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CustomSafetyRule {
    pub pattern: String,
    pub safety: DeleteSafety,
    pub label: Option<String>,
    matcher: ExcludeMatcher,
}

impl CustomSafetyRule {
    pub fn matches(&self, path: &Path) -> bool {
        self.matcher.is_excluded(path)
    }

    pub fn display_reason(&self) -> String {
        match &self.label {
            Some(label) if !label.is_empty() => format!("config rule: {label}"),
            _ => format!("config rule: {}", sanitize_control_chars(&self.pattern)),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub apparent_size: Option<bool>,
    pub cross_mounts: Option<bool>,
    pub sort: Option<ConfigSort>,
    pub stale_days: Option<u64>,
    pub mouse: Option<bool>,
    pub exclude: Vec<String>,
    pub rules: Vec<CustomSafetyRule>,
}

/// Pure helper resolving `$XDG_CONFIG_HOME/ghostdu/config.toml` or
/// `$HOME/.config/ghostdu/config.toml`.
pub fn resolve_config_path_from(xdg_config: Option<&Path>, home: Option<&Path>) -> Option<PathBuf> {
    if let Some(xdg) = xdg_config.filter(|p| !p.as_os_str().is_empty()) {
        return Some(xdg.join("ghostdu/config.toml"));
    }
    home.filter(|p| !p.as_os_str().is_empty())
        .map(|h| h.join(".config/ghostdu/config.toml"))
}

pub fn resolve_default_config_path() -> Option<PathBuf> {
    let xdg = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
    let home = std::env::var_os("HOME").map(PathBuf::from);
    resolve_config_path_from(xdg.as_deref(), home.as_deref())
}

/// Loads `config.toml` (bounded to `MAX_CONFIG_BYTES`).
/// A missing default config returns `Config::default()`, whereas a missing
/// explicit `--config PATH` or any parse/validation error returns `Err`.
pub fn load_config(explicit_path: Option<&Path>, no_config: bool) -> Result<Config, String> {
    load_config_with_default(
        explicit_path,
        no_config,
        resolve_default_config_path(),
        &mut std::io::stdin(),
    )
}

fn load_config_with_default(
    explicit_path: Option<&Path>,
    no_config: bool,
    default_path: Option<PathBuf>,
    stdin: &mut dyn Read,
) -> Result<Config, String> {
    if no_config {
        return Ok(Config::default());
    }
    let (path, required) = match explicit_path {
        Some(p) => (p.to_path_buf(), true),
        None => match default_path {
            Some(p) => (p, false),
            None => return Ok(Config::default()),
        },
    };
    // Only explicit stdin may wait for a producer. Keep arbitrary FIFOs
    // nonblocking until we can check the opened file's type.
    if required && path == Path::new("/dev/stdin") {
        return read_config(&path, stdin);
    }
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(&path)
    {
        Ok(file) => file,
        Err(e)
            if !required
                && e.kind() == std::io::ErrorKind::NotFound
                && path
                    .symlink_metadata()
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(Config::default())
        }
        Err(e) => return Err(format!("Cannot open config '{}': {e}", path.display())),
    };
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err(format!("Config '{}' is not a regular file", path.display()));
    }
    read_config(&path, &mut file)
}

fn read_config(path: &Path, reader: &mut dyn Read) -> Result<Config, String> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Cannot read config '{}': {e}", path.display()))?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(format!(
            "Config '{}' exceeds {} byte limit",
            path.display(),
            MAX_CONFIG_BYTES
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("Config '{}' must be valid UTF-8", path.display()))?;
    parse_config(&text).map_err(|err| format!("Config '{}': {err}", path.display()))
}

struct PendingRule {
    pattern: Option<String>,
    safety: Option<DeleteSafety>,
    label: Option<String>,
    seen: HashSet<String>,
}

impl PendingRule {
    fn new() -> Self {
        Self {
            pattern: None,
            safety: None,
            label: None,
            seen: HashSet::new(),
        }
    }

    fn finish(self, line_no: usize) -> Result<CustomSafetyRule, String> {
        let pattern = self
            .pattern
            .ok_or_else(|| format!("line {line_no}: [[rules]] entry missing 'pattern'"))?;
        let safety = self
            .safety
            .ok_or_else(|| format!("line {line_no}: [[rules]] entry missing 'safety'"))?;
        if pattern.starts_with('!') {
            return Err(format!(
                "line {line_no}: [[rules]] pattern must not start with '!'"
            ));
        }
        let matcher = ExcludeMatcher::compile(std::slice::from_ref(&pattern))
            .map_err(|e| format!("line {line_no}: {e}"))?;
        Ok(CustomSafetyRule {
            pattern,
            safety,
            label: self.label,
            matcher,
        })
    }
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_quoted_string(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2) {
        return Err(format!("expected double-quoted string, got '{trimmed}'"));
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('b') => out.push('\x08'),
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('f') => out.push('\x0c'),
                Some('r') => out.push('\r'),
                Some('e') => out.push('\x1b'),
                Some(escape @ ('x' | 'u' | 'U')) => {
                    let digits = match escape {
                        'x' => 2,
                        'u' => 4,
                        _ => 8,
                    };
                    let mut code = 0;
                    for _ in 0..digits {
                        let hex = chars.next().and_then(|c| c.to_digit(16)).ok_or_else(|| {
                            format!("expected {digits} hex digits after '\\{escape}'")
                        })?;
                        code = code * 16 + hex;
                    }
                    out.push(char::from_u32(code).ok_or("invalid Unicode scalar in string")?);
                }
                Some(other) => return Err(format!("unsupported escape '\\{other}'")),
                None => return Err("trailing backslash in string".to_string()),
            }
        } else {
            if ch == '"' || (ch.is_control() && ch != '\t') {
                return Err("unescaped quote or control character in string".to_string());
            }
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_bool(raw: &str) -> Result<bool, String> {
    match raw.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(format!("expected true or false, got '{other}'")),
    }
}

fn parse_positive_u64(raw: &str) -> Result<u64, String> {
    let digits = raw.trim().strip_prefix('+').unwrap_or(raw.trim());
    if digits.starts_with('0') && digits.len() > 1 {
        return Err("leading zero in integer".to_string());
    }
    let value: u64 = raw
        .trim()
        .parse()
        .map_err(|_| format!("expected positive integer, got '{}'", raw.trim()))?;
    if value == 0 {
        return Err("value must be >= 1".to_string());
    }
    Ok(value)
}

fn parse_string_array(raw: &str) -> Result<Vec<String>, String> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
        return Err(format!("expected string array '[...]', got '{trimmed}'"));
    }
    let body = trimmed[1..trimmed.len() - 1].trim();
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in body.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                items.push(parse_quoted_string(&body[start..idx])?);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_quotes {
        return Err("unterminated quote in string array".to_string());
    }
    let tail = body[start..].trim();
    if !tail.is_empty() {
        items.push(parse_quoted_string(tail)?);
    }
    Ok(items)
}

/// Strictly parses `config.toml` (top-level preferences + `[[rules]]` array).
/// Rejects unknown keys (including `yes`), unsupported sections, duplicates,
/// invalid globs, and rules attempting to assign `system` or `user` tiers.
pub fn parse_config(text: &str) -> Result<Config, String> {
    let mut config = Config::default();
    let mut seen_top = HashSet::new();
    let mut current_rule: Option<PendingRule> = None;

    let mut lines = text.lines().enumerate();
    while let Some((idx, raw_line)) = lines.next() {
        let line_no = idx + 1;
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[rules]]" {
            if let Some(pending) = current_rule.take() {
                config.rules.push(pending.finish(line_no)?);
            }
            current_rule = Some(PendingRule::new());
            continue;
        }
        if line.starts_with('[') {
            return Err(format!("line {line_no}: unsupported section '{line}'"));
        }
        let Some((key_raw, val_raw)) = line.split_once('=') else {
            return Err(format!("line {line_no}: expected 'key = value'"));
        };
        let key = key_raw.trim();
        let val = val_raw.trim();

        if let Some(rule) = current_rule.as_mut() {
            if !rule.seen.insert(key.to_string()) {
                return Err(format!("line {line_no}: duplicate rule key '{key}'"));
            }
            match key {
                "pattern" => rule.pattern = Some(parse_quoted_string(val)?),
                "safety" => {
                    let s = parse_quoted_string(val)?;
                    let parsed = match s.as_str() {
                        "safe" => DeleteSafety::Safe,
                        "recheck" => DeleteSafety::Recheck,
                        other => {
                            return Err(format!(
                                "line {line_no}: rule safety '{other}' not allowed (expected 'safe' or 'recheck')"
                            ));
                        }
                    };
                    rule.safety = Some(parsed);
                }
                "label" => {
                    let raw_label = parse_quoted_string(val)?;
                    rule.label = Some(sanitize_control_chars(&raw_label).into_owned());
                }
                other => return Err(format!("line {line_no}: unknown rule key '{other}'")),
            }
            continue;
        }

        if !seen_top.insert(key.to_string()) {
            return Err(format!("line {line_no}: duplicate key '{key}'"));
        }
        match key {
            "apparent_size" => config.apparent_size = Some(parse_bool(val)?),
            "cross_mounts" => config.cross_mounts = Some(parse_bool(val)?),
            "mouse" => config.mouse = Some(parse_bool(val)?),
            "stale_days" => config.stale_days = Some(parse_positive_u64(val)?),
            "sort" => config.sort = Some(ConfigSort::parse(&parse_quoted_string(val)?)?),
            "exclude" => {
                let mut array = val.to_owned();
                if val.starts_with('[') && !val.ends_with(']') {
                    for (_, continuation) in lines.by_ref() {
                        let part = strip_comment(continuation).trim();
                        // Preserve newlines so split basic strings remain invalid.
                        array.push('\n');
                        array.push_str(part);
                        if part.ends_with(']') {
                            break;
                        }
                    }
                }
                let patterns =
                    parse_string_array(&array).map_err(|e| format!("line {line_no}: {e}"))?;
                validate_exclude_patterns(&patterns).map_err(|e| format!("line {line_no}: {e}"))?;
                config.exclude = patterns;
            }
            other => return Err(format!("line {line_no}: unknown config key '{other}'")),
        }
    }

    if let Some(pending) = current_rule.take() {
        config
            .rules
            .push(pending.finish(text.lines().count().max(1))?);
    }
    Ok(config)
}

fn direct_rule<'a>(path: &Path, rules: &'a [CustomSafetyRule]) -> Option<&'a CustomSafetyRule> {
    rules.iter().rev().find(|rule| rule.matches(path))
}

fn ancestor_restriction<'a>(
    path: &Path,
    rules: &'a [CustomSafetyRule],
) -> Option<&'a CustomSafetyRule> {
    path.ancestors().skip(1).find_map(|parent| {
        direct_rule(parent, rules).filter(|rule| rule.safety == DeleteSafety::Recheck)
    })
}

/// Last match per path. A restriction on any enclosing directory takes
/// precedence over a SAFE rule on a child, even outside the scan root.
pub fn match_custom_rule<'a>(
    path: &Path,
    base_safety: DeleteSafety,
    rules: &'a [CustomSafetyRule],
) -> Option<&'a CustomSafetyRule> {
    if base_safety == DeleteSafety::System || rules.is_empty() {
        return None;
    }
    ancestor_restriction(path, rules).or_else(|| direct_rule(path, rules))
}

/// Apply interactive tiers in memory, including on incremental subtree refreshes.
pub fn apply_custom_rules_to_tree(
    root_path: &Path,
    root: &mut FileEntry,
    rules: &[CustomSafetyRule],
) {
    apply_rules(root_path, root, rules, true);
}

/// Unattended cleanup accepts restrictions only. A custom SAFE rule cannot add targets.
pub fn restrict_cleanup(root_path: &Path, root: &mut FileEntry, rules: &[CustomSafetyRule]) {
    apply_rules(root_path, root, rules, false);
}

fn apply_rules(path: &Path, root: &mut FileEntry, rules: &[CustomSafetyRule], allow_safe: bool) {
    if !rules.is_empty() {
        // Check outside the scan once, then carry protection down the tree.
        let inherited = ancestor_restriction(path, rules).is_some();
        apply_node_rules(
            root,
            &mut PathCursor::new(path),
            rules,
            allow_safe,
            inherited,
        );
    }
}

fn apply_node_rules(
    node: &mut FileEntry,
    cursor: &mut PathCursor,
    rules: &[CustomSafetyRule],
    allow_safe: bool,
    inherited: bool,
) {
    let original = node.delete_safety;
    let tier = if inherited {
        Some(DeleteSafety::Recheck)
    } else {
        direct_rule(cursor.as_path(), rules).map(|rule| rule.safety)
    };
    if tier == Some(DeleteSafety::Recheck) {
        node.restrict_cleanup();
    }
    if let Some(safety) = tier {
        if node.delete_safety != DeleteSafety::System
            && (allow_safe || safety == DeleteSafety::Recheck)
        {
            node.delete_safety = safety;
        }
    }
    if node.is_dir {
        let restricted = node.rule_recheck();
        let mut child_safe_bytes = 0u64;
        let mut child_safe_items = 0usize;
        for child in &mut node.children {
            let saved = cursor.push_entry_name(&child.name);
            apply_node_rules(child, cursor, rules, allow_safe, restricted);
            cursor.pop_to(saved);
            child_safe_bytes = child_safe_bytes.saturating_add(child.safe_reclaimable_bytes());
            child_safe_items = child_safe_items.saturating_add(child.safe_items_count());
        }
        node.refresh_rule_flags();
        node.update_safe_totals(child_safe_bytes, child_safe_items);
    } else if node.delete_safety != original {
        // Untouched leaves retain the scanner's hard-link deduplication.
        (node.safe_reclaimable, node.safe_items) = if node.delete_safety == DeleteSafety::Safe {
            (node.reclaimable, 1)
        } else {
            (0, 0)
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::entry::GhostKind;

    #[test]
    fn parses_valid_config_and_enforces_system_invariant() {
        let text = r#"
# user settings
apparent_size = true
cross_mounts = false
mouse = true
stale_days = 45
sort = "size-asc"
exclude = ["*.log", "!keep.log", "a\\b"]

[[rules]]
pattern = "*/my-cache"
safety = "safe"
label = "personal build cache"

[[rules]]
pattern = "*/important-cache"
safety = "recheck"
"#;
        let cfg = parse_config(text).expect("valid config");
        assert_eq!(cfg.apparent_size, Some(true));
        assert_eq!(cfg.cross_mounts, Some(false));
        assert_eq!(cfg.mouse, Some(true));
        assert_eq!(cfg.stale_days, Some(45));
        assert_eq!(cfg.sort, Some(ConfigSort::SizeAsc));
        assert_eq!(cfg.exclude, vec!["*.log", "!keep.log", "a\\b"]);
        assert_eq!(cfg.rules.len(), 2);

        // System path is never downgraded.
        assert!(
            match_custom_rule(Path::new("/etc/my-cache"), DeleteSafety::System, &cfg.rules)
                .is_none()
        );

        let matched = match_custom_rule(
            Path::new("/home/ron/my-cache"),
            DeleteSafety::UserData,
            &cfg.rules,
        )
        .unwrap();
        assert_eq!(matched.safety, DeleteSafety::Safe);
        assert_eq!(
            matched.display_reason(),
            "config rule: personal build cache"
        );
        assert_eq!(
            cfg.rules[1].display_reason(),
            "config rule: */important-cache"
        );

        // Apply to tree and verify safe_reclaimable recomputation.
        let mut root = FileEntry::new_dir("ron", 0, 0, GhostKind::None, DeleteSafety::UserData);
        let cache = FileEntry::new_file(
            "my-cache",
            1024,
            1024,
            false,
            1,
            1,
            GhostKind::None,
            DeleteSafety::UserData,
        );
        let keep = FileEntry::new_file(
            "important-cache",
            512,
            512,
            false,
            1,
            2,
            GhostKind::None,
            DeleteSafety::Safe,
        );
        root.children.push(cache);
        root.children.push(keep);
        apply_custom_rules_to_tree(Path::new("/home/ron"), &mut root, &cfg.rules);
        assert_eq!(root.children[0].delete_safety, DeleteSafety::Safe);
        assert_eq!(root.children[1].delete_safety, DeleteSafety::Recheck);
        assert_eq!(root.safe_reclaimable, 1024);
        assert_eq!(root.safe_items, 1);

        let mut target = FileEntry::new_dir(
            "target",
            1024,
            1024,
            GhostKind::BuildCache,
            DeleteSafety::Safe,
        );
        target.children.push(FileEntry::new_dir(
            "important-cache",
            1024,
            1024,
            GhostKind::BuildCache,
            DeleteSafety::Safe,
        ));
        let path = Path::new("/repo/target");
        restrict_cleanup(path, &mut target, &cfg.rules);
        assert!(target.contains_recheck());
        assert!(
            crate::ops::collect_cleanable_groups_with_options(path, &target, true)
                .iter()
                .all(|g| g.items.is_empty())
        );

        let nested = Path::new("/repo/important-cache/target");
        let mut cache =
            FileEntry::new_dir("target", 42, 42, GhostKind::BuildCache, DeleteSafety::Safe);
        restrict_cleanup(nested, &mut cache, &cfg.rules);
        assert!(
            crate::ops::collect_cleanable_groups_with_options(nested, &cache, true)
                .iter()
                .all(|g| g.items.is_empty())
        );

        // Empty rules are a no-op.
        apply_custom_rules_to_tree(Path::new("/home/ron"), &mut root, &[]);
    }

    #[test]
    fn parses_multiline_arrays_and_basic_string_escapes() {
        let cfg = parse_config(
            r#"
            exclude = [ # project defaults
                "*.l\u006fg", # keep order
                "!keep.log",
                "a#b],\"c",
                "\U0001F600",
            ] # end
            [[rules]]
            pattern = "cache"
            safety = "recheck"
            label = "keep\nthis\tfolder"
        "#,
        )
        .unwrap();
        assert_eq!(cfg.exclude, ["*.log", "!keep.log", "a#b],\"c", "😀"]);
        assert_eq!(
            cfg.rules[0].display_reason(),
            "config rule: keep␊this␉folder"
        );
        assert_eq!(
            parse_quoted_string(r#""\b\t\n\f\r\e\x41""#).unwrap(),
            "\x08\t\n\x0c\r\x1bA"
        );
        for invalid in [
            r#""\u123""#,
            r#""\uD800""#,
            r#""\U00110000""#,
            r#""\u00ZZ""#,
        ] {
            assert!(parse_quoted_string(invalid).is_err());
        }
        for invalid in [
            "exclude = [\n\"a\"\n\"b\"]",
            "exclude = [\n\"a\nb\"]",
            "exclude = [\n\"a\",",
        ] {
            assert!(parse_config(invalid).is_err());
        }
    }

    #[test]
    fn inherited_restriction_wins_over_safe_children_and_preserves_siblings() {
        let rules = parse_config(
            r#"
            [[rules]]
            pattern = "**/protected"
            safety = "recheck"
            [[rules]]
            pattern = "**/target"
            safety = "safe"
        "#,
        )
        .unwrap()
        .rules;
        let mut root = FileEntry::new_dir("ws", 1, 1, GhostKind::None, DeleteSafety::UserData);
        let mut parent =
            FileEntry::new_dir("protected", 1, 2, GhostKind::None, DeleteSafety::UserData);
        let mut target =
            FileEntry::new_dir("target", 1, 3, GhostKind::BuildCache, DeleteSafety::Safe);
        target.reclaimable = 500;
        parent.children.push(target.clone());
        root.children.push(parent);
        root.children.push(FileEntry::new_file(
            "other",
            42,
            42,
            false,
            1,
            4,
            GhostKind::BuildCache,
            DeleteSafety::Safe,
        ));
        let mut duplicate = root.children[1].clone();
        duplicate.name = "duplicate".into();
        duplicate.reclaimable = 0;
        duplicate.safe_reclaimable = 0;
        duplicate.safe_items = 0;
        root.children.push(duplicate);
        let path = Path::new("/ws/protected/target");
        assert_eq!(
            match_custom_rule(path, DeleteSafety::Safe, &rules)
                .unwrap()
                .safety,
            DeleteSafety::Recheck
        );
        for apply in [apply_custom_rules_to_tree, restrict_cleanup] {
            let mut tree = root.clone();
            apply(Path::new("/ws"), &mut tree, &rules);
            assert_eq!(
                (tree.safe_reclaimable_bytes(), tree.safe_items_count()),
                (42, 1)
            );
            assert_eq!(tree.children[0].safe_reclaimable_bytes(), 0);
            assert!(tree.children[0].children[0].rule_recheck());
            let mut nested = target.clone();
            apply(path, &mut nested, &rules);
            assert_eq!(nested.delete_safety, DeleteSafety::Recheck);
            assert_eq!(
                (nested.safe_reclaimable_bytes(), nested.safe_items_count()),
                (0, 0)
            );
        }
    }

    #[test]
    fn rejects_invalid_config_inputs_and_handles_loading() {
        assert!(parse_config(r#"exclude = ["*.rs" "*.md"]"#).is_err());
        assert!(parse_config("stale_days = 01").is_err());
        assert!(parse_config("stale_days = +01").is_err());
        assert!(parse_config("exclude = [\"a\x1bb\"]").is_err());
        for bad in [
            "[unknown]",
            "broken line",
            "yes = true",
            "apparent_size = maybe",
            "stale_days = 0",
            "stale_days = abc",
            "sort = \"bogus\"",
            "sort = unquoted",
            "sort = \"bad\\q\"",
            "sort = \"trail\\",
            "exclude = \"not-array\"",
            "exclude = [\"unterminated",
            "exclude = [\"[bad\"]",
            "apparent_size = true\napparent_size = false",
            "[[rules]]\npattern = \"a\"\nsafety = \"system\"",
            "[[rules]]\npattern = \"!neg\"\nsafety = \"safe\"",
            "[[rules]]\npattern = \"a\"\npattern = \"b\"\nsafety = \"safe\"",
            "[[rules]]\npattern = \"a\"\nextra = \"x\"\nsafety = \"safe\"",
            "[[rules]]\nsafety = \"safe\"",
            "[[rules]]\npattern = \"a\"",
        ] {
            assert!(parse_config(bad).is_err(), "expected error for: {bad}");
        }

        // Empty array and all sort variants parse cleanly.
        let minimal = parse_config("exclude = []\nsort = \"size\"\n# comment\n").unwrap();
        assert!(minimal.exclude.is_empty());
        assert_eq!(ConfigSort::parse("name").unwrap(), ConfigSort::Name);
        assert_eq!(ConfigSort::parse("items").unwrap(), ConfigSort::Items);
        assert_eq!(ConfigSort::parse("age").unwrap(), ConfigSort::Age);
        assert_eq!(ConfigSort::parse("age-asc").unwrap(), ConfigSort::AgeAsc);
        assert!(parse_string_array("[\"a\\\"b\"]").unwrap() == vec!["a\"b"]);

        // Path resolution.
        assert_eq!(
            resolve_config_path_from(Some(Path::new("/cfg")), Some(Path::new("/h"))),
            Some(PathBuf::from("/cfg/ghostdu/config.toml"))
        );
        assert_eq!(
            resolve_config_path_from(None, Some(Path::new("/h"))),
            Some(PathBuf::from("/h/.config/ghostdu/config.toml"))
        );
        assert_eq!(resolve_config_path_from(None, None), None);

        assert!(parse_quoted_string("\"a\\\"").is_err());
        assert!(parse_string_array("[\"unterminated]").is_err());
        assert!(
            load_config_with_default(None, false, None, &mut std::io::empty())
                .unwrap()
                .rules
                .is_empty()
        );

        // Load semantics.
        assert!(load_config(None, true).unwrap().rules.is_empty());
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.toml");
        assert!(load_config(Some(&missing), false).is_err());
        let dangling = dir.path().join("dangling.toml");
        std::os::unix::fs::symlink(&missing, &dangling).unwrap();
        assert!(
            load_config_with_default(None, false, Some(dangling), &mut std::io::empty()).is_err()
        );
        let mut unreadable = std::fs::File::open(dir.path()).unwrap();
        assert!(read_config(dir.path(), &mut unreadable)
            .unwrap_err()
            .contains("Cannot read config"));

        assert!(
            load_config_with_default(None, false, Some(missing), &mut std::io::empty()).is_ok()
        );
        assert!(load_config_with_default(
            None,
            false,
            Some(dir.path().to_owned()),
            &mut std::io::empty()
        )
        .is_err());
        let from_stdin = |mut bytes: &[u8]| {
            load_config_with_default(Some(Path::new("/dev/stdin")), false, None, &mut bytes)
        };
        assert_eq!(from_stdin(b"mouse=true").unwrap().mouse, Some(true));
        assert!(from_stdin(&vec![b' '; MAX_CONFIG_BYTES as usize]).is_ok());
        assert!(from_stdin(&vec![b' '; MAX_CONFIG_BYTES as usize + 1])
            .unwrap_err()
            .contains("exceeds 65536 byte limit"));
        assert!(from_stdin(&[0xff]).is_err());
        let valid = dir.path().join("config.toml");
        std::fs::write(&valid, "stale_days = 14\n").unwrap();
        assert_eq!(
            load_config(Some(&valid), false).unwrap().stale_days,
            Some(14)
        );

        let oversized = dir.path().join("big.toml");
        std::fs::write(&oversized, vec![b' '; (MAX_CONFIG_BYTES + 1) as usize]).unwrap();
        assert!(load_config(Some(&oversized), false).is_err());

        let non_utf8 = dir.path().join("bad.toml");
        std::fs::write(&non_utf8, [0xffu8, 0xfe]).unwrap();
        assert!(load_config(Some(&non_utf8), false).is_err());
    }
}
