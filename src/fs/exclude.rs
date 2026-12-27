use std::path::Path;

/// Validate user-supplied `--exclude` patterns up front so malformed globs fail
/// with a clear usage error before scanning starts.
pub fn validate_exclude_patterns(patterns: &[String]) -> Result<(), String> {
    ExcludeMatcher::compile(patterns).map(|_| ())
}

/// Precompiled ordered exclude matcher combining backward-compatible substring
/// rules with glob (`*`, `?`, `**`, `[...]`, `\x`) and negation (`!`) rules.
/// Rules are evaluated in order with last match winning.
#[derive(Debug, Clone, Default)]
pub(crate) struct ExcludeMatcher {
    rules: Vec<ExcludeRule>,
    pub(super) skip_dir: Option<std::path::PathBuf>,
}

impl ExcludeMatcher {
    pub(crate) fn compile(patterns: &[String]) -> Result<Self, String> {
        let rules = patterns
            .iter()
            .map(|p| parse_exclude_rule(p))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            rules,
            skip_dir: None,
        })
    }

    pub(crate) fn is_excluded(&self, path: &Path) -> bool {
        // A private snapshot store is an exact filesystem path. Never treat
        // its bytes as a user glob or let a negated rule re-include it.
        if self
            .skip_dir
            .as_ref()
            .is_some_and(|dir| dir.as_os_str() == path.as_os_str())
        {
            return true;
        }
        if self.rules.is_empty() {
            return false;
        }
        let path_str = path.to_string_lossy();
        let basename = path
            .file_name()
            .map(|name| name.to_string_lossy())
            .unwrap_or_default();
        let mut excluded = false;
        for rule in &self.rules {
            if rule.matches(&path_str, &basename) {
                excluded = !rule.negated;
            }
        }
        excluded
    }
}

#[derive(Debug, Clone)]
struct ExcludeRule {
    negated: bool,
    kind: RuleKind,
}

#[derive(Debug, Clone)]
enum RuleKind {
    Substring(String),
    Glob {
        tokens: Vec<GlobToken>,
        match_basename: bool,
    },
}

#[derive(Debug, Clone)]
enum GlobToken {
    Literal(char),
    AnyChar,
    Star,
    DoubleStar,
    DoubleStarSlash,
    Class {
        negated: bool,
        items: Vec<ClassItem>,
    },
}

#[derive(Debug, Clone, Copy)]
enum ClassItem {
    Single(char),
    Range(char, char),
}

impl ExcludeRule {
    fn matches(&self, path_str: &str, basename: &str) -> bool {
        match &self.kind {
            RuleKind::Substring(needle) => path_str.contains(needle.as_str()),
            RuleKind::Glob {
                tokens,
                match_basename: true,
            } => dp_match(tokens, basename),
            RuleKind::Glob { tokens, .. } => dp_match(tokens, path_str),
        }
    }
}

fn has_glob_syntax(body: &str) -> bool {
    body.chars().any(|c| matches!(c, '*' | '?' | '[' | '\\'))
}

fn parse_exclude_rule(raw: &str) -> Result<ExcludeRule, String> {
    if raw.is_empty() {
        return Err("Invalid --exclude pattern: pattern must not be empty".to_string());
    }
    let (negated, body) = match raw.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, raw),
    };
    if body.is_empty() {
        return Err("Invalid --exclude pattern '!': negated pattern must not be empty".to_string());
    }
    if !has_glob_syntax(body) {
        return Ok(ExcludeRule {
            negated,
            kind: RuleKind::Substring(body.to_string()),
        });
    }
    let anchored = body.starts_with('/');
    let (mut tokens, has_slash) = parse_glob_tokens(body)?;
    let match_basename = !anchored && !has_slash;
    // Match unanchored path-style globs after any `/` boundary in a single DP pass
    // rather than retrying every path suffix.
    if !anchored && !match_basename && !matches!(tokens.first(), Some(GlobToken::DoubleStarSlash)) {
        tokens.insert(0, GlobToken::DoubleStarSlash);
    }
    Ok(ExcludeRule {
        negated,
        kind: RuleKind::Glob {
            tokens,
            match_basename,
        },
    })
}

fn parse_glob_tokens(pattern: &str) -> Result<(Vec<GlobToken>, bool), String> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    let mut has_slash = false;

    while i < chars.len() {
        match chars[i] {
            '\\' => {
                i += 1;
                let Some(&escaped) = chars.get(i) else {
                    return Err(format!(
                        "Invalid --exclude pattern '{pattern}': trailing backslash"
                    ));
                };
                has_slash |= escaped == '/';
                tokens.push(GlobToken::Literal(escaped));
                i += 1;
            }
            '*' => {
                let start = i;
                while i < chars.len() && chars[i] == '*' {
                    i += 1;
                }
                if i - start >= 2 {
                    if i < chars.len() && chars[i] == '/' {
                        has_slash = true;
                        i += 1;
                        tokens.push(GlobToken::DoubleStarSlash);
                    } else {
                        tokens.push(GlobToken::DoubleStar);
                    }
                } else {
                    tokens.push(GlobToken::Star);
                }
            }
            '?' => {
                tokens.push(GlobToken::AnyChar);
                i += 1;
            }
            '[' => {
                let (token, next) = parse_char_class(pattern, &chars, i + 1)?;
                tokens.push(token);
                i = next;
            }
            c => {
                has_slash |= c == '/';
                tokens.push(GlobToken::Literal(c));
                i += 1;
            }
        }
    }
    Ok((tokens, has_slash))
}

fn parse_char_class(
    pattern: &str,
    chars: &[char],
    mut i: usize,
) -> Result<(GlobToken, usize), String> {
    let negated = match chars.get(i) {
        Some('!' | '^') => {
            i += 1;
            true
        }
        _ => false,
    };
    let mut items = Vec::new();
    while i < chars.len() {
        if chars[i] == ']' && !items.is_empty() {
            return Ok((GlobToken::Class { negated, items }, i + 1));
        }
        let first = next_class_char(pattern, chars, &mut i)?;
        if chars.get(i) == Some(&'-') && chars.get(i + 1).is_some_and(|&c| c != ']') {
            i += 1;
            let last = next_class_char(pattern, chars, &mut i)?;
            if first > last {
                return Err(format!(
                    "Invalid --exclude pattern '{pattern}': reversed character range '{first}-{last}'"
                ));
            }
            items.push(ClassItem::Range(first, last));
        } else {
            items.push(ClassItem::Single(first));
        }
    }
    Err(format!(
        "Invalid --exclude pattern '{pattern}': unclosed character class"
    ))
}

fn next_class_char(pattern: &str, chars: &[char], i: &mut usize) -> Result<char, String> {
    let ch = chars[*i];
    *i += 1;
    if ch == '\\' {
        let Some(&escaped) = chars.get(*i) else {
            return Err(format!(
                "Invalid --exclude pattern '{pattern}': trailing backslash in character class"
            ));
        };
        *i += 1;
        Ok(escaped)
    } else {
        Ok(ch)
    }
}

fn class_matches(items: &[ClassItem], negated: bool, ch: char) -> bool {
    let hit = items.iter().any(|item| match *item {
        ClassItem::Single(c) => ch == c,
        ClassItem::Range(lo, hi) => (lo..=hi).contains(&ch),
    });
    if negated {
        !hit
    } else {
        hit
    }
}

/// Polynomial `O(tokens * chars)` glob matcher immune to backtracking blowup.
fn dp_match(tokens: &[GlobToken], text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut prev = vec![false; n + 1];
    let mut cur = vec![false; n + 1];
    prev[0] = true;

    for token in tokens {
        cur.fill(false);
        match token {
            GlobToken::Literal(expected) => {
                for j in 1..=n {
                    cur[j] = prev[j - 1] && chars[j - 1] == *expected;
                }
            }
            GlobToken::AnyChar => {
                for j in 1..=n {
                    cur[j] = prev[j - 1] && chars[j - 1] != '/';
                }
            }
            GlobToken::Star => {
                cur[0] = prev[0];
                for j in 1..=n {
                    cur[j] = prev[j] || (cur[j - 1] && chars[j - 1] != '/');
                }
            }
            GlobToken::DoubleStar => {
                cur[0] = prev[0];
                for j in 1..=n {
                    cur[j] = prev[j] || cur[j - 1];
                }
            }
            GlobToken::DoubleStarSlash => {
                cur[0] = prev[0];
                let mut seen_prev = prev[0];
                for j in 1..=n {
                    cur[j] = prev[j] || (chars[j - 1] == '/' && seen_prev);
                    seen_prev |= prev[j];
                }
            }
            GlobToken::Class { negated, items } => {
                for j in 1..=n {
                    cur[j] = prev[j - 1]
                        && chars[j - 1] != '/'
                        && class_matches(items, *negated, chars[j - 1]);
                }
            }
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[n]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pats(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn substring_and_empty_patterns_preserve_backward_compatibility() {
        let empty = ExcludeMatcher::compile(&[]).unwrap();
        assert!(!empty.is_excluded(Path::new("/home/ron/file.log")));

        let sub = ExcludeMatcher::compile(&pats(&["node_modules"])).unwrap();
        assert!(sub.is_excluded(Path::new("/home/ron/app/node_modules")));
        assert!(sub.is_excluded(Path::new("/home/ron/my_node_modules_backup")));
        assert!(!sub.is_excluded(Path::new("/home/ron/app/src/main.rs")));

        assert!(validate_exclude_patterns(&pats(&["target"])).is_ok());
        assert!(validate_exclude_patterns(&pats(&[""])).is_err());
        assert!(validate_exclude_patterns(&pats(&["!"])).is_err());
        assert!(validate_exclude_patterns(&pats(&["foo\\"])).is_err());
        assert!(validate_exclude_patterns(&pats(&["[abc"])).is_err());
        assert!(validate_exclude_patterns(&pats(&["[z-a]"])).is_err());
        assert!(validate_exclude_patterns(&pats(&["[a\\"])).is_err());
    }

    #[test]
    fn globs_support_wildcards_classes_escapes_and_anchoring() {
        let m = ExcludeMatcher::compile(&pats(&["*.log"])).unwrap();
        assert!(m.is_excluded(Path::new("/home/ron/notes.log")));
        assert!(m.is_excluded(Path::new("/home/ron/dir/app.log")));
        assert!(!m.is_excluded(Path::new("/home/ron/notes.log.bak")));

        let double_star = ExcludeMatcher::compile(&pats(&["**/node_modules", "build/**"])).unwrap();
        assert!(double_star.is_excluded(Path::new("/home/ron/proj/node_modules")));
        assert!(double_star.is_excluded(Path::new("node_modules")));
        assert!(!double_star.is_excluded(Path::new("/home/ron/my_node_modules")));
        assert!(double_star.is_excluded(Path::new("/home/ron/proj/build/out/app")));
        assert!(double_star.is_excluded(Path::new("build/a.o")));

        let anchored = ExcludeMatcher::compile(&pats(&["/tmp/*.tmp"])).unwrap();
        assert!(anchored.is_excluded(Path::new("/tmp/a.tmp")));
        assert!(!anchored.is_excluded(Path::new("/home/ron/tmp/a.tmp")));
        assert!(!anchored.is_excluded(Path::new("/tmp/sub/a.tmp")));

        let rel_path = ExcludeMatcher::compile(&pats(&["cache/?.bin"])).unwrap();
        assert!(rel_path.is_excluded(Path::new("/home/ron/cache/a.bin")));
        assert!(rel_path.is_excluded(Path::new("/home/ron/cache/é.bin")));
        assert!(!rel_path.is_excluded(Path::new("/home/ron/cache/ab.bin")));

        let classes = ExcludeMatcher::compile(&pats(&[
            "file[0-9].txt",
            "log[!a-z].dat",
            r"\!keep",
            r"[]a]",
        ]))
        .unwrap();
        assert!(classes.is_excluded(Path::new("/d/file7.txt")));
        assert!(!classes.is_excluded(Path::new("/d/filea.txt")));
        assert!(classes.is_excluded(Path::new("/d/log9.dat")));
        assert!(!classes.is_excluded(Path::new("/d/logb.dat")));
        assert!(classes.is_excluded(Path::new("/d/!keep")));
        assert!(classes.is_excluded(Path::new("/d/]")));
        assert!(classes.is_excluded(Path::new("/d/a")));
    }

    #[test]
    fn negation_uses_last_match_wins_semantics() {
        let m =
            ExcludeMatcher::compile(&pats(&["*.log", "!important.log", "important.log"])).unwrap();
        assert!(m.is_excluded(Path::new("/var/app/debug.log")));
        assert!(m.is_excluded(Path::new("/var/app/important.log")));

        let reinclude = ExcludeMatcher::compile(&pats(&["*.log", "!important.log"])).unwrap();
        assert!(reinclude.is_excluded(Path::new("/var/app/debug.log")));
        assert!(!reinclude.is_excluded(Path::new("/var/app/important.log")));

        let only_neg = ExcludeMatcher::compile(&pats(&["!important.log"])).unwrap();
        assert!(!only_neg.is_excluded(Path::new("/var/app/important.log")));
        assert!(!only_neg.is_excluded(Path::new("/var/app/other.txt")));

        let escaped_class = ExcludeMatcher::compile(&pats(&[r"[\]a]"])).unwrap();
        assert!(escaped_class.is_excluded(Path::new("/d/]")));
        assert!(escaped_class.is_excluded(Path::new("/d/a")));
    }
}
