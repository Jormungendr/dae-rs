// SPDX-License-Identifier: AGPL-3.0-only
//! Multi-file `.dae` `include { ... }` DFS merger with containment, cycle, permission, and glob support.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Component, Path, PathBuf};

use crate::ast::{Item, Section, SectionOrigin};
use crate::parser::{SyntaxError, parse_str_named};

/// Options controlling multi-file `.dae` loading and merging.
#[derive(Clone, Debug, Default)]
pub struct MergeOptions {
    /// Enforce `mode & 0o037 == 0` (not group-writable and not world-accessible).
    pub check_permissions: bool,
    /// Optional in-memory content overrides keyed by canonicalized path (used by `validate` / API dry-run).
    pub overrides: BTreeMap<PathBuf, String>,
}

/// Output of [`merge_config_file`].
#[derive(Clone, Debug)]
pub struct MergedConfigAst {
    pub sections: Vec<Section>,
    pub loaded_files: Vec<PathBuf>,
    pub origins: BTreeMap<String, Vec<SectionOrigin>>,
}

/// Loads `entry_path`, recursively resolves all `include { ... }` blocks, and merges sections in order.
pub fn merge_config_file(
    entry_path: &Path,
    opts: &MergeOptions,
) -> Result<MergedConfigAst, SyntaxError> {
    let canonical_entry = std::fs::canonicalize(entry_path).map_err(|e| SyntaxError::Include {
        file: entry_path.display().to_string(),
        message: format!("failed to resolve entry config path: {e}"),
    })?;
    let entry_dir = canonical_entry
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| SyntaxError::Include {
            file: canonical_entry.display().to_string(),
            message: "entry config path has no parent directory".to_owned(),
        })?;

    let mut state = MergerState {
        entry_dir,
        opts,
        active_stack: Vec::new(),
        loaded_set: BTreeSet::new(),
        loaded_files: Vec::new(),
        section_order: Vec::new(),
        merged_items: BTreeMap::new(),
        origins: BTreeMap::new(),
    };
    state.dfs_load(&canonical_entry)?;

    let mut sections = Vec::with_capacity(state.section_order.len());
    for name in state.section_order {
        if name == "include" {
            continue;
        }
        let items = state.merged_items.remove(&name).unwrap_or_default();
        sections.push(Section {
            name,
            items,
            start_line: 1,
            end_line: 1,
        });
    }

    Ok(MergedConfigAst {
        sections,
        loaded_files: state.loaded_files,
        origins: state.origins,
    })
}

struct MergerState<'a> {
    entry_dir: PathBuf,
    opts: &'a MergeOptions,
    active_stack: Vec<PathBuf>,
    loaded_set: BTreeSet<PathBuf>,
    loaded_files: Vec<PathBuf>,
    section_order: Vec<String>,
    merged_items: BTreeMap<String, Vec<Item>>,
    origins: BTreeMap<String, Vec<SectionOrigin>>,
}

impl MergerState<'_> {
    fn dfs_load(&mut self, path: &Path) -> Result<(), SyntaxError> {
        let label = path.display().to_string();
        if self.active_stack.iter().any(|p| p == path) {
            return Err(SyntaxError::Include {
                file: label,
                message: "circular include is not allowed".to_owned(),
            });
        }
        if path.extension().and_then(|s| s.to_str()) != Some("dae") {
            return Err(SyntaxError::Include {
                file: label,
                message: "config filename must end with `.dae`".to_owned(),
            });
        }
        if !path.starts_with(&self.entry_dir) {
            return Err(SyntaxError::Include {
                file: label,
                message: format!(
                    "included file must reside under entry directory `{}`",
                    self.entry_dir.display()
                ),
            });
        }

        let meta = std::fs::metadata(path).map_err(|e| SyntaxError::Include {
            file: label.clone(),
            message: format!("failed to stat config file: {e}"),
        })?;
        if meta.is_dir() {
            return Err(SyntaxError::Include {
                file: label,
                message: "cannot include a directory directly".to_owned(),
            });
        }
        if self.opts.check_permissions {
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o037) != 0 {
                return Err(SyntaxError::Include {
                    file: label,
                    message: format!(
                        "permissions {mode:04o} are too open; suggest 0640 or 0600"
                    ),
                });
            }
        }

        if !self.loaded_set.insert(path.to_path_buf()) {
            return Err(SyntaxError::Include {
                file: label,
                message: "duplicate or circular include detected".to_owned(),
            });
        }
        self.loaded_files.push(path.to_path_buf());
        self.active_stack.push(path.to_path_buf());

        let content = if let Some(override_src) = self.opts.overrides.get(path) {
            override_src.clone()
        } else {
            std::fs::read_to_string(path).map_err(|e| SyntaxError::Include {
                file: label.clone(),
                message: format!("failed to read file: {e}"),
            })?
        };

        let file_sections = parse_str_named(&label, &content)?;
        let mut child_patterns = Vec::new();

        for sec in file_sections {
            self.origins
                .entry(sec.name.clone())
                .or_default()
                .push(SectionOrigin {
                    file: label.clone(),
                    start_line: sec.start_line,
                    end_line: sec.end_line,
                });

            if sec.name == "include" {
                for item in sec.items {
                    match item {
                        Item::Param(p) if p.key.is_empty() && p.and_functions.is_empty() => {
                            child_patterns.push(p.val);
                        }
                        other => {
                            return Err(SyntaxError::Include {
                                file: label,
                                message: format!("invalid item inside `include`: {other:?}"),
                            });
                        }
                    }
                }
            } else {
                if !self.merged_items.contains_key(&sec.name) {
                    self.section_order.push(sec.name.clone());
                }
                let dst = self.merged_items.entry(sec.name).or_default();
                merge_section_items(dst, sec.items);
            }
        }

        for pat in child_patterns {
            let full_pat = if Path::new(&pat).is_absolute() {
                PathBuf::from(pat)
            } else {
                self.entry_dir.join(pat)
            };
            let matches = expand_dae_glob(&full_pat, &label)?;
            for child in matches {
                let canon_child =
                    std::fs::canonicalize(&child).map_err(|e| SyntaxError::Include {
                        file: child.display().to_string(),
                        message: format!("failed to resolve included path: {e}"),
                    })?;
                self.dfs_load(&canon_child)?;
            }
        }

        let _ = self.active_stack.pop();
        Ok(())
    }
}

/// Merges `incoming` items into `dst`, recursively merging nested sub-sections with matching names
/// (e.g. `dns { upstream { ... } }` across split files).
fn merge_section_items(dst: &mut Vec<Item>, incoming: Vec<Item>) {
    for item in incoming {
        match item {
            Item::Section(in_sec) => {
                if let Some(Item::Section(existing)) = dst
                    .iter_mut()
                    .find(|it| matches!(it, Item::Section(s) if s.name == in_sec.name))
                {
                    merge_section_items(&mut existing.items, in_sec.items);
                } else {
                    dst.push(Item::Section(in_sec));
                }
            }
            Item::Param(in_param) if !in_param.key.is_empty() && in_param.key != "filter" => {
                if let Some(Item::Param(existing)) = dst.iter_mut().find(
                    |it| matches!(it, Item::Param(p) if p.key == in_param.key),
                ) {
                    *existing = in_param;
                } else {
                    dst.push(Item::Param(in_param));
                }
            }
            other => dst.push(other),
        }
    }
}

/// Pure-Rust deterministic glob expander supporting `*` and `?` wildcards per path segment.
fn expand_dae_glob(pattern: &Path, requester: &str) -> Result<Vec<PathBuf>, SyntaxError> {
    let pat_str = pattern.to_string_lossy();
    if !pat_str.contains('*') && !pat_str.contains('?') {
        if pattern.exists() {
            return Ok(vec![pattern.to_path_buf()]);
        }
        return Err(SyntaxError::Include {
            file: requester.to_owned(),
            message: format!("included file `{}` does not exist", pattern.display()),
        });
    }

    let mut current_dirs = Vec::new();
    let mut components = pattern.components().peekable();
    if matches!(components.peek(), Some(Component::RootDir)) {
        let _ = components.next();
        current_dirs.push(PathBuf::from("/"));
    } else {
        current_dirs.push(PathBuf::from("."));
    }

    let remaining: Vec<String> = components
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();

    for (idx, seg) in remaining.iter().enumerate() {
        let is_last = idx + 1 == remaining.len();
        let has_wild = seg.contains('*') || seg.contains('?');
        let mut next_paths = Vec::new();

        for base in &current_dirs {
            if !has_wild {
                let candidate = base.join(seg);
                if candidate.exists() {
                    next_paths.push(candidate);
                }
                continue;
            }
            let Ok(read_dir) = std::fs::read_dir(base) else {
                continue;
            };
            let mut entries: Vec<PathBuf> = read_dir
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|name| wildcard_match(seg, name))
                })
                .collect();
            entries.sort();
            for entry in entries {
                if is_last {
                    if entry.is_file() && entry.extension().and_then(|e| e.to_str()) == Some("dae") {
                        next_paths.push(entry);
                    }
                } else if entry.is_dir() {
                    next_paths.push(entry);
                }
            }
        }
        current_dirs = next_paths;
    }

    current_dirs.sort();
    Ok(current_dirs)
}

fn wildcard_match(pat: &str, text: &str) -> bool {
    let p = pat.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}
