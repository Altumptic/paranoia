//! Deterministic, git-friendly directory export and import for the function
//! knowledge base (`memory.redb`).
//!
//! Layout inside the export directory:
//!
//! - `manifest.json` — format identifier (`paranoia-kb-git/1`) and counts;
//! - `sources/<sha256>.json` — source file metadata (`SourceInfo`);
//! - `functions/<identity_hex>.json` — one pretty-printed [`KnownFunction`] per file.
//!
//! Analysts can commit this directory to a local or private git repository and merge
//! independent edits per function without touching binary code or raw strings.
//!
//! Export writes only into an empty place or a previous export (`manifest.json` with
//! this format), and removes only files that this knowledge base itself wrote there
//! earlier: a colleague's files that were pulled but not imported stay.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use paranoia_core::memory::KnownFunction;
use serde::{Deserialize, Serialize};

use crate::knowledge::{Knowledge, SourceInfo};
use crate::{Error, Result};

pub const GIT_SYNC_FORMAT: &str = "paranoia-kb-git/1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncManifest {
    pub format: String,
    pub functions: usize,
    pub sources: usize,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct SyncExportStats {
    pub functions: usize,
    pub sources: usize,
    pub removed_stale: usize,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct SyncImportStats {
    pub added: usize,
    pub updated: usize,
    pub merged: usize,
    pub sources_seen: usize,
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Stable file stem for one remembered function (matches `knowledge.rs` identity).
fn function_key(k: &KnownFunction) -> u64 {
    let exact = k.print.exact ^ k.print.size as u64;
    fnv1a(k.name.as_bytes()) ^ exact.rotate_left(17)
}

fn sanitize_filename(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
    if cleaned.is_empty() {
        format!("{:016x}", fnv1a(raw.as_bytes()))
    } else {
        cleaned
    }
}

/// Refuses a directory that is not a previous export and already holds files that
/// export would mix with.
fn check_export_target(dir: &Path) -> Result<()> {
    let refuse =
        |why: String| Err(Error::Db(format!("not exporting to {}: {why}; use an empty directory or a previous export", dir.display())));
    match std::fs::read_to_string(dir.join("manifest.json")) {
        Ok(text) => match serde_json::from_str::<SyncManifest>(&text) {
            Ok(m) if m.format == GIT_SYNC_FORMAT => Ok(()),
            _ => refuse(format!("its manifest.json is not a `{GIT_SYNC_FORMAT}` manifest")),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            for sub in ["functions", "sources"] {
                let Ok(rd) = std::fs::read_dir(dir.join(sub)) else { continue };
                if rd.filter_map(|e| e.ok()).any(|e| e.path().extension().is_some_and(|x| x == "json")) {
                    return refuse(format!("`{sub}` has .json files and there is no manifest.json"));
                }
            }
            Ok(())
        }
        Err(e) => refuse(format!("manifest.json cannot be read ({e})")),
    }
}

/// Removes the files in `previous` (paths this export wrote earlier) that are not in `keep`.
fn prune_stale(dir: &Path, previous: &BTreeSet<String>, keep: &BTreeSet<String>) -> Result<usize> {
    let mut removed = 0;
    for name in previous.difference(keep) {
        match std::fs::remove_file(dir.join(name)) {
            Ok(()) => removed += 1,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::Db(e.to_string())),
        }
    }
    Ok(removed)
}

/// Merges `incoming` into `existing`, keeping non-empty annotations from both sides.
/// Returns `(merged_function, changed)`.
fn merge_known(existing: &KnownFunction, incoming: &KnownFunction) -> (KnownFunction, bool) {
    let mut out = existing.clone();
    let mut changed = false;

    if out.comment.as_deref().unwrap_or("").trim().is_empty() && !incoming.comment.as_deref().unwrap_or("").trim().is_empty() {
        out.comment = incoming.comment.clone();
        changed = true;
    }
    if out.proto.as_deref().unwrap_or("").trim().is_empty() && !incoming.proto.as_deref().unwrap_or("").trim().is_empty() {
        out.proto = incoming.proto.clone();
        changed = true;
    }
    for (k, v) in &incoming.var_names {
        if !out.var_names.contains_key(k) {
            out.var_names.insert(k.clone(), v.clone());
            changed = true;
        }
    }
    for (k, v) in &incoming.var_types {
        if !out.var_types.contains_key(k) {
            out.var_types.insert(k.clone(), v.clone());
            changed = true;
        }
    }
    for (off, text) in &incoming.comments {
        if !out.comments.iter().any(|(o, _)| o == off) {
            out.comments.push((*off, text.clone()));
            changed = true;
        }
    }
    out.comments.sort_by_key(|(o, _)| *o);

    if out.types.trim().is_empty() && !incoming.types.trim().is_empty() {
        out.types = incoming.types.clone();
        changed = true;
    } else if !incoming.types.trim().is_empty() && !out.types.contains(incoming.types.trim()) {
        out.types = format!("{}\n\n{}", out.types.trim_end(), incoming.types.trim());
        changed = true;
    }

    (out, changed)
}

impl Knowledge {
    /// Exports every remembered function and source record into a deterministic,
    /// git-friendly directory layout (`manifest.json`, `sources/`, `functions/`).
    pub fn export_dir(&self, dir: impl AsRef<Path>) -> Result<SyncExportStats> {
        let dir = dir.as_ref();
        check_export_target(dir)?;
        let sources_dir = dir.join("sources");
        let funcs_dir = dir.join("functions");
        std::fs::create_dir_all(&sources_dir).map_err(|e| Error::Db(e.to_string()))?;
        std::fs::create_dir_all(&funcs_dir).map_err(|e| Error::Db(e.to_string()))?;

        let all = self.all()?;
        let stats = self.stats()?;
        let mut sorted_sources: Vec<SourceInfo> = stats.sources;
        sorted_sources.sort_by(|a, b| a.sha256.cmp(&b.sha256));

        // Written first, so an export that stops halfway can be run again.
        let manifest = SyncManifest { format: GIT_SYNC_FORMAT.into(), functions: all.len(), sources: sorted_sources.len() };
        let mtext = serde_json::to_string_pretty(&manifest)?;
        std::fs::write(dir.join("manifest.json"), format!("{mtext}\n")).map_err(|e| Error::Db(e.to_string()))?;

        let target = std::fs::canonicalize(dir).map_err(|e| Error::Db(e.to_string()))?.to_string_lossy().into_owned();
        let previous = self.written_to(&target)?;

        let mut written = BTreeSet::new();
        for k in &all {
            let fname = format!("{:016x}.json", function_key(k));
            let text = serde_json::to_string_pretty(k)?;
            std::fs::write(funcs_dir.join(&fname), format!("{text}\n")).map_err(|e| Error::Db(e.to_string()))?;
            written.insert(format!("functions/{fname}"));
        }

        for s in &sorted_sources {
            let fname = format!("{}.json", sanitize_filename(&s.sha256));
            let text = serde_json::to_string_pretty(s)?;
            std::fs::write(sources_dir.join(&fname), format!("{text}\n")).map_err(|e| Error::Db(e.to_string()))?;
            written.insert(format!("sources/{fname}"));
        }

        let removed_stale = prune_stale(dir, &previous, &written)?;
        self.record_written(&target, &written)?;

        Ok(SyncExportStats { functions: all.len(), sources: sorted_sources.len(), removed_stale })
    }

    /// Imports and merges a git-friendly directory written by [`Knowledge::export_dir`].
    /// Refuses directories with an unsupported format version.
    pub fn import_dir(&self, dir: impl AsRef<Path>) -> Result<SyncImportStats> {
        let dir = dir.as_ref();
        let manifest_path = dir.join("manifest.json");
        let manifest_text =
            std::fs::read_to_string(&manifest_path).map_err(|e| Error::Db(format!("reading {}: {e}", manifest_path.display())))?;
        let manifest: SyncManifest = serde_json::from_str(&manifest_text)?;
        if manifest.format != GIT_SYNC_FORMAT {
            return Err(Error::Db(format!("unsupported knowledge base sync format `{}` (expected `{GIT_SYNC_FORMAT}`)", manifest.format)));
        }

        let mut existing: BTreeMap<u64, KnownFunction> = self.all()?.into_iter().map(|k| (function_key(&k), k)).collect();
        let mut to_learn: Vec<KnownFunction> = Vec::new();
        let mut out = SyncImportStats::default();

        let funcs_dir = dir.join("functions");
        if funcs_dir.is_dir() {
            let mut paths: Vec<_> = std::fs::read_dir(&funcs_dir)
                .map_err(|e| Error::Db(e.to_string()))?
                .filter_map(|e| e.ok().map(|x| x.path()))
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
                .collect();
            paths.sort();
            for p in paths {
                let text = std::fs::read_to_string(&p).map_err(|e| Error::Db(format!("reading {}: {e}", p.display())))?;
                let incoming: KnownFunction = serde_json::from_str(&text)?;
                let key = function_key(&incoming);
                if let Some(prev) = existing.get(&key) {
                    let (merged, changed) = merge_known(prev, &incoming);
                    if changed {
                        existing.insert(key, merged.clone());
                        to_learn.push(merged);
                        out.merged += 1;
                    }
                } else {
                    existing.insert(key, incoming.clone());
                    to_learn.push(incoming);
                    out.added += 1;
                }
            }
        }

        if !to_learn.is_empty() {
            let s = self.learn(&to_learn)?;
            out.updated = s.updated;
        }

        let sources_dir = dir.join("sources");
        if sources_dir.is_dir() {
            let count = std::fs::read_dir(&sources_dir)
                .map_err(|e| Error::Db(e.to_string()))?
                .filter_map(|e| e.ok())
                .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("json"))
                .count();
            out.sources_seen = count;
        }

        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use paranoia_core::memory::Fingerprint;

    fn sample_fn(name: &str, exact: u64, comment: Option<&str>, var: Option<(&str, &str)>, proto: Option<&str>) -> KnownFunction {
        let mut var_names = BTreeMap::new();
        if let Some((k, v)) = var {
            var_names.insert(k.to_string(), v.to_string());
        }
        KnownFunction {
            name: name.into(),
            comment: comment.map(str::to_string),
            var_names,
            var_types: BTreeMap::new(),
            proto: proto.map(str::to_string),
            types: String::new(),
            comments: Vec::new(),
            calls: Vec::new(),
            print: Fingerprint {
                size: 80,
                instructions: 24,
                blocks: 3,
                edges: 4,
                back_edges: 0,
                calls: 1,
                exact,
                shape: exact ^ 3,
                minhash: (0..64).collect(),
                anchors: vec![1, 2],
            },
            source: "sample.exe".into(),
            source_sha256: "abc123".into(),
        }
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("paranoia-sync-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn export_leaves_a_directory_that_is_not_an_export_alone() {
        let base = scratch("foreign");
        let kb = Knowledge::open(base.join("kb.redb")).unwrap();
        kb.learn(&[sample_fn("f", 1, None, None, None)]).unwrap();
        for (name, sub) in [("a", "functions"), ("b", "sources")] {
            let project = base.join(name);
            std::fs::create_dir_all(project.join(sub)).unwrap();
            std::fs::write(project.join(sub).join("mine.json"), "{}").unwrap();
            assert!(kb.export_dir(&project).is_err());
            assert!(project.join(sub).join("mine.json").exists());
            assert!(!project.join("manifest.json").exists());
        }
        // Someone else's manifest.json.
        let web = base.join("web");
        std::fs::create_dir_all(&web).unwrap();
        std::fs::write(web.join("manifest.json"), r#"{"name":"app"}"#).unwrap();
        assert!(kb.export_dir(&web).is_err());
        assert_eq!(std::fs::read_to_string(web.join("manifest.json")).unwrap(), r#"{"name":"app"}"#);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn export_prunes_only_what_it_wrote() {
        let base = scratch("prune");
        let kb = Knowledge::open(base.join("kb.redb")).unwrap();
        let mut gone = sample_fn("gone", 7, None, None, None);
        gone.source_sha256 = "dead".into();
        kb.learn(&[sample_fn("stays", 1, None, None, None), gone]).unwrap();
        let repo = base.join("repo");
        kb.export_dir(&repo).unwrap();
        // A colleague's files, pulled into the repository but not imported.
        let theirs = [repo.join("functions/00000000000000aa.json"), repo.join("sources/feed.json"), repo.join("functions/notes.json")];
        for f in &theirs {
            std::fs::write(f, "{}").unwrap();
        }
        assert_eq!(kb.forget_source("dead").unwrap(), 1);
        let again = kb.export_dir(&repo).unwrap();
        assert_eq!(again.removed_stale, 2, "the forgotten function and its source");
        assert!(theirs.iter().all(|f| f.exists()));
        assert_eq!(std::fs::read_dir(repo.join("functions")).unwrap().count(), 3);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn two_analysts_sync_and_merge_without_data_loss() {
        let base = std::env::temp_dir().join(format!("paranoia-sync-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let kb_a = Knowledge::open(base.join("a.redb")).unwrap();
        let kb_b = Knowledge::open(base.join("b.redb")).unwrap();
        let repo = base.join("git-kb");

        let f_a = sample_fn("parse_packet", 42, Some("parses header"), Some(("a1", "buf")), None);
        let f_only_a = sample_fn("check_crc", 99, Some("crc32"), None, None);
        kb_a.learn(&[f_a, f_only_a]).unwrap();

        let f_b = sample_fn("parse_packet", 42, None, Some(("a2", "len")), Some("int parse_packet(char *buf, int len)"));
        let f_only_b = sample_fn("send_reply", 101, Some("socket send"), None, None);
        kb_b.learn(&[f_b, f_only_b]).unwrap();

        // Analyst A exports to repo; Analyst B imports (merges parse_packet, adds check_crc).
        let exp = kb_a.export_dir(&repo).unwrap();
        assert_eq!(exp.functions, 2);
        let imp = kb_b.import_dir(&repo).unwrap();
        assert_eq!(imp.added, 1);
        assert_eq!(imp.merged, 1);

        // Verify merged parse_packet in B kept BOTH analysts' contributions.
        let all_b = kb_b.all().unwrap();
        let merged = all_b.iter().find(|k| k.name == "parse_packet").unwrap();
        assert_eq!(merged.comment.as_deref(), Some("parses header"));
        assert_eq!(merged.proto.as_deref(), Some("int parse_packet(char *buf, int len)"));
        assert_eq!(merged.var_names.get("a1").map(String::as_str), Some("buf"));
        assert_eq!(merged.var_names.get("a2").map(String::as_str), Some("len"));

        // Analyst B exports back; Analyst A imports and gets all 3 functions with merged fields.
        kb_b.export_dir(&repo).unwrap();
        let imp_a = kb_a.import_dir(&repo).unwrap();
        assert_eq!(imp_a.added, 1);
        assert_eq!(imp_a.merged, 1);
        assert_eq!(kb_a.stats().unwrap().functions, 3);

        // Future format is refused cleanly.
        std::fs::write(repo.join("manifest.json"), r#"{"format":"paranoia-kb-git/999","functions":0,"sources":0}"#).unwrap();
        assert!(kb_a.import_dir(&repo).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }
}
