//! `find`: which snapshots hold a file, and how many different versions of it there are.
//!
//! Only the file lists are decrypted. Two entries are the same version when their chunk
//! ids are equal (for symlinks: the same target), so a file that was touched but not
//! changed is still one version.

use globset::{GlobBuilder, GlobMatcher};
use serde::Serialize;

use crate::snapshot::{EntryKind, Snapshot};
use crate::{Error, Result};

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Version {
    pub size: u64,
    pub mtime: i64,
    /// Snapshot names that hold this version, oldest first.
    pub snapshots: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Hit {
    pub path: String,
    pub kind: EntryKind,
    /// Oldest first (by the first snapshot that holds it).
    pub versions: Vec<Version>,
}

pub struct Pattern {
    glob: GlobMatcher,
    /// With a `/` the pattern matches the whole path, otherwise only the file name.
    whole_path: bool,
}

impl Pattern {
    /// Case is ignored: "notes*" finds "Notes.md" too.
    pub fn new(text: &str) -> Result<Pattern> {
        let glob = GlobBuilder::new(text)
            .case_insensitive(true)
            .literal_separator(true)
            .build()
            .map_err(|e| Error::Usage(format!("bad pattern {text:?}: {e}")))?
            .compile_matcher();
        Ok(Pattern {
            glob,
            whole_path: text.contains('/'),
        })
    }

    pub fn matches(&self, path: &std::path::Path) -> bool {
        if self.whole_path {
            self.glob.is_match(path)
        } else {
            path.file_name().is_some_and(|n| self.glob.is_match(n))
        }
    }
}

/// Snapshots must be given oldest first; hits come back sorted by path. Directories are
/// left out: they have no content to tell versions apart.
pub fn find(snaps: &[Snapshot], pattern: &Pattern) -> Result<Vec<Hit>> {
    type Key = (EntryKind, Vec<String>, Option<String>);
    let mut found: std::collections::BTreeMap<String, (EntryKind, Vec<(Key, Version)>)> =
        Default::default();
    for snap in snaps {
        for e in &snap.entries {
            if e.kind == EntryKind::Dir {
                continue;
            }
            let p = e.path()?;
            if !pattern.matches(&p) {
                continue;
            }
            let key: Key = (e.kind, e.chunks.clone(), e.target.clone());
            let (kind, versions) = found
                .entry(p.display().to_string())
                .or_insert((e.kind, vec![]));
            *kind = e.kind;
            match versions.iter_mut().find(|(k, _)| *k == key) {
                Some((_, v)) => {
                    if v.snapshots.last() != Some(&snap.name) {
                        v.snapshots.push(snap.name.clone());
                    }
                }
                None => versions.push((
                    key,
                    Version {
                        size: e.size,
                        mtime: e.mtime,
                        snapshots: vec![snap.name.clone()],
                    },
                )),
            }
        }
    }
    Ok(found
        .into_iter()
        .map(|(path, (kind, versions))| Hit {
            path,
            kind,
            versions: versions.into_iter().map(|(_, v)| v).collect(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::{Entry, Summary};

    fn entry(path: &str, chunks: &[&str], mtime: i64) -> Entry {
        Entry {
            path: path.into(),
            raw: None,
            kind: EntryKind::File,
            mode: 0o644,
            mtime,
            mtime_nsec: 0,
            size: chunks.len() as u64 * 10,
            ino: 1,
            ctime: mtime,
            ctime_nsec: 0,
            chunks: chunks.iter().map(|c| c.to_string()).collect(),
            target: None,
        }
    }

    fn snap(name: &str, entries: Vec<Entry>) -> Snapshot {
        Snapshot {
            version: 1,
            name: name.into(),
            time: "2026-12-11T10:00:00Z".into(),
            host: "h".into(),
            paths: vec!["/home/z".into()],
            excludes: vec![],
            tags: vec![],
            parent: None,
            summary: Summary::default(),
            warnings: vec![],
            entries,
        }
    }

    #[test]
    fn versions_follow_the_content() {
        let mut dir = entry("/home/z/notes", &[], 1);
        dir.kind = EntryKind::Dir;
        let snaps = vec![
            snap(
                "s1",
                vec![dir.clone(), entry("/home/z/notes/Plan.md", &["a"], 1)],
            ),
            // touched only: same chunks, new mtime: still the first version
            snap(
                "s2",
                vec![dir.clone(), entry("/home/z/notes/Plan.md", &["a"], 2)],
            ),
            snap(
                "s3",
                vec![dir, entry("/home/z/notes/Plan.md", &["a", "b"], 3)],
            ),
            // back to the first content
            snap("s4", vec![entry("/home/z/notes/Plan.md", &["a"], 4)]),
            snap("s5", vec![entry("/home/z/other.txt", &["c"], 5)]),
        ];
        let hits = find(&snaps, &Pattern::new("plan*").unwrap()).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "/home/z/notes/Plan.md");
        let v = &hits[0].versions;
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].snapshots, ["s1", "s2", "s4"]);
        assert_eq!(v[0].mtime, 1);
        assert_eq!(v[1].snapshots, ["s3"]);
        assert_eq!(v[1].size, 20);
    }

    #[test]
    fn name_or_whole_path() {
        let p = Pattern::new("*.md").unwrap();
        assert!(p.matches("/a/b/x.MD".as_ref()));
        assert!(!p.matches("/a/b.md/x".as_ref()));
        let p = Pattern::new("/home/*/notes/*").unwrap();
        assert!(p.matches("/home/z/notes/a.md".as_ref()));
        assert!(!p.matches("/home/z/notes/deep/a.md".as_ref()));
        let p = Pattern::new("/home/**/a.md").unwrap();
        assert!(p.matches("/home/z/notes/deep/a.md".as_ref()));
        // directories never come back, even when the name matches
        let mut d = entry("/home/z/x.md", &[], 1);
        d.kind = EntryKind::Dir;
        assert!(find(&[snap("s", vec![d])], &Pattern::new("x.md").unwrap())
            .unwrap()
            .is_empty());
        assert!(Pattern::new("[").is_err());
    }
}
