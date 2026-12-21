//! Reconciliation between the remote tree and the local sync root.
//!
//! Pure logic, independent of Windows: given what the tree contains and what
//! the local folder contains, decide what to do. The Win32 layer gathers the
//! inputs and carries out the actions.

use std::collections::BTreeMap;

/// Kind of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Regular file.
    File,
    /// Directory.
    Dir,
}

/// An entry of the rednet tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    /// Path relative to the root, `/`-separated.
    pub path: String,
    /// Kind.
    pub kind: Kind,
    /// Size.
    pub size: u64,
    /// Modification time (ms since the Unix epoch).
    pub mtime: u64,
}

/// An entry of the local sync root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Local {
    /// Path relative to the root, `/`-separated.
    pub path: String,
    /// Kind.
    pub kind: Kind,
    /// Size.
    pub size: u64,
    /// Modification time (ms since the Unix epoch).
    pub mtime: u64,
    /// Whether it is a cloud placeholder (created by us).
    pub placeholder: bool,
    /// Whether it is unchanged since we last synchronised it.
    pub in_sync: bool,
}

/// What to do to bring both sides together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// A remote entry has no local counterpart: show it (content on demand).
    CreatePlaceholder(Remote),
    /// A remote file changed: refresh the placeholder and drop stale data.
    UpdatePlaceholder(Remote),
    /// A local file is new or modified: upload it, then mark it in sync.
    Upload(String),
    /// A local directory is new: create it remotely.
    CreateRemoteDir(String),
    /// A remote entry disappeared and the local copy is unchanged: remove it.
    RemoveLocal(String),
}

fn depth(path: &str) -> usize {
    path.matches('/').count()
}

/// Actions to perform, parents before children, removals deepest first.
#[must_use]
pub fn plan(remote: &[Remote], local: &[Local]) -> Vec<Action> {
    let remote_by_path: BTreeMap<&str, &Remote> =
        remote.iter().map(|r| (r.path.as_str(), r)).collect();
    let local_by_path: BTreeMap<&str, &Local> =
        local.iter().map(|l| (l.path.as_str(), l)).collect();
    let mut actions = Vec::new();
    for r in remote {
        match local_by_path.get(r.path.as_str()) {
            None => actions.push(Action::CreatePlaceholder(r.clone())),
            Some(l) if !l.in_sync && l.kind == Kind::File => {
                actions.push(Action::Upload(l.path.clone()))
            }
            Some(l)
                if l.kind == Kind::File
                    && r.kind == Kind::File
                    && (l.size != r.size || l.mtime != r.mtime) =>
            {
                actions.push(Action::UpdatePlaceholder(r.clone()));
            }
            Some(_) => {}
        }
    }
    let mut removals = Vec::new();
    for l in local {
        if remote_by_path.contains_key(l.path.as_str()) {
            continue;
        }
        match (l.placeholder, l.in_sync, l.kind) {
            // Deleted remotely and untouched here.
            (true, true, _) => removals.push(Action::RemoveLocal(l.path.clone())),
            // New here, or edited here after a remote deletion: keep it.
            (_, _, Kind::Dir) => actions.push(Action::CreateRemoteDir(l.path.clone())),
            (_, _, Kind::File) => actions.push(Action::Upload(l.path.clone())),
        }
    }
    actions.sort_by_key(|a| match a {
        Action::CreateRemoteDir(p) | Action::Upload(p) => depth(p),
        Action::CreatePlaceholder(r) | Action::UpdatePlaceholder(r) => depth(&r.path),
        Action::RemoveLocal(_) => 0,
    });
    removals.sort_by_key(|a| match a {
        Action::RemoveLocal(p) => core::cmp::Reverse(depth(p)),
        _ => core::cmp::Reverse(0),
    });
    actions.extend(removals);
    actions
}

#[cfg(test)]
mod tests {
    use super::*;

    fn remote(path: &str, kind: Kind, size: u64, mtime: u64) -> Remote {
        Remote {
            path: path.into(),
            kind,
            size,
            mtime,
        }
    }

    fn local(
        path: &str,
        kind: Kind,
        size: u64,
        mtime: u64,
        placeholder: bool,
        in_sync: bool,
    ) -> Local {
        Local {
            path: path.into(),
            kind,
            size,
            mtime,
            placeholder,
            in_sync,
        }
    }

    #[test]
    fn remote_entries_appear_as_placeholders_parents_first() {
        let actions = plan(
            &[
                remote("Photos/a.jpg", Kind::File, 3, 1),
                remote("Photos", Kind::Dir, 0, 1),
            ],
            &[],
        );

        assert_eq!(
            actions,
            [
                Action::CreatePlaceholder(remote("Photos", Kind::Dir, 0, 1)),
                Action::CreatePlaceholder(remote("Photos/a.jpg", Kind::File, 3, 1)),
            ]
        );
    }

    #[test]
    fn synchronised_entries_need_nothing() {
        let actions = plan(
            &[remote("a.txt", Kind::File, 3, 7)],
            &[local("a.txt", Kind::File, 3, 7, true, true)],
        );

        assert!(actions.is_empty());
    }

    #[test]
    fn a_new_remote_version_refreshes_the_placeholder() {
        let actions = plan(
            &[remote("a.txt", Kind::File, 5, 9)],
            &[local("a.txt", Kind::File, 3, 7, true, true)],
        );

        assert_eq!(
            actions,
            [Action::UpdatePlaceholder(remote("a.txt", Kind::File, 5, 9))]
        );
    }

    #[test]
    fn local_edits_and_new_files_are_uploaded() {
        let actions = plan(
            &[remote("a.txt", Kind::File, 3, 7)],
            &[
                local("a.txt", Kind::File, 4, 8, true, false),
                local("new", Kind::Dir, 0, 1, false, false),
                local("new/b.txt", Kind::File, 1, 1, false, false),
            ],
        );

        assert_eq!(
            actions,
            [
                Action::Upload("a.txt".into()),
                Action::CreateRemoteDir("new".into()),
                Action::Upload("new/b.txt".into()),
            ]
        );
    }

    #[test]
    fn remote_deletions_remove_untouched_local_copies_deepest_first() {
        let actions = plan(
            &[],
            &[
                local("d", Kind::Dir, 0, 1, true, true),
                local("d/x", Kind::File, 1, 1, true, true),
            ],
        );

        assert_eq!(
            actions,
            [
                Action::RemoveLocal("d/x".into()),
                Action::RemoveLocal("d".into())
            ]
        );
    }

    #[test]
    fn a_file_edited_locally_after_a_remote_deletion_is_kept() {
        let actions = plan(&[], &[local("keep.txt", Kind::File, 2, 2, true, false)]);

        assert_eq!(actions, [Action::Upload("keep.txt".into())]);
    }
}
