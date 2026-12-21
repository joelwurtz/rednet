//! Reconciliation between the remote tree and the local sync root.
//!
//! Pure logic, independent of Windows: given what the tree contains and what
//! the local folder contains, decide what to do. The Win32 layer gathers the
//! inputs and carries out the actions.

use std::collections::{BTreeMap, BTreeSet};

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
    /// Explorer's choice: always keep on this device (`Some(true)`), free
    /// up space (`Some(false)`), or neither.
    pub pinned: Option<bool>,
}

/// Keeping files available offline, between Explorer and rednet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinAction {
    /// Explorer's choice changed: tell rednet (tree path, offline).
    SetOffline(String, bool),
    /// rednet's choice changed (app, command line): show it in Explorer
    /// (local path, pinned).
    PinLocal(String, bool),
}

/// rednet's offline paths to remember for the next pass of [`pins`]: a
/// change about a path not yet present here stays pending until it is.
#[must_use]
pub fn remembered(
    local: &[Local],
    offline: &BTreeSet<String>,
    before: &BTreeSet<String>,
) -> BTreeSet<String> {
    let present: BTreeSet<String> = local.iter().map(|l| format!("/{}", l.path)).collect();
    offline
        .symmetric_difference(before)
        .filter(|p| !present.contains(*p))
        .fold(offline.clone(), |mut kept, pending| {
            // Keep the old state of a pending path so it still reads as changed.
            if before.contains(pending) {
                kept.insert(pending.clone());
            } else {
                kept.remove(pending);
            }
            kept
        })
}

/// Reconciles Explorer's pins with rednet's offline paths. `offline` is
/// rednet's list now and `before` at the previous pass: paths that changed
/// on rednet's side win, otherwise Explorer's explicit choices do.
#[must_use]
pub fn pins(
    local: &[Local],
    offline: &BTreeSet<String>,
    before: &BTreeSet<String>,
) -> Vec<PinAction> {
    let mut actions = Vec::new();
    for l in local {
        let tree = format!("/{}", l.path);
        let wanted = offline.contains(&tree);
        if wanted != before.contains(&tree) {
            if l.pinned != Some(wanted) {
                actions.push(PinAction::PinLocal(l.path.clone(), wanted));
            }
        } else if let Some(pinned) = l.pinned
            && pinned != wanted
        {
            actions.push(PinAction::SetOffline(tree, pinned));
        }
    }
    actions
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
            pinned: None,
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

    fn pinned(path: &str, pin: Option<bool>) -> Local {
        Local {
            pinned: pin,
            ..local(path, Kind::File, 1, 1, true, true)
        }
    }

    fn set(paths: &[&str]) -> BTreeSet<String> {
        paths.iter().map(|p| (*p).to_owned()).collect()
    }

    #[test]
    fn keeping_a_file_in_explorer_keeps_it_offline() {
        let local = [pinned("a.txt", Some(true)), pinned("b.txt", Some(false))];

        let actions = pins(&local, &set(&["/b.txt"]), &set(&["/b.txt"]));

        assert_eq!(
            actions,
            [
                PinAction::SetOffline("/a.txt".into(), true),
                PinAction::SetOffline("/b.txt".into(), false),
            ]
        );
    }

    #[test]
    fn a_change_made_in_the_app_is_shown_in_explorer() {
        let local = [pinned("a.txt", None), pinned("b.txt", Some(true))];

        // The app just added a.txt and removed b.txt.
        let actions = pins(&local, &set(&["/a.txt"]), &set(&["/b.txt"]));

        assert_eq!(
            actions,
            [
                PinAction::PinLocal("a.txt".into(), true),
                PinAction::PinLocal("b.txt".into(), false),
            ]
        );
    }

    #[test]
    fn a_folder_kept_offline_before_it_appears_here_is_pinned_once_it_does() {
        let offline = set(&["/Albums"]);

        // First pass: the placeholder does not exist yet.
        let before = remembered(&[], &offline, &set(&[]));
        assert!(pins(&[], &offline, &before).is_empty());

        // Next pass: it exists, unpinned; the app's choice still applies.
        let local = [Local {
            kind: Kind::Dir,
            ..pinned("Albums", None)
        }];
        assert_eq!(
            pins(&local, &offline, &before),
            [PinAction::PinLocal("Albums".into(), true)]
        );
        assert_eq!(remembered(&local, &offline, &before), offline);
    }

    #[test]
    fn agreeing_sides_need_nothing() {
        let local = [pinned("a.txt", Some(true)), pinned("b.txt", None)];

        assert!(pins(&local, &set(&["/a.txt"]), &set(&["/a.txt"])).is_empty());
    }

    #[test]
    fn a_file_edited_locally_after_a_remote_deletion_is_kept() {
        let actions = plan(&[], &[local("keep.txt", Kind::File, 2, 2, true, false)]);

        assert_eq!(actions, [Action::Upload("keep.txt".into())]);
    }
}
