// Changes made elsewhere (another device, the command line) reach Finder
// through the working set: the app signals it periodically, and this type
// re-lists the folders Finder has shown, reporting what appeared, changed or
// disappeared since. What was last reported is saved in the extension's
// own storage, so it survives the extension being stopped.

import FileProvider

final class WorkingSet {
    static let shared = WorkingSet()

    private let lock = NSLock()
    /// Bumped whenever changes are reported.
    private var anchor = 0
    /// Folder path → entry name → version stamp, as last reported.
    private var folders: [String: [String: String]] = [:]
    private let file: URL?
    /// False until the whole tree has been listed once (first start, or
    /// saved state lost): Finder then gets a full resynchronisation.
    private var complete = false

    private init() {
        // The extension's own (sandboxed) storage: always writable by it.
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
        if let support {
            try? FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
        }
        file = support?.appendingPathComponent("working-set.json")
        if let file, let data = try? Data(contentsOf: file),
           let saved = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            anchor = saved["anchor"] as? Int ?? 0
            folders = saved["folders"] as? [String: [String: String]] ?? [:]
            complete = true
        }
    }

    var currentAnchor: NSFileProviderSyncAnchor {
        lock.withLock { NSFileProviderSyncAnchor(Data(String(anchor).utf8)) }
    }

    /// Records what Finder was just shown for `folder`.
    func listed(_ folder: String, _ items: [Item]) {
        lock.withLock {
            folders[folder] = WorkingSet.snapshot(items)
            save()
        }
    }

    /// Lists the whole tree and remembers every folder (full resynchronisation).
    func everything(_ client: DaemonClient) throws -> [Item] {
        var all: [Item] = []
        var listed: [String: [String: String]] = [:]
        var pending = ["/"]
        while let folder = pending.popLast() {
            let entries: [[String: Any]]
            do {
                entries = try client.list(folder)
            } catch DaemonError.failed {
                continue  // e.g. a share revoked meanwhile: skip that folder
            }
            let items = entries.map { entry in
                Item(path: Item.child(of: folder, entry["name"] as? String ?? ""), entry: entry)
            }
            listed[folder] = WorkingSet.snapshot(items)
            all += items
            pending += items.filter(\.isFolder).map(\.path)
        }
        lock.withLock {
            folders = listed
            anchor += 1
            complete = true
            save()
        }
        return all
    }

    /// Re-lists every folder Finder has shown; returns what changed.
    func changes(_ client: DaemonClient) throws -> (updated: [Item], deleted: [NSFileProviderItemIdentifier]) {
        let (known, isComplete) = lock.withLock { (folders, complete) }
        guard isComplete else { throw NSFileProviderError(.syncAnchorExpired) }
        var updated: [Item] = []
        var deleted: [NSFileProviderItemIdentifier] = []
        var current: [String: [String: String]?] = [:]
        for (folder, before) in known {
            let items: [Item]
            do {
                items = try client.list(folder).map { entry in
                    Item(path: Item.child(of: folder, entry["name"] as? String ?? ""), entry: entry)
                }
            } catch DaemonError.failed(let message) where message.contains("no such file") {
                // Gone: its parent reports it deleted.
                current[folder] = .some(nil)
                continue
            }
            let after = WorkingSet.snapshot(items)
            updated += items.filter { before[$0.filename] != after[$0.filename] }
            deleted += before.keys
                .filter { after[$0] == nil }
                .map { Item.identifier(for: Item.child(of: folder, $0)) }
            if after != before { current[folder] = after }
        }
        if !current.isEmpty {
            lock.withLock {
                for (folder, after) in current { folders[folder] = after }
                anchor += 1
                save()
            }
        }
        return (updated, deleted)
    }

    private static func snapshot(_ items: [Item]) -> [String: String] {
        Dictionary(items.map { ($0.filename, $0.stamp) }, uniquingKeysWith: { first, _ in first })
    }

    private func save() {
        guard let file,
              let data = try? JSONSerialization.data(withJSONObject: ["anchor": anchor, "folders": folders]) else { return }
        try? data.write(to: file, options: .atomic)
    }
}
