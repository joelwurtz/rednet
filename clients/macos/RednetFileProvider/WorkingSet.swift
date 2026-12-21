// Changes made elsewhere (another device, the command line) reach Finder
// through the working set: the app signals it periodically, and this type
// re-lists the folders Finder has shown, reporting what appeared, changed or
// disappeared since. What was last reported is saved in the app group
// container, so it survives the extension being stopped.

import FileProvider

final class WorkingSet {
    static let shared = WorkingSet()

    private let lock = NSLock()
    /// Bumped whenever changes are reported.
    private var anchor = 0
    /// Folder path → entry name → version stamp, as last reported.
    private var folders: [String: [String: String]] = [:]
    private let file: URL?

    private init() {
        file = FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: DaemonClient.appGroup)?
            .appendingPathComponent("rednet/fileprovider-working-set.json")
        if let file, let data = try? Data(contentsOf: file),
           let saved = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            anchor = saved["anchor"] as? Int ?? 0
            folders = saved["folders"] as? [String: [String: String]] ?? [:]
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

    /// Re-lists every folder Finder has shown; returns what changed.
    func changes(_ client: DaemonClient) throws -> (updated: [Item], deleted: [NSFileProviderItemIdentifier]) {
        let known = lock.withLock { folders }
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
