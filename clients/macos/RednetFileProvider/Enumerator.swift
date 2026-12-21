// Lists a folder for Finder; the working set reports changes made elsewhere
// (see WorkingSet). rednet's directories are small CRDT states, cheap to read.

import FileProvider

final class Enumerator: NSObject, NSFileProviderEnumerator {
    /// Folder path, or nil for the working set.
    let path: String?
    let client = DaemonClient()

    init(path: String?) { self.path = path }

    func invalidate() {}

    func enumerateItems(for observer: NSFileProviderEnumerationObserver, startingAt page: NSFileProviderPage) {
        guard let path else {
            // The working set is the whole tree: Finder learns every item.
            do {
                observer.didEnumerate(try WorkingSet.shared.everything(client))
                observer.finishEnumerating(upTo: nil)
            } catch {
                observer.finishEnumeratingWithError(providerError(error))
            }
            return
        }
        do {
            let items = try client.list(path).map { entry in
                Item(path: Item.child(of: path, entry["name"] as? String ?? ""), entry: entry)
            }
            WorkingSet.shared.listed(path, items)
            observer.didEnumerate(items)
            observer.finishEnumerating(upTo: nil)
        } catch {
            observer.finishEnumeratingWithError(providerError(error))
        }
    }

    func enumerateChanges(for observer: NSFileProviderChangeObserver, from anchor: NSFileProviderSyncAnchor) {
        do {
            let (updated, deleted) = try WorkingSet.shared.changes(client)
            if !updated.isEmpty { observer.didUpdate(updated) }
            if !deleted.isEmpty { observer.didDeleteItems(withIdentifiers: deleted) }
            observer.finishEnumeratingChanges(upTo: WorkingSet.shared.currentAnchor, moreComing: false)
        } catch {
            observer.finishEnumeratingWithError(providerError(error))
        }
    }

    func currentSyncAnchor(completionHandler: @escaping (NSFileProviderSyncAnchor?) -> Void) {
        completionHandler(WorkingSet.shared.currentAnchor)
    }
}
