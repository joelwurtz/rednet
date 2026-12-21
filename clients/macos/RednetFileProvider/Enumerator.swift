// Lists a folder for Finder. Changes are reported by re-listing: rednet's
// directories are small CRDT states, cheap to read.

import FileProvider

final class Enumerator: NSObject, NSFileProviderEnumerator {
    let path: String
    let client = DaemonClient()

    init(path: String) { self.path = path }

    func invalidate() {}

    private func items() throws -> [Item] {
        guard path != "workingSet" else { return [] }
        return try client.list(path).map { entry in
            let name = entry["name"] as? String ?? ""
            return Item(path: (path as NSString).appendingPathComponent(name), entry: entry)
        }
    }

    func enumerateItems(for observer: NSFileProviderEnumerationObserver, startingAt page: NSFileProviderPage) {
        do {
            observer.didEnumerate(try items())
            observer.finishEnumerating(upTo: nil)
        } catch {
            observer.finishEnumeratingWithError(providerError(error))
        }
    }

    func enumerateChanges(for observer: NSFileProviderChangeObserver, from anchor: NSFileProviderSyncAnchor) {
        do {
            observer.didUpdate(try items())
            observer.finishEnumeratingChanges(upTo: currentAnchor(), moreComing: false)
        } catch {
            observer.finishEnumeratingWithError(providerError(error))
        }
    }

    func currentSyncAnchor(completionHandler: @escaping (NSFileProviderSyncAnchor?) -> Void) {
        completionHandler(currentAnchor())
    }

    private func currentAnchor() -> NSFileProviderSyncAnchor {
        NSFileProviderSyncAnchor(Data("\(Date().timeIntervalSince1970)".utf8))
    }
}
