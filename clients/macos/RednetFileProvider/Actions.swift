// Finder's right-click entries on rednet items (declared in project.yml).
// Sharing, versions and history open the desktop app on the right page
// through the service; keeping offline is done right away.

import FileProvider

extension FileProviderExtension: NSFileProviderCustomAction {
    func performAction(identifier actionIdentifier: NSFileProviderExtensionActionIdentifier,
                       onItemsWithIdentifiers itemIdentifiers: [NSFileProviderItemIdentifier],
                       completionHandler: @escaping (Error?) -> Void) -> Progress {
        let paths = itemIdentifiers.map(Item.path(for:))
        DispatchQueue.global().async {
            do {
                switch actionIdentifier.rawValue {
                case "org.rednet.share", "org.rednet.versions", "org.rednet.history":
                    let page = String(actionIdentifier.rawValue.dropFirst("org.rednet.".count))
                    _ = try self.client.request(["cmd": "open_ui", "page": page, "path": paths.first ?? "/"])
                case "org.rednet.offline", "org.rednet.online":
                    let enabled = actionIdentifier.rawValue == "org.rednet.offline"
                    for path in paths {
                        _ = try self.client.request(["cmd": "offline", "path": path, "enabled": enabled])
                    }
                default:
                    break
                }
                completionHandler(nil)
            } catch {
                completionHandler(providerError(error))
            }
        }
        return Progress()
    }
}
