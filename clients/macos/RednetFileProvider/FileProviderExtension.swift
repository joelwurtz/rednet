// rednet in Finder: files appear on demand and are downloaded when opened
// (`docs/design.md` §7.4). Every operation is forwarded to rednetd.

import FileProvider

final class FileProviderExtension: NSObject, NSFileProviderReplicatedExtension {
    let domain: NSFileProviderDomain
    let client = DaemonClient()

    required init(domain: NSFileProviderDomain) {
        self.domain = domain
        super.init()
    }

    func invalidate() {}

    func item(for identifier: NSFileProviderItemIdentifier, request: NSFileProviderRequest,
              completionHandler: @escaping (NSFileProviderItem?, Error?) -> Void) -> Progress {
        let path = Item.path(for: identifier)
        do {
            completionHandler(Item(path: path, entry: try client.stat(path)), nil)
        } catch {
            completionHandler(nil, providerError(error))
        }
        return Progress()
    }

    func fetchContents(for identifier: NSFileProviderItemIdentifier, version: NSFileProviderItemVersion?,
                       request: NSFileProviderRequest,
                       completionHandler: @escaping (URL?, NSFileProviderItem?, Error?) -> Void) -> Progress {
        let path = Item.path(for: identifier)
        let progress = Progress(totalUnitCount: 1)
        DispatchQueue.global().async {
            do {
                let manager = NSFileProviderManager(for: self.domain)!
                let temporary = try manager.temporaryDirectoryURL().appendingPathComponent(UUID().uuidString)
                try self.client.read(path, to: temporary)
                let item = Item(path: path, entry: try self.client.stat(path))
                progress.completedUnitCount = 1
                completionHandler(temporary, item, nil)
            } catch {
                completionHandler(nil, nil, providerError(error))
            }
        }
        return progress
    }

    func createItem(basedOn itemTemplate: NSFileProviderItem, fields: NSFileProviderItemFields, contents url: URL?,
                    options: NSFileProviderCreateItemOptions = [], request: NSFileProviderRequest,
                    completionHandler: @escaping (NSFileProviderItem?, NSFileProviderItemFields, Bool, Error?) -> Void) -> Progress {
        let parent = Item.path(for: itemTemplate.parentItemIdentifier)
        let path = (parent as NSString).appendingPathComponent(itemTemplate.filename)
        DispatchQueue.global().async {
            do {
                if itemTemplate.contentType == .folder {
                    try self.client.mkdir(path)
                } else if let url {
                    try self.client.write(path, from: url)
                }
                completionHandler(Item(path: path, entry: try self.client.stat(path)), [], false, nil)
            } catch {
                completionHandler(nil, [], false, providerError(error))
            }
        }
        return Progress()
    }

    func modifyItem(_ item: NSFileProviderItem, baseVersion version: NSFileProviderItemVersion,
                    changedFields: NSFileProviderItemFields, contents newContents: URL?,
                    options: NSFileProviderModifyItemOptions = [], request: NSFileProviderRequest,
                    completionHandler: @escaping (NSFileProviderItem?, NSFileProviderItemFields, Bool, Error?) -> Void) -> Progress {
        var path = Item.path(for: item.itemIdentifier)
        DispatchQueue.global().async {
            do {
                if changedFields.contains(.filename) || changedFields.contains(.parentItemIdentifier) {
                    let parent = Item.path(for: item.parentItemIdentifier)
                    let target = (parent as NSString).appendingPathComponent(item.filename)
                    try self.client.move(path, target)
                    path = target
                }
                if changedFields.contains(.contents), let newContents {
                    try self.client.write(path, from: newContents)
                }
                completionHandler(Item(path: path, entry: try self.client.stat(path)), [], false, nil)
            } catch {
                completionHandler(nil, [], false, providerError(error))
            }
        }
        return Progress()
    }

    func deleteItem(identifier: NSFileProviderItemIdentifier, baseVersion version: NSFileProviderItemVersion,
                    options: NSFileProviderDeleteItemOptions = [], request: NSFileProviderRequest,
                    completionHandler: @escaping (Error?) -> Void) -> Progress {
        let path = Item.path(for: identifier)
        DispatchQueue.global().async {
            do {
                try self.client.remove(path)
                completionHandler(nil)
            } catch {
                completionHandler(providerError(error))
            }
        }
        return Progress()
    }

    func enumerator(for containerItemIdentifier: NSFileProviderItemIdentifier,
                    request: NSFileProviderRequest) throws -> NSFileProviderEnumerator {
        if containerItemIdentifier == .workingSet {
            return Enumerator(path: "workingSet")
        }
        return Enumerator(path: Item.path(for: containerItemIdentifier))
    }
}
