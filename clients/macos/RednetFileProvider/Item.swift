// A rednet file or folder as Finder sees it. Identifiers are tree paths.

import FileProvider
import UniformTypeIdentifiers

final class Item: NSObject, NSFileProviderItem {
    let path: String
    let isFolder: Bool
    let size: Int64
    let modified: Date

    init(path: String, entry: [String: Any]) {
        self.path = path
        self.isFolder = (entry["kind"] as? String) == "dir"
        self.size = (entry["size"] as? NSNumber)?.int64Value ?? 0
        let mtime = (entry["mtime"] as? NSNumber)?.doubleValue ?? 0
        self.modified = Date(timeIntervalSince1970: mtime / 1000)
    }

    static func identifier(for path: String) -> NSFileProviderItemIdentifier {
        path == "/" ? .rootContainer : NSFileProviderItemIdentifier(path)
    }

    static func path(for identifier: NSFileProviderItemIdentifier) -> String {
        identifier == .rootContainer ? "/" : identifier.rawValue
    }

    static func child(of folder: String, _ name: String) -> String {
        (folder as NSString).appendingPathComponent(name)
    }

    var itemIdentifier: NSFileProviderItemIdentifier { Item.identifier(for: path) }

    var parentItemIdentifier: NSFileProviderItemIdentifier {
        let parent = (path as NSString).deletingLastPathComponent
        return Item.identifier(for: parent.isEmpty ? "/" : parent)
    }

    var filename: String { path == "/" ? "rednet" : (path as NSString).lastPathComponent }

    var contentType: UTType {
        isFolder ? .folder : (UTType(filenameExtension: (path as NSString).pathExtension) ?? .data)
    }

    var capabilities: NSFileProviderItemCapabilities {
        isFolder
            ? [.allowsReading, .allowsWriting, .allowsRenaming, .allowsReparenting, .allowsDeleting, .allowsAddingSubItems, .allowsContentEnumerating]
            : [.allowsReading, .allowsWriting, .allowsRenaming, .allowsReparenting, .allowsDeleting]
    }

    var documentSize: NSNumber? { isFolder ? nil : NSNumber(value: size) }
    var contentModificationDate: Date? { modified }

    /// Changes whenever the content changes (kind, size and time).
    var stamp: String { "\(isFolder ? "d" : "f")-\(size)-\(modified.timeIntervalSince1970)" }

    var itemVersion: NSFileProviderItemVersion {
        let version = Data(stamp.utf8)
        return NSFileProviderItemVersion(contentVersion: version, metadataVersion: version)
    }
}
