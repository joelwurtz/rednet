// Talks to rednetd over its local control socket (one JSON request per line,
// one JSON reply per line). The socket lives in the app group container so
// that the sandboxed extension can reach it.

import Foundation
import FileProvider

enum DaemonError: Error {
    case unreachable(String)
    case failed(String)
}

struct DaemonClient {
    static let appGroup = "group.org.rednet"

    static var socketPath: String {
        let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)
        return container!.appendingPathComponent("rednet/rednetd.sock").path
    }

    /// Sends one request and returns the `ok` value of the reply.
    func request(_ body: [String: Any]) throws -> Any {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw DaemonError.unreachable("socket() failed") }
        defer { close(fd) }

        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let path = DaemonClient.socketPath
        let capacity = MemoryLayout.size(ofValue: address.sun_path)
        guard path.utf8.count < capacity else { throw DaemonError.unreachable("socket path too long") }
        withUnsafeMutablePointer(to: &address.sun_path) { pointer in
            pointer.withMemoryRebound(to: CChar.self, capacity: capacity) { _ = strcpy($0, path) }
        }
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connected == 0 else { throw DaemonError.unreachable("rednetd is not running") }

        var line = try JSONSerialization.data(withJSONObject: body)
        line.append(0x0A)
        _ = line.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, line.count) }

        var reply = Data()
        var buffer = [UInt8](repeating: 0, count: 65536)
        while !reply.contains(0x0A) {
            let n = Darwin.read(fd, &buffer, buffer.count)
            if n <= 0 { break }
            reply.append(buffer, count: n)
        }
        guard let object = try JSONSerialization.jsonObject(with: reply) as? [String: Any] else {
            throw DaemonError.failed("invalid reply")
        }
        if let error = object["error"] as? String { throw DaemonError.failed(error) }
        return object["ok"] ?? NSNull()
    }

    func stat(_ path: String) throws -> [String: Any] {
        guard let entry = try request(["cmd": "stat", "path": path]) as? [String: Any] else {
            throw DaemonError.failed("invalid stat reply")
        }
        return entry
    }

    func list(_ path: String) throws -> [[String: Any]] {
        (try request(["cmd": "ls", "path": path]) as? [[String: Any]]) ?? []
    }

    /// Size of the pieces a file is read in.
    static let chunk = 4 << 20

    /// Copies a file of the tree to `destination`. The content travels over
    /// the socket: the daemon cannot reach the extension's sandbox.
    func read(_ path: String, to destination: URL) throws {
        guard FileManager.default.createFile(atPath: destination.path, contents: nil) else {
            throw DaemonError.failed("cannot create \(destination.lastPathComponent)")
        }
        let handle = try FileHandle(forWritingTo: destination)
        defer { try? handle.close() }
        var offset = 0
        while true {
            let reply = try request(["cmd": "read_at", "path": path, "offset": offset, "len": DaemonClient.chunk])
            guard let encoded = (reply as? [String: Any])?["data"] as? String,
                  let data = Data(base64Encoded: encoded) else {
                throw DaemonError.failed("invalid read reply")
            }
            try handle.write(contentsOf: data)
            offset += data.count
            if data.count < DaemonClient.chunk { break }
        }
    }

    /// Stores the content of `source` (readable only by the extension) as
    /// the file `path`.
    func write(_ path: String, from source: URL) throws {
        let data = try Data(contentsOf: source)
        _ = try request(["cmd": "write_bytes", "path": path, "data": data.base64EncodedString()])
    }

    func mkdir(_ path: String) throws { _ = try request(["cmd": "mkdir", "path": path]) }
    func move(_ from: String, _ to: String) throws { _ = try request(["cmd": "mv", "from": from, "to": to]) }
    func remove(_ path: String) throws { _ = try request(["cmd": "rm", "path": path]) }
}

/// Maps daemon errors to the errors Finder understands.
func providerError(_ error: Error) -> Error {
    switch error {
    case DaemonError.unreachable:
        return NSFileProviderError(.serverUnreachable)
    case DaemonError.failed(let message) where message.contains("no such file"):
        return NSFileProviderError(.noSuchItem)
    case DaemonError.failed(let message) where message.contains("quota"):
        return NSFileProviderError(.insufficientQuota)
    case DaemonError.failed(let message) where message.contains("already exists"):
        return NSFileProviderError(.filenameCollision)
    case DaemonError.failed(let message) where message.contains("read-only") || message.contains("permission"):
        return NSError(domain: NSCocoaErrorDomain, code: NSFileWriteNoPermissionError)
    case DaemonError.failed(let message):
        // Finder only accepts Cocoa and File Provider errors.
        return NSError(domain: NSCocoaErrorDomain, code: NSFileWriteUnknownError,
                       userInfo: [NSLocalizedDescriptionKey: message])
    default:
        let nsError = error as NSError
        if nsError.domain == NSCocoaErrorDomain || nsError.domain == NSFileProviderErrorDomain {
            return nsError
        }
        return NSError(domain: NSCocoaErrorDomain, code: NSFileWriteUnknownError,
                       userInfo: [NSLocalizedDescriptionKey: nsError.localizedDescription])
    }
}
