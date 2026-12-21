// Host app: registers the rednet File Provider domain (the "rednet" entry in
// Finder's sidebar) and tells Finder to refresh periodically, since changes
// made on other devices arrive through rednetd.

import SwiftUI
import FileProvider

@main
struct RednetApp: App {
    @State private var status = "…"
    private let domain = NSFileProviderDomain(identifier: NSFileProviderDomainIdentifier("rednet"), displayName: "rednet")
    private let timer = Timer.publish(every: 30, on: .main, in: .common).autoconnect()

    var body: some Scene {
        WindowGroup {
            VStack(alignment: .leading, spacing: 12) {
                Text("rednet").font(.title)
                Text(status)
                Button("Show in Finder") { register() }
            }
            .padding()
            .onAppear { register() }
            .onReceive(timer) { _ in
                NSFileProviderManager(for: domain)?.signalEnumerator(for: .workingSet) { _ in }
            }
        }
    }

    private func register() {
        NSFileProviderManager.add(domain) { error in
            DispatchQueue.main.async {
                status = error.map { "Could not register: \($0.localizedDescription)" } ?? "Your files are in Finder under rednet."
            }
        }
    }
}
