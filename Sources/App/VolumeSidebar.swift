import AppKit
import Darwin
import DiskCore
import SwiftUI

/// Each window retains the active scan's scope in AppModel. Only a volume UUID
/// can key a persistent grant. A mount-point name alone is not a disk identity.
@MainActor
final class VolumeBrowser: ObservableObject {
    @Published private(set) var volumes: [LocalVolume] = []
    @Published var message: String?
    @Published private(set) var inventoryError: String?
    private var revision = 0
    private let defaults = UserDefaults.standard

    func reload() async {
        revision += 1
        let requested = revision
        do {
            let inventory = try await Task.detached(priority: .utility) { try LocalVolumes.discover() }.value
            guard requested == revision else { return }
            volumes = inventory
            inventoryError = nil
        } catch {
            guard requested == revision else { return }
            volumes = []
            inventoryError = "Não foi possível listar os discos."
        }
    }

    private func key(for volume: LocalVolume) -> String? {
        guard let uuid = volume.persistentID,
              volumes.filter({ $0.persistentID == uuid }).count == 1 else { return nil }
        return "disk-access.v1." + uuid
    }

    func hasSavedGrant(for volume: LocalVolume) -> Bool {
        key(for: volume).flatMap { defaults.data(forKey: $0) } != nil
    }

    func forget(_ volume: LocalVolume) {
        if let key = key(for: volume) {
            defaults.removeObject(forKey: key)
            objectWillChange.send()
        }
    }

    func select(_ requested: LocalVolume, authorize: Bool = false, start: (URL, URL) -> Void) {
        do {
            let volume = try current(requested)
            let storageKey = key(for: volume)
            if !authorize, let storageKey, let data = defaults.data(forKey: storageKey) {
                var stale = false
                if let url = try? URL(resolvingBookmarkData: data,
                                      options: [.withSecurityScope, .withoutUI, .withoutMounting],
                                      relativeTo: nil, bookmarkDataIsStale: &stale),
                   url.startAccessingSecurityScopedResource() {
                    defer { url.stopAccessingSecurityScopedResource() }
                    if matches(url, volume: volume) {
                        if stale { remember(url, key: storageKey) }
                        start(volume.url, url)
                        return
                    }
                }
                defaults.removeObject(forKey: storageKey)
            }
            // A readable root supports an immediate, potentially partial scan. Ask for
            // a Powerbox grant only on explicit request or if the root itself is denied.
            if !authorize {
                let fd = open(volume.url.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
                if fd >= 0 {
                    close(fd)
                    start(volume.url, volume.url)
                    return
                }
            }
            let panel = NSOpenPanel()
            panel.title = "Autorizar o disco \(volume.name)"
            panel.message = "Confirme a raiz deste disco para iniciar a varredura."
            panel.prompt = "Autorizar e analisar"
            panel.canChooseDirectories = true
            panel.canChooseFiles = false
            panel.canCreateDirectories = false
            panel.allowsMultipleSelection = false
            panel.directoryURL = volume.url
            guard panel.runModal() == .OK, let selected = panel.url else { return }
            let scoped = selected.startAccessingSecurityScopedResource()
            defer { if scoped { selected.stopAccessingSecurityScopedResource() } }
            let live = try current(volume)
            guard matches(selected, volume: live) else {
                message = "Selecione a raiz do disco \(live.name). Para analisar uma subpasta, use Escolher pasta."
                return
            }
            if let key = key(for: live) { remember(selected, key: key) }
            start(live.url, selected)
        } catch { message = error.localizedDescription }
    }

    private func current(_ requested: LocalVolume) throws -> LocalVolume {
        volumes = try LocalVolumes.discover()
        guard let found = volumes.first(where: {
            $0.id == requested.id && $0.persistentID == requested.persistentID && $0.url.path == requested.url.path
        }) else { throw VolumeUnavailable() }
        return found
    }

    private func matches(_ authority: URL, volume: LocalVolume) -> Bool {
        guard authority.isFileURL, authority.host.map({ $0.isEmpty || $0 == "localhost" }) ?? true else { return false }
        // Finder sometimes returns the presentation alias /Volumes/<startup> for /.
        let path = authority.path
        let isStartupAlias = volume.isStartup && path.hasPrefix("/Volumes/")
            && authority.pathComponents.count == 3
            && (try? FileManager.default.destinationOfSymbolicLink(atPath: path)) == "/"
        guard path == volume.url.path || (volume.isStartup && path == "/") || isStartupAlias else { return false }
        var lhs = stat(), rhs = stat()
        guard stat(path, &lhs) == 0, lhs.st_mode & S_IFMT == S_IFDIR else { return false }
        let roots = volume.isStartup ? [volume.url.path, "/"] : [volume.url.path]
        return roots.contains { path in
            stat(path, &rhs) == 0 && lhs.st_dev == rhs.st_dev && lhs.st_ino == rhs.st_ino
        }
    }

    private func remember(_ url: URL, key: String) {
        do {
            let data = try url.bookmarkData(options: .withSecurityScope,
                                            includingResourceValuesForKeys: nil, relativeTo: nil)
            defaults.set(data, forKey: key)
            objectWillChange.send()
        } catch {
            message = "O disco será analisado agora. O macOS não permitiu guardar a autorização para o próximo acesso."
        }
    }

    private struct VolumeUnavailable: LocalizedError {
        var errorDescription: String? { "O disco mudou ou foi desconectado. Confira a lista de discos." }
    }
}

struct VolumeSidebar: View {
    let onVolume: (URL, URL) -> Void
    @StateObject private var browser = VolumeBrowser()
    private let notifications = NSWorkspace.shared.notificationCenter
    @State private var refreshID = 0

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("DISCOS").font(.caption2.bold()).tracking(1.3).foregroundStyle(.secondary)
                Spacer()
                Button { refreshID += 1 } label: { Image(systemName: "arrow.clockwise") }
                    .buttonStyle(.borderless).help("Atualizar discos").accessibilityLabel("Atualizar discos")
            }
            ForEach(browser.volumes, id: \.id) { volume in
                HStack(spacing: 2) {
                    Button { browser.select(volume, start: onVolume) } label: {
                        HStack(spacing: 9) {
                            Image(systemName: volume.isInternal ? "internaldrive" : "externaldrive").frame(width: 20)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(volume.name).lineLimit(1).truncationMode(.middle)
                                Text(description(volume)).font(.caption2).foregroundStyle(.secondary).lineLimit(1)
                            }
                            Spacer(minLength: 0)
                        }
                        .padding(.vertical, 5).contentShape(Rectangle())
                    }
                    .buttonStyle(.plain).help("Analisar \(volume.name)")
                    Button {
                        browser.select(volume, authorize: true, start: onVolume)
                    } label: {
                        Image(systemName: browser.hasSavedGrant(for: volume) ? "lock.open" : "key")
                    }
                    .buttonStyle(.borderless)
                    .help("Autorizar acesso ao disco \(volume.name)")
                    .accessibilityLabel("Autorizar acesso ao disco \(volume.name)")
                }
                .contextMenu {
                    Button("Analisar disco") { browser.select(volume, start: onVolume) }
                    Button("Autorizar acesso…") { browser.select(volume, authorize: true, start: onVolume) }
                    Button("Esquecer autorização salva") { browser.forget(volume) }
                        .disabled(!browser.hasSavedGrant(for: volume))
                }
            }
            if browser.volumes.isEmpty {
                Text(browser.inventoryError ?? "Nenhum disco local disponível.").font(.caption).foregroundStyle(.secondary)
            }
        }
        .task(id: refreshID) { await browser.reload() }
        .onReceive(notifications.publisher(for: NSWorkspace.didMountNotification)) { _ in refreshID += 1 }
        .onReceive(notifications.publisher(for: NSWorkspace.didUnmountNotification)) { _ in refreshID += 1 }
        .onReceive(notifications.publisher(for: NSWorkspace.didRenameVolumeNotification)) { _ in refreshID += 1 }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in refreshID += 1 }
        .alert("Acesso ao disco", isPresented: Binding(get: { browser.message != nil }, set: { if !$0 { browser.message = nil } })) {
            Button("OK") { browser.message = nil }
        } message: { Text(browser.message ?? "") }
    }

    private func description(_ volume: LocalVolume) -> String {
        let kind = volume.isStartup ? "Principal" : !volume.locationIsKnown ? "Local" : volume.isInternal ? "Interno" : "Externo"
        guard let capacity = volume.capacityBytes, capacity > 0 else { return kind }
        return kind + " · " + ByteCountFormatter.string(fromByteCount: capacity, countStyle: .file)
    }
}
