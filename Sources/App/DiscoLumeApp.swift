import SwiftUI
import AppKit
import DiskCore

@main
struct DiscoLumeApp: App {
    init() { DiskLocalFile.preventCloudDownloads() }
    var body: some Scene {
        WindowGroup { ContentView() }
            .defaultSize(width: 1180, height: 760)
    }
}

private enum Palette {
    static let ink = Color(red: 0.12, green: 0.16, blue: 0.20)
    static let muted = Color(red: 0.42, green: 0.46, blue: 0.49)
    static let accent = Color(red: 0.85, green: 0.36, blue: 0.20)
    static let paper = Color(red: 0.97, green: 0.96, blue: 0.93)
    static let colors: [Color] = [Color(red: 0.86, green: 0.39, blue: 0.25), Color(red: 0.91, green: 0.59, blue: 0.34), Color(red: 0.43, green: 0.56, blue: 0.49), Color(red: 0.34, green: 0.46, blue: 0.49), Color(red: 0.70, green: 0.48, blue: 0.36), Color(red: 0.67, green: 0.64, blue: 0.48), Color(red: 0.62, green: 0.45, blue: 0.43)]
}

@MainActor
final class AppModel: ObservableObject {
    @Published var report: ScanReport?
    @Published var path: [DiskEntry] = [] {
        didSet {
            if path.last?.id != oldValue.last?.id { cancelSweep(); sweepResult = nil }
        }
    }
    @Published var selected: DiskEntry?
    @Published var progress: ScanProgress?
    @Published var scanning = false
    @Published var error: String?
    @Published var query = "" { didSet { filePage = 0; updateFileSearch() } }
    @Published var fileIndex: [DiskEntry] = [] { didSet { updateFileSearch() } }
    @Published var filteredFiles: [DiskEntry] = []
    @Published var filePage = 0
    @Published var directoryPage = 0
    @Published var markedFiles: Set<URL> = []
    @Published var showDeleteReview = false
    @Published var confirmDelete = false
    @Published var deleting = false
    @Published var deleteResults: [String] = []
    @Published var cleanupSelected: Set<URL> = []
    @Published var cleanupResults: [String] = []
    @Published var confirmBulk = false
    @Published var cleaning = false
    @Published var danglingOnly = false
    @Published var sweeping = false
    @Published var sweepProgress = (0, 0)
    @Published var sweepResult: ThreatSweep?
    @Published var candidates: [CleanupCandidate] = []
    @Published var pendingCleanup: CleanupCandidate?
    @Published var review: [String]?
    @Published var reviewing = false
    @Published var hashes: ThreatHashes? {
        didSet { cancelSweep(); sweepResult = nil; reviewID = UUID(); reviewing = false; review = nil }
    }
    @Published var docker: DockerInventoryReport?
    @Published var tab = 0
    private var scanTask: Task<Void, Never>?
    private var sweepTask: Task<Void, Never>?
    private var sweepID = UUID()
    private var scanID = UUID()
    private var reviewID = UUID()
    private var searchID = UUID()
    private var searchTask: Task<Void, Never>?
    private var scopedURL: URL?

    deinit { scopedURL?.stopAccessingSecurityScopedResource() }

    func chooseFolder() {
        guard !deleting && !cleaning else { return }
        let panel = NSOpenPanel()
        panel.title = "Escolha uma pasta para analisar"
        panel.prompt = "Analisar pasta"
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        scan(url)
    }

    func scan(_ url: URL, grant: URL? = nil) { scan(url, grant: grant, preserve: nil) }
    func refresh() { if let root = report?.root.url { scan(root, grant: nil, preserve: current?.url) } }
    private func scan(_ url: URL, grant: URL?, preserve: URL?) {
        guard !deleting && !cleaning else { return }
        let authority = grant ?? (report?.root.url == url ? scopedURL : nil) ?? url
        let newScope = authority.startAccessingSecurityScopedResource() ? authority : nil
        scanTask?.cancel()
        cancelSweep(); sweepResult = nil
        let id = UUID(); scanID = id
        scopedURL?.stopAccessingSecurityScopedResource()
        scopedURL = newScope
        report = nil; path = []; selected = nil; markedFiles = []; review = nil; reviewing = false; reviewID = UUID(); candidates = []; cleanupSelected = []; cleanupResults = []; fileIndex = []; filePage = 0; directoryPage = 0; progress = nil
        scanning = true; tab = 0
        scanTask = Task {
            do {
                let result = try await DiskScanner.scan(root: url) { update in
                    Task { @MainActor in if self.scanID == id { self.progress = update } }
                }
                try Task.checkCancellation()
                guard scanID == id else { return }
                let preparation = Task.detached { () throws -> ([DiskEntry], [CleanupCandidate]) in
                    var files: [DiskEntry] = []
                    func visit(_ item: DiskEntry) throws {
                        try Task.checkCancellation()
                        if item.kind == .file { files.append(item) }
                        for child in item.children { try visit(child) }
                    }
                    try visit(result.root)
                    let sorted = files.sorted { $0.allocatedBytes > $1.allocatedBytes }
                    try Task.checkCancellation()
                    return (sorted, QuickCleanup.preview(report: result))
                }
                let (index, suggestions) = try await withTaskCancellationHandler {
                    try await preparation.value
                } onCancel: { preparation.cancel() }
                try Task.checkCancellation()
                guard scanID == id else { return }
                fileIndex = index
                report = result
                var restored = [result.root]
                if let target = preserve {
                    while restored.last?.url != target, let parent = restored.last,
                          let child = parent.children.first(where: { $0.kind == .directory && (target == $0.url || target.path.hasPrefix($0.url.path + "/")) }) {
                        restored.append(child)
                    }
                }
                path = restored
                candidates = suggestions
                scanning = false
            } catch is CancellationError {
                guard scanID == id else { return }
                scanning = false; progress = nil
            } catch {
                guard scanID == id else { return }
                scanning = false; self.error = error.localizedDescription
            }
        }
    }

    func cancel() { scanTask?.cancel() }
    func open(_ entry: DiskEntry) {
        select(entry)
        if entry.kind == .directory && current?.id != entry.id { path.append(entry); directoryPage = 0 }
    }
    func select(_ entry: DiskEntry) { selected = entry; review = nil; reviewing = false; reviewID = UUID() }
    func go(to index: Int) { path = Array(path.prefix(index + 1)); selected = nil; review = nil; reviewing = false; reviewID = UUID(); directoryPage = 0 }
    var current: DiskEntry? { path.last }
    var markedEntries: [DiskEntry] { fileIndex.filter { markedFiles.contains($0.url) && ManualDeletion.canDelete($0) } }
    func marking(_ entry: DiskEntry) -> Binding<Bool> {
        Binding(get: { self.markedFiles.contains(entry.url) }, set: { if $0 { self.markedFiles.insert(entry.url) } else { self.markedFiles.remove(entry.url) } })
    }
    func openCurrentInFinder() {
        guard let url = current?.url, isLocal(url, directory: true) else { error = "A pasta local não está mais disponível."; return }
        if !NSWorkspace.shared.selectFile(nil, inFileViewerRootedAtPath: url.path) { error = "Não foi possível abrir a pasta no Finder." }
    }
    func reveal(_ entry: DiskEntry) {
        guard entry.kind == .file, isLocal(entry.url, directory: false) else { error = "O arquivo local não está mais disponível."; return }
        NSWorkspace.shared.activateFileViewerSelecting([entry.url])
    }
    private func isLocal(_ url: URL, directory: Bool) -> Bool {
        guard url.isFileURL, let values = try? url.resourceValues(forKeys: [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey, .volumeIsLocalKey]), values.isSymbolicLink != true, values.volumeIsLocal == true else { return false }
        return directory ? values.isDirectory == true : values.isRegularFile == true
    }
    func deleteMarked() {
        let entries = markedEntries
        guard !entries.isEmpty, !deleting else { return }
        deleting = true; deleteResults = []
        Task {
            let results = await Task.detached { entries.map { entry -> (URL, String, Bool) in
                do { try ManualDeletion.delete(entry); return (entry.url, "Excluído: \(entry.url.path)", true) }
                catch { return (entry.url, "Falhou: \(entry.url.path) — \(error.localizedDescription)", false) }
            } }.value
            for (url, message, success) in results {
                deleteResults.append(message)
                if success { markedFiles.remove(url) }
            }
            deleting = false
            if results.contains(where: { $0.2 }) { refresh() }
        }
    }
    func updateFileSearch() {
        searchTask?.cancel()
        let id = UUID(); searchID = id
        let index = fileIndex, term = query.trimmingCharacters(in: .whitespacesAndNewlines)
        searchTask = Task {
            let work = Task.detached { () -> [DiskEntry] in
                guard !term.isEmpty else { return index }
                var matches: [DiskEntry] = []
                for item in index {
                    if Task.isCancelled { return [] }
                    if item.name.localizedCaseInsensitiveContains(term) || item.url.path.localizedCaseInsensitiveContains(term) { matches.append(item) }
                }
                return matches
            }
            let results = await withTaskCancellationHandler { await work.value } onCancel: { work.cancel() }
            if !Task.isCancelled && searchID == id { filteredFiles = results }
        }
    }
    var largest: [DiskEntry] { Array(filteredFiles.dropFirst(filePage * 50).prefix(50)) }
    func trashSelected() { trashItems(candidates.filter { cleanupSelected.contains($0.url) }) }
    func trash(_ candidate: CleanupCandidate) { trashItems([candidate]) }
    private func trashItems(_ items: [CleanupCandidate]) {
        guard !items.isEmpty, !cleaning else { return }
        cleaning = true; cleanupResults = []
        Task {
            let results = await Task.detached { () -> [(CleanupCandidate, String, Bool)] in
                items.map { item in
                    do {
                        let destination = try QuickCleanup.moveToTrash(item)
                        return (item, "Movido. Origem: \(item.url.path)\nLixeira: \(destination.path)\nPara restaurar, mova o item da Lixeira manualmente para o caminho de origem.", true)
                    } catch { return (item, "Falhou: \(item.url.path) — \(error.localizedDescription)", false) }
                }
            }.value
            for (item, message, success) in results {
                cleanupResults.append(message)
                if success { candidates.removeAll { $0.id == item.id }; cleanupSelected.remove(item.url) }
            }
            cleaning = false; tab = 1
        }
    }
    func inspectSelected() {
        guard let entry = selected, entry.kind == .file else { return }
        reviewing = true; review = nil
        let id = UUID(); reviewID = id
        Task {
            do {
                let hashes = self.hashes
                let result = try await Task.detached { try LocalReview.inspect(entry.url, hashes: hashes) }.value
                if reviewID == id { review = result; reviewing = false }
            } catch {
                if reviewID == id { reviewing = false; self.error = error.localizedDescription }
            }
        }
    }
    func cancelSweep() { sweepTask?.cancel(); sweepID = UUID(); sweeping = false }
    func startSweep() {
        guard let root = current else { return }
        cancelSweep(); sweepResult = nil; sweepProgress = (0, 0); sweeping = true
        let id = UUID(); sweepID = id; let list = hashes
        sweepTask = Task {
            do {
                let result = try await LocalReview.sweep(root, hashes: list) { processed, total in
                    Task { @MainActor in if self.sweepID == id { self.sweepProgress = (processed, total) } }
                }
                if sweepID == id { sweepResult = result; sweeping = false }
            } catch is CancellationError {
                if sweepID == id { sweeping = false }
            } catch {
                if sweepID == id { sweeping = false; self.error = error.localizedDescription }
            }
        }
    }
    func chooseHashes() {
        let panel = NSOpenPanel()
        panel.title = "Escolha uma lista local de hashes SHA-256"
        panel.canChooseFiles = true; panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let access = url.startAccessingSecurityScopedResource()
        Task {
            defer { if access { url.stopAccessingSecurityScopedResource() } }
            do { hashes = try await Task.detached { try ThreatHashes.load(from: url) }.value; review = nil }
            catch { self.error = error.localizedDescription }
        }
    }
    func chooseDocker() {
        let panel = NSOpenPanel()
        panel.title = "Escolha um relatório Docker em JSON"
        panel.canChooseFiles = true; panel.canChooseDirectories = false
        panel.allowedContentTypes = [.json]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let access = url.startAccessingSecurityScopedResource()
        Task {
            defer { if access { url.stopAccessingSecurityScopedResource() } }
            do { docker = try await Task.detached { try DockerInventory.load(from: url) }.value; tab = 2 }
            catch { self.error = error.localizedDescription }
        }
    }
}

struct ContentView: View {
    @StateObject private var model = AppModel()
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    var body: some View {
        HStack(spacing: 0) {
            sidebar
            VStack(alignment: .leading, spacing: 0) {
                header
                Divider().opacity(0.5)
                Group {
                    if model.scanning { scanningView }
                    else if model.tab == 2 { dockerView }
                    else if model.tab == 3 { securityView }
                    else if model.report == nil { emptyView }
                    else if model.tab == 1 { cleanupView }
                    else { explorer }
                }.frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            }
        }
        .background(Palette.paper)
        .foregroundStyle(Palette.ink)
        .fontDesign(.rounded)
        .frame(minWidth: 850, minHeight: 600)
        .alert("Não foi possível concluir", isPresented: Binding(get: { model.error != nil }, set: { if !$0 { model.error = nil } })) {
            Button("OK") { model.error = nil }
        } message: { Text(model.error ?? "") }
        .alert("Mover itens selecionados para o Lixo?", isPresented: $model.confirmBulk) {
            Button("Cancelar", role: .cancel) { }
            Button("Mover \(model.cleanupSelected.count) itens", role: .destructive) { model.trashSelected() }
        } message: { Text("Os itens abaixo serão movidos para o Lixo:\n\n" + model.candidates.filter { model.cleanupSelected.contains($0.url) }.map { $0.url.path }.joined(separator: "\n")) }
        .alert("Mover para o Lixo?", isPresented: Binding(get: { model.pendingCleanup != nil }, set: { if !$0 { model.pendingCleanup = nil } }), presenting: model.pendingCleanup) { candidate in
            Button("Cancelar", role: .cancel) { model.pendingCleanup = nil }
            Button("Mover para o Lixo", role: .destructive) { model.trash(candidate); model.pendingCleanup = nil }
        } message: { candidate in
            Text("\(candidate.url.path)\n\nO item será movido para o Lixo. Confira o caminho antes de continuar.")
        }
        .sheet(isPresented: $model.showDeleteReview) { deletionSheet }
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.25), value: model.tab)
    }

    private var sidebar: some View {
        ScrollView { VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: "sun.max.fill").font(.system(size: 24)).foregroundStyle(Palette.accent)
                Text("discolume").font(.system(size: 22, weight: .bold, design: .rounded)).tracking(-0.8)
            }.padding(.bottom, 45)
            Text("SEU ESPAÇO").font(.system(size: 10, weight: .bold)).tracking(1.5).foregroundStyle(Palette.muted).padding(.bottom, 12)
            nav("Visão geral", icon: "square.grid.2x2", index: 0)
            nav("Limpeza rápida", icon: "sparkles", index: 1)
            nav("Docker offline", icon: "shippingbox", index: 2)
            nav("Revisão de segurança", icon: "shield", index: 3)
            VolumeSidebar { scanURL, authorizedURL in model.scan(scanURL, grant: authorizedURL) }.padding(.top, 14)
            Spacer(minLength: 16)
            HStack(alignment: .top, spacing: 9) {
                Image(systemName: "lock.shield").foregroundStyle(Palette.accent)
                Text("Seus arquivos ficam no seu Mac.").font(.system(size: 11)).foregroundStyle(Palette.muted).fixedSize(horizontal: false, vertical: true)
            }.padding(13).background(.white.opacity(0.55), in: RoundedRectangle(cornerRadius: 12))
        }
        .padding(22).frame(maxWidth: .infinity, alignment: .leading).frame(minHeight: 550, alignment: .top) }
        .frame(width: 210).frame(maxHeight: .infinity)
        .background(Color(red: 0.93, green: 0.92, blue: 0.88))
    }
    private func nav(_ title: String, icon: String, index: Int) -> some View {
        Button { model.tab = index } label: {
            HStack(spacing: 11) { Image(systemName: icon).frame(width: 18); Text(title); Spacer() }
                .font(.system(size: 13, weight: model.tab == index ? .semibold : .medium))
                .padding(.horizontal, 12).padding(.vertical, 11)
                .background(model.tab == index ? Color.white.opacity(0.8) : Color.clear, in: RoundedRectangle(cornerRadius: 10))
                .foregroundStyle(model.tab == index ? Palette.ink : Palette.muted)
        }.buttonStyle(.plain).padding(.bottom, 3)
    }
    private var header: some View {
        HStack {
            VStack(alignment: .leading, spacing: 4) {
                Text(model.tab == 1 ? "Limpeza rápida" : model.tab == 2 ? "Docker offline" : model.tab == 3 ? "Revisão de segurança" : "Visão geral").font(.system(size: 23, weight: .bold)).tracking(-0.5)
                Text(model.tab == 2 ? "Um retrato para revisar, sem conectar ao Docker." : model.tab == 3 ? "Sinais locais na pasta selecionada." : "Entenda o que ocupa seu espaço.").font(.system(size: 12)).foregroundStyle(Palette.muted)
            }
            Spacer()
            if model.report != nil {
                Button { model.refresh() } label: { Image(systemName: "arrow.clockwise") }.help("Atualizar análise")
            }
            Button(action: model.chooseFolder) { Label("Escolher pasta", systemImage: "plus") }.buttonStyle(AccentButton())
        }.padding(.horizontal, 30).padding(.vertical, 19)
    }
    private var scanningView: some View {
        VStack(spacing: 20) {
            ProgressView().controlSize(.large)
            Text("Iluminando seus arquivos…").font(.system(size: 24, weight: .bold))
            Text("\(model.progress?.visitedEntries ?? 0) itens examinados").foregroundStyle(Palette.muted)
            Text(model.progress?.currentPath ?? "Preparando análise").font(.caption).foregroundStyle(Palette.muted).lineLimit(1).truncationMode(.middle).frame(maxWidth: 500)
            Button("Cancelar análise", action: model.cancel)
        }.frame(maxWidth: .infinity, maxHeight: .infinity)
    }
    private var emptyView: some View {
        GeometryReader { geometry in
            HStack(spacing: 40) {
                VStack(alignment: .leading, spacing: 16) {
                    Text("ANÁLISE LOCAL DE ARQUIVOS").font(.system(size: 10, weight: .bold)).tracking(1.8).foregroundStyle(Palette.accent)
                    Text("Seu espaço,\nem outra luz.").font(.system(size: 42, weight: .bold, design: .rounded)).tracking(-1.8).fixedSize(horizontal: false, vertical: true)
                    Text("Descubra o que ocupa espaço no seu Mac e encontre, com calma, o que pode sair.").font(.system(size: 15)).foregroundStyle(Palette.muted).lineSpacing(5).fixedSize(horizontal: false, vertical: true)
                    Button(action: model.chooseFolder) { Label("Escolher uma pasta", systemImage: "folder") }.buttonStyle(AccentButton()).padding(.top, 10)
                    Text("A análise é local e começa pela pasta que você escolher.").font(.caption).foregroundStyle(Palette.muted)
                }.frame(maxWidth: 360, alignment: .leading)
                VStack(alignment: .leading, spacing: 12) {
                    HStack { Text("MAPA DE ESPAÇO").tracking(1.5); Spacer(); Text("EXEMPLO") }.font(.system(size: 9, weight: .bold)).foregroundStyle(Palette.muted)
                    SampleMosaic().frame(height: min(300, geometry.size.height * 0.46))
                    Text("Cada bloco representa espaço ocupado.").font(.caption).foregroundStyle(Palette.muted)
                }.padding(20).background(.white.opacity(0.7), in: RoundedRectangle(cornerRadius: 20)).rotationEffect(.degrees(-2))
            }.padding(40).frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }
    private var explorer: some View {
        HStack(alignment: .top, spacing: 20) {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    breadcrumb
                    if let current = model.current {
                        HStack(alignment: .lastTextBaseline) {
                            VStack(alignment: .leading, spacing: 5) {
                                Text(current.name).font(.system(size: 30, weight: .bold)).lineLimit(1)
                                Text(current.url.path).font(.caption).foregroundStyle(Palette.muted).lineLimit(1).truncationMode(.middle)
                            }
                            Spacer()
                            Button("Abrir no Finder") { model.openCurrentInFinder() }
                            VStack(alignment: .trailing) { Text(bytes(current.allocatedBytes)).font(.system(size: 25, weight: .bold)); Text("ESPAÇO ALOCADO").font(.system(size: 9, weight: .bold)).tracking(1).foregroundStyle(Palette.muted) }
                        }
                        if let report = model.report, !report.isComplete || !report.issues.isEmpty {
                            Label("Análise parcial: \(report.issues.count) ocorrência(s). Os tamanhos podem estar incompletos.", systemImage: "exclamationmark.triangle").font(.caption).foregroundStyle(.orange)
                            ForEach(report.issues.prefix(3)) { issue in Text("\(issue.url.path): \(issue.message)").font(.caption2).foregroundStyle(Palette.muted).textSelection(.enabled) }
                        }
                        Text("MAPA DE ESPAÇO").font(.system(size: 10, weight: .bold)).tracking(1.3).foregroundStyle(Palette.muted)
                        if current.children.isEmpty {
                            ContentUnavailableView("Sem itens para mostrar", systemImage: "square.grid.2x2", description: Text("Esta pasta está vazia ou não pôde ser examinada."))
                                .frame(height: 210)
                        } else {
                            Treemap(entries: current.children, onSelect: model.select, onOpen: model.open).frame(height: 270)
                                .id(current.id).transition(.opacity.combined(with: .scale(scale: 0.98))).animation(reduceMotion ? nil : .easeInOut(duration: 0.25), value: current.id)
                            Text("Clique em uma pasta para abri-la ou em um arquivo para ver detalhes. O mapa reúne os 40 maiores itens; os demais aparecem em Outros.").font(.caption).foregroundStyle(Palette.muted)
                        }
                        HStack { Spacer(); Button("Revisar \(model.markedFiles.count) arquivo(s) para excluir") { model.showDeleteReview = true }.disabled(model.markedFiles.isEmpty || model.deleting) }
                        Text("Itens nesta pasta").font(.headline)
                        let children = current.children
                        ForEach(Array(children.dropFirst(model.directoryPage * 50).prefix(50))) { entry in
                            HStack {
                            if ManualDeletion.canDelete(entry) { Toggle("Marcar \(entry.name)", isOn: model.marking(entry)).labelsHidden() }
                            Button { model.open(entry) } label: {
                                HStack { Image(systemName: entry.kind == .directory ? "folder" : "doc"); Text(entry.name).lineLimit(1); Spacer(); Text(bytes(entry.allocatedBytes)); if entry.kind == .directory { Image(systemName: "chevron.right") } }.padding(.vertical, 5).contentShape(Rectangle())
                            }.buttonStyle(.plain)
                            }
                        }
                        HStack {
                            Button("Anterior") { model.directoryPage -= 1 }.disabled(model.directoryPage == 0)
                            Text("Página \(model.directoryPage + 1) · \(children.count) itens").font(.caption).foregroundStyle(Palette.muted)
                            Button("Próxima") { model.directoryPage += 1 }.disabled((model.directoryPage + 1) * 50 >= children.count)
                        }
                        HStack {
                            VStack(alignment: .leading, spacing: 3) { Text("Maiores arquivos").font(.headline); Text("Ordenados por espaço alocado").font(.caption).foregroundStyle(Palette.muted) }
                            Spacer()
                            TextField("Buscar arquivos", text: $model.query).textFieldStyle(.roundedBorder).frame(width: 200)
                        }.padding(.top, 8)
                        ForEach(model.largest) { entry in
                            HStack {
                            if ManualDeletion.canDelete(entry) { Toggle("Marcar \(entry.name)", isOn: model.marking(entry)).labelsHidden() }
                            Button { model.select(entry) } label: {
                                HStack(spacing: 12) {
                                    Image(systemName: "doc").foregroundStyle(Palette.accent).frame(width: 22)
                                    VStack(alignment: .leading, spacing: 3) { Text(entry.name).fontWeight(.medium).lineLimit(1); Text(entry.url.path).font(.caption).foregroundStyle(Palette.muted).lineLimit(1).truncationMode(.middle) }
                                    Spacer(); Text(bytes(entry.allocatedBytes)).fontWeight(.semibold)
                                }.padding(.vertical, 8).contentShape(Rectangle())
                            }.buttonStyle(.plain)
                            }
                            Divider()
                        }
                        HStack {
                            Button("Anterior") { model.filePage -= 1 }.disabled(model.filePage == 0)
                            Text("Página \(model.filePage + 1) · \(model.filteredFiles.count) arquivos").font(.caption).foregroundStyle(Palette.muted)
                            Button("Próxima") { model.filePage += 1 }.disabled((model.filePage + 1) * 50 >= model.filteredFiles.count)
                        }
                    }
                }.padding(28)
            }
            detail.frame(width: 240).padding(.vertical, 24).padding(.trailing, 24)
        }
    }
    private var breadcrumb: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 5) {
                ForEach(Array(model.path.enumerated()), id: \.offset) { index, entry in
                    if index > 0 { Image(systemName: "chevron.right").font(.system(size: 9)).foregroundStyle(Palette.muted) }
                    Button(entry.name) { model.go(to: index) }.buttonStyle(.plain).font(.caption.weight(index == model.path.count - 1 ? .bold : .medium)).foregroundStyle(index == model.path.count - 1 ? Palette.ink : Palette.muted)
                }
            }
        }
    }
    private var detail: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("DETALHES").font(.system(size: 10, weight: .bold)).tracking(1.3).foregroundStyle(Palette.muted)
            if let entry = model.selected {
                Image(systemName: entry.kind == .directory ? "folder.fill" : "doc.fill").font(.system(size: 30)).foregroundStyle(Palette.accent).padding(.top, 8)
                Text(entry.name).font(.headline).textSelection(.enabled)
                Text(entry.url.path).font(.caption).foregroundStyle(Palette.muted).textSelection(.enabled)
                Divider()
                detailRow("Alocado", bytes(entry.allocatedBytes))
                detailRow("Lógico", bytes(entry.logicalBytes))
                detailRow("Estado", entry.isComplete ? "Examinado" : "Parcial")
                if entry.kind == .directory && model.current?.id != entry.id { Button("Abrir pasta no mapa") { model.open(entry) } }
                if entry.kind == .file {
                    Button("Mostrar no Finder") { model.reveal(entry) }
                    if ManualDeletion.canDelete(entry) { Toggle("Marcar para excluir", isOn: model.marking(entry)) }
                    Divider()
                    Text("Revisão local").font(.subheadline.bold())
                    Text("Examina sinais no arquivo selecionado. O resultado não é um diagnóstico de segurança.").font(.caption).foregroundStyle(Palette.muted)
                    Button("Importar lista SHA-256…") { model.chooseHashes() }
                    Text(model.hashes.map { "\($0.count) hashes carregados" } ?? "Sem lista de hashes importada").font(.caption2).foregroundStyle(Palette.muted)
                    Button(model.reviewing ? "Verificando…" : "Verificar arquivo") { model.inspectSelected() }.disabled(model.reviewing)
                    if let review = model.review { ForEach(Array(review.enumerated()), id: \.offset) { _, line in Text(line).font(.caption).textSelection(.enabled) } }
                }
            } else {
                Image(systemName: "cursorarrow.rays").font(.title2).foregroundStyle(Palette.accent).padding(.top, 10)
                Text("Escolha um bloco ou arquivo para ver os detalhes.").font(.callout).foregroundStyle(Palette.muted)
            }
            Spacer()
        }.padding(18).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading).background(.white.opacity(0.65), in: RoundedRectangle(cornerRadius: 16))
    }
    private func detailRow(_ label: String, _ value: String) -> some View {
        HStack { Text(label).foregroundStyle(Palette.muted); Spacer(); Text(value).fontWeight(.semibold) }.font(.caption)
    }
    private var deletionSheet: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Revisar exclusão permanente").font(.title2.bold())
            Text("Confira cada caminho. Os arquivos serão excluídos diretamente, sem passar pela Lixeira; esta ação não pode ser desfeita.").foregroundStyle(Palette.muted)
            ScrollView { VStack(alignment: .leading, spacing: 10) {
                ForEach(model.markedEntries) { entry in
                    HStack(alignment: .top) { Text(entry.url.path).textSelection(.enabled); Spacer(); Button("Remover da seleção") { model.markedFiles.remove(entry.url) } }.font(.callout)
                    Divider()
                }
                ForEach(Array(model.deleteResults.enumerated()), id: \.offset) { _, result in Text(result).font(.callout).textSelection(.enabled) }
            }.frame(maxWidth: .infinity, alignment: .leading) }
            if model.deleting { ProgressView("Excluindo arquivos…") }
            HStack { Spacer(); Button("Fechar") { model.showDeleteReview = false }.disabled(model.deleting)
                Button("Excluir permanentemente…") { model.confirmDelete = true }.disabled(model.markedEntries.isEmpty || model.deleting)
            }
        }.padding(24).frame(minWidth: 600, minHeight: 400)
        .alert("Excluir permanentemente?", isPresented: $model.confirmDelete) {
            Button("Cancelar", role: .cancel) { }
            Button("Excluir \(model.markedEntries.count) arquivo(s)", role: .destructive) { model.deleteMarked() }
        } message: { Text("Esta ação não pode ser desfeita. Os caminhos exibidos serão excluídos sem passar pela Lixeira.") }
    }
    private var cleanupView: some View {
        ScrollView { VStack(alignment: .leading, spacing: 18) {
            Text("Uma revisão antes de limpar.").font(.system(size: 27, weight: .bold))
            Text("Estes itens são sugestões baseadas na análise. Revise cada caminho; nada é removido automaticamente.").foregroundStyle(Palette.muted)
            if model.report == nil { Button("Escolher pasta", action: model.chooseFolder).buttonStyle(AccentButton()) }
            else if model.candidates.isEmpty { ContentUnavailableView("Nenhuma sugestão encontrada", systemImage: "sparkles", description: Text("Isso não significa que não haja outros arquivos que você possa revisar.")) }
            else {
                HStack { Text("\(model.cleanupSelected.count) selecionado(s)").font(.caption); Spacer(); Button("Revisar selecionados") { model.confirmBulk = true }.disabled(model.cleanupSelected.isEmpty || model.cleaning) }
                ForEach(model.candidates) { candidate in
                HStack(alignment: .top, spacing: 14) {
                    Toggle("Selecionar \(candidate.name)", isOn: Binding(get: { model.cleanupSelected.contains(candidate.url) }, set: { if $0 { model.cleanupSelected.insert(candidate.url) } else { model.cleanupSelected.remove(candidate.url) } })).labelsHidden()
                    Image(systemName: "sparkles").foregroundStyle(Palette.accent).padding(10).background(Palette.accent.opacity(0.1), in: RoundedRectangle(cornerRadius: 10))
                    VStack(alignment: .leading, spacing: 5) { Text(candidate.name).font(.headline); Text(candidate.url.path).font(.caption).foregroundStyle(Palette.muted).textSelection(.enabled); Text(candidate.reason).font(.caption).foregroundStyle(Palette.muted) }
                    Spacer(); Text(bytes(candidate.allocatedBytes)).fontWeight(.semibold)
                    Button("Revisar") { model.pendingCleanup = candidate }.disabled(model.cleaning)
                }.padding(16).background(.white.opacity(0.7), in: RoundedRectangle(cornerRadius: 14))
            } }
            if model.cleaning { ProgressView("Movendo itens para o Lixo…") }
            ForEach(Array(model.cleanupResults.enumerated()), id: \.offset) { _, result in Text(result).font(.caption).textSelection(.enabled) }
            if model.report != nil { Text("Os tamanhos são um retrato da última análise. Atualize-a após mover itens.").font(.caption).foregroundStyle(Palette.muted) }
        }.padding(30) }
    }
    private var securityView: some View {
        ScrollView { VStack(alignment: .leading, spacing: 16) {
            Text("Revisar arquivos locais").font(.system(size: 27, weight: .bold))
            Text("Examina sinais e hashes nos arquivos regulares da pasta atual. Esta revisão não substitui um antivírus e não garante que os arquivos sejam seguros.").foregroundStyle(Palette.muted)
            if let folder = model.current {
                Text("Pasta: \(folder.url.path)").font(.callout).textSelection(.enabled)
                HStack {
                    Button("Importar lista SHA-256…") { model.chooseHashes() }
                    Text(model.hashes.map { "\($0.count) hashes carregados" } ?? "Sem lista importada").font(.caption).foregroundStyle(Palette.muted)
                }
                Text("Limites: arquivos de até 64 MiB, até 2 GiB lidos e 10 mil arquivos por revisão. Itens não examinados são informados no resultado.").font(.caption).foregroundStyle(Palette.muted)
                if model.sweeping {
                    ProgressView("\(model.sweepProgress.0) de \(model.sweepProgress.1) arquivos processados")
                    Button("Cancelar revisão") { model.cancelSweep() }
                } else {
                    Button("Revisar esta pasta") { model.startSweep() }.buttonStyle(AccentButton())
                }
                if let result = model.sweepResult {
                    Text(result.isPartial ? "Revisão parcial" : "Revisão concluída").font(.headline)
                    Text("\(result.examined) examinados · \(result.skipped) ignorados · \(bytes(result.bytesRead)) lidos").font(.caption).foregroundStyle(Palette.muted)
                    if result.findings.isEmpty { Text("Nenhum sinal encontrado nesta revisão limitada.") }
                    ForEach(Array(result.findings.enumerated()), id: \.offset) { _, finding in Text(finding).textSelection(.enabled).padding(12).frame(maxWidth: .infinity, alignment: .leading).background(.white.opacity(0.7), in: RoundedRectangle(cornerRadius: 10)) }
                }
            } else { Button("Escolher pasta", action: model.chooseFolder).buttonStyle(AccentButton()) }
        }.padding(30) }
    }
    private var dockerView: some View {
        ScrollView { VStack(alignment: .leading, spacing: 18) {
            Text("Imagens, vistas com cuidado.").font(.system(size: 27, weight: .bold))
            Text("Abra um inventário JSON local para revisar imagens. Este relatório não consulta nem altera o Docker.").foregroundStyle(Palette.muted)
            Button(action: model.chooseDocker) { Label("Abrir relatório JSON", systemImage: "doc.badge.plus") }.buttonStyle(AccentButton())
            if let report = model.docker {
                Text("Capturado em \(report.capturedAt.formatted(date: .abbreviated, time: .shortened))" + (report.isStale ? " · relatório antigo" : "")).font(.caption).foregroundStyle(Palette.muted)
                ForEach(Array(report.warnings.enumerated()), id: \.offset) { _, warning in Label(warning, systemImage: "exclamationmark.triangle").font(.caption).foregroundStyle(.orange) }
                Toggle("Mostrar somente imagens sem tag", isOn: $model.danglingOnly)
                ForEach(report.entries.filter { !model.danglingOnly || $0.isDangling }) { image in
                    HStack(alignment: .top) {
                        VStack(alignment: .leading, spacing: 5) { Text(image.names.joined(separator: ", ")).font(.headline); Text(image.isDangling ? "Sem tag · " + image.reason : image.reason).font(.caption).foregroundStyle(Palette.muted); Text(image.id).font(.caption2).foregroundStyle(Palette.muted).textSelection(.enabled) }
                        Spacer(); VStack(alignment: .trailing, spacing: 5) { Text(bytes(image.sizeBytes)).fontWeight(.semibold); Text(disposition(image.disposition)).font(.caption).foregroundStyle(Palette.accent) }
                    }.padding(16).background(.white.opacity(0.7), in: RoundedRectangle(cornerRadius: 14))
                }
            } else { ContentUnavailableView("Nenhum relatório aberto", systemImage: "shippingbox", description: Text("Escolha um arquivo de inventário para começar.")) }
        }.padding(30) }
    }
}

private func disposition(_ value: DockerImageDisposition) -> String {
    switch value { case .reviewOnly: return "Revisar"; case .protected: return "Protegida"; case .unknown: return "Desconhecido"; case .inUse: return "Em uso" }
}
private func bytes(_ count: Int64) -> String { ByteCountFormatter.string(fromByteCount: count, countStyle: .file) }

private struct AccentButton: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.system(size: 12, weight: .semibold)).padding(.horizontal, 15).padding(.vertical, 10)
            .foregroundStyle(.white).background(Palette.ink.opacity(configuration.isPressed ? 0.75 : 1), in: RoundedRectangle(cornerRadius: 9))
    }
}

private struct SampleMosaic: View {
    var body: some View {
        HStack(spacing: 4) {
            RoundedRectangle(cornerRadius: 8).fill(Palette.colors[0]).overlay(alignment: .bottomLeading) { Text("Projetos").foregroundStyle(.white).padding(12) }
            VStack(spacing: 4) {
                RoundedRectangle(cornerRadius: 8).fill(Palette.colors[2]).overlay(alignment: .bottomLeading) { Text("Fotos").foregroundStyle(.white).padding(12) }
                HStack(spacing: 4) { RoundedRectangle(cornerRadius: 8).fill(Palette.colors[1]); RoundedRectangle(cornerRadius: 8).fill(Palette.colors[3]) }
            }.frame(width: 130)
        }.font(.caption.bold()).accessibilityLabel("Exemplo ilustrativo de mapa de espaço")
    }
}

private struct Treemap: View {
    let entries: [DiskEntry]
    let onSelect: (DiskEntry) -> Void
    let onOpen: (DiskEntry) -> Void
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    var body: some View {
        GeometryReader { proxy in
            let positive = entries.filter { $0.allocatedBytes > 0 }
            let shown = Array(positive.prefix(40))
            let total = positive.reduce(0.0) { $0 + Double($1.allocatedBytes) }
            let shownTotal = shown.reduce(0.0) { $0 + Double($1.allocatedBytes) }
            let fraction = total > 0 ? CGFloat(shownTotal / total) : 0
            let mapRect = CGRect(x: 0, y: 0, width: proxy.size.width * fraction, height: proxy.size.height)
            let rectangles = layout(shown, in: mapRect, depth: 0)
            ZStack(alignment: .topLeading) {
                RoundedRectangle(cornerRadius: 12).fill(Palette.ink.opacity(0.06))
                if positive.count > shown.count && proxy.size.width - mapRect.width > 45 {
                    Text("Outros\n\(bytes(Int64(total - shownTotal)))").font(.caption.bold()).foregroundStyle(Palette.muted)
                        .frame(width: proxy.size.width - mapRect.width, height: proxy.size.height)
                        .position(x: mapRect.maxX + (proxy.size.width - mapRect.width) / 2, y: proxy.size.height / 2)
                }
                ForEach(Array(rectangles.enumerated()), id: \.element.entry.id) { index, item in
                    Button { if item.entry.kind == .directory { onOpen(item.entry) } else { onSelect(item.entry) } } label: {
                        ZStack(alignment: .bottomLeading) {
                            RoundedRectangle(cornerRadius: 6).fill(Palette.colors[index % Palette.colors.count])
                            if item.rect.width > 70 && item.rect.height > 42 {
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(item.entry.name).font(.system(size: 12, weight: .bold)).lineLimit(1)
                                    if item.rect.height > 65 { Text(bytes(item.entry.allocatedBytes)).font(.system(size: 10)).opacity(0.85) }
                                }.foregroundStyle(.white).padding(10)
                            }
                        }
                    }.buttonStyle(.plain)
                        .frame(width: max(0, item.rect.width - 3), height: max(0, item.rect.height - 3))
                        .position(x: item.rect.midX, y: item.rect.midY)
                        .accessibilityLabel("\(item.entry.name), \(bytes(item.entry.allocatedBytes))")
                        .accessibilityHint(item.entry.kind == .directory ? "Clique para abrir." : "Selecione para detalhes.")
                }
            }.clipShape(RoundedRectangle(cornerRadius: 12))
        }
    }
    private struct Tile { let entry: DiskEntry; let rect: CGRect }
    private func layout(_ entries: [DiskEntry], in rect: CGRect, depth: Int) -> [Tile] {
        guard !entries.isEmpty, rect.width > 0, rect.height > 0 else { return [] }
        if entries.count == 1 { return [Tile(entry: entries[0], rect: rect)] }
        let total = entries.reduce(0.0) { $0 + Double(max(0, $1.allocatedBytes)) }
        guard total > 0 else { return [] }
        var sum = 0.0, split = 0
        while split < entries.count - 1 && sum < total / 2 { sum += Double(max(0, entries[split].allocatedBytes)); split += 1 }
        let fraction = CGFloat(sum / total)
        let first: CGRect, second: CGRect
        if rect.width >= rect.height {
            first = CGRect(x: rect.minX, y: rect.minY, width: rect.width * fraction, height: rect.height)
            second = CGRect(x: first.maxX, y: rect.minY, width: rect.width - first.width, height: rect.height)
        } else {
            first = CGRect(x: rect.minX, y: rect.minY, width: rect.width, height: rect.height * fraction)
            second = CGRect(x: rect.minX, y: first.maxY, width: rect.width, height: rect.height - first.height)
        }
        return layout(Array(entries[..<split]), in: first, depth: depth + 1) + layout(Array(entries[split...]), in: second, depth: depth + 1)
    }
}
