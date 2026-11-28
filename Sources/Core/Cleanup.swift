import Darwin
import Foundation

public struct CleanupCandidate: Identifiable, Sendable {
    public let url: URL
    public let allocatedBytes: Int64
    public let lastModified: Date
    public let reason: String
    public var name: String { url.lastPathComponent }
    public var id: URL { url }

    fileprivate enum Scope: Sendable {
        case accountHome(URL)
        case pythonSource(URL)
    }

    fileprivate let scope: Scope
    fileprivate let snapshot: FileFingerprint
}

public enum CleanupError: LocalizedError, Sendable {
    case changed
    case unsafeParent
    case trashDestinationUnknown
    case recoverableFile(URL)

    public var errorDescription: String? {
        switch self {
        case .changed: return "O arquivo mudou desde a análise. Analise a pasta novamente."
        case .unsafeParent: return "A pasta não pertence à conta atual ou permite escrita por outros usuários."
        case .trashDestinationUnknown: return "O macOS não forneceu a localização do arquivo na Lixeira."
        case .recoverableFile(let url):
            return "O arquivo continua recuperável em \(url.path). O local original está ocupado ou indisponível."
        }
    }
}

public struct MacCleanupReport: Sendable {
    public let candidates: [CleanupCandidate]
    public let checkedLocations: Int
    public let visitedEntries: Int
    public let coverageIssueCount: Int
    public let issues: [String]
    public var isComplete: Bool { issues.isEmpty }
}

public enum MacCleanupError: LocalizedError, Sendable {
    case accountHomeUnavailable

    public var errorDescription: String? {
        "Não foi possível localizar a pasta pessoal da conta atual."
    }
}

public enum QuickCleanup {
    private static let minimumAge: TimeInterval = 30 * 24 * 60 * 60
    private static let startupDataPath = "/System/Volumes/Data"

    private struct Rule {
        let relativeDirectory: String
        let filenamePattern: NSRegularExpression
        let reason: String

        init(_ relativeDirectory: String, pattern: String, reason: String) {
            self.relativeDirectory = relativeDirectory
            filenamePattern = try! NSRegularExpression(pattern: pattern)
            self.reason = reason
        }

        func directory(under home: URL) -> URL {
            home.appendingPathComponent(relativeDirectory, isDirectory: true)
        }

        func matches(_ name: String) -> Bool {
            filenamePattern.firstMatch(in: name, range: NSRange(name.startIndex..., in: name)) != nil
        }
    }

    private static let rules = [
        Rule(".npm/_logs", pattern: #"^\d{4}-\d{2}-\d{2}T\d{2}_\d{2}_\d{2}_\d{3}Z-debug-\d+\.log\z"#,
             reason: "Log de depuração antigo gerado pelo npm."),
        Rule("Library/Caches/Homebrew/downloads",
             pattern: #"^[0-9a-f]{64}--[A-Za-z0-9+._-]+\.(tar\.(gz|bz2|xz|zst)|tgz|zip)\z"#,
             reason: "Arquivo de download antigo que o Homebrew pode baixar novamente.")
    ]

    private static let candidateLimit = 20_000
    private static let issueLimit = 16
    private static let pythonReason = "Cache de bytecode do CPython com o arquivo-fonte local presente."

    public static func discoverOnMac(
        volumes: [LocalVolume],
        progress: @escaping @Sendable (String, Int) -> Void = { _, _ in }
    ) async throws -> MacCleanupReport {
        try discover(volumes: volumes, home: accountHome(), now: .now, progress: progress)
    }

    static func discover(
        volumes: [LocalVolume], home: URL?, now: Date, candidateLimit: Int = candidateLimit,
        progress: @escaping @Sendable (String, Int) -> Void = { _, _ in }
    ) throws -> MacCleanupReport {
        try Task.checkCancellation()
        var issues: [String] = []
        var issueCount = 0
        func addIssue(_ message: String) {
            issueCount += 1
            if issues.count < issueLimit { issues.append(message) }
        }
        var directories: [String: Rule] = [:]
        if let home {
            for rule in rules { directories[rule.directory(under: home).path] = rule }
            if volumes.contains(where: { $0.url.path == startupDataPath }),
               !home.path.hasPrefix("/Volumes/"), !home.path.hasPrefix(startupDataPath + "/") {
                if let alias = homeForScan(home, scannedPath: startupDataPath) {
                    for rule in rules { directories[rule.directory(under: alias).path] = rule }
                } else {
                    addIssue("O caminho da pasta pessoal no volume de inicialização não pôde ser confirmado.")
                }
            }
        } else {
            addIssue(MacCleanupError.accountHomeUnavailable.localizedDescription)
        }
        if volumes.isEmpty { addIssue("Nenhum volume local disponível para consulta.") }

        let cutoff = cutoff(for: now)
        let mounts = try LocalFilesystem.mounts()
        var candidates: [CleanupCandidate] = []
        var limited = false
        var visited = 0
        for volume in volumes {
            try Task.checkCancellation()
            let previous = visited
            var observed = 0
            progress(volume.url.path, previous)
            do {
                let coverage = try FullWalk.run(root: volume.url, expectedMountIdentity: volume.mountedIdentity) { item in
                    if item.kind != .directoryLeave {
                        observed += 1
                        if observed.isMultiple(of: 512) { progress(item.url.path, previous + observed) }
                    }
                    guard item.kind == .file, let entry = item.entry, entry.allocatedBytes > 0,
                          let snapshot = entry.fingerprint, qualifies(snapshot, cutoff: cutoff) else { return }
                    let scope: CleanupCandidate.Scope
                    let reason: String
                    if let home, let rule = directories[entry.url.deletingLastPathComponent().path],
                       rule.matches(entry.name) {
                        scope = .accountHome(home)
                        reason = rule.reason
                    } else if let source = pythonSource(for: entry.url),
                              pythonSourceExists(source, device: snapshot.identity.device, mounts: mounts) {
                        scope = .pythonSource(source)
                        reason = pythonReason
                    } else {
                        return
                    }
                    guard candidates.count < candidateLimit else {
                        limited = true
                        return
                    }
                    candidates.append(CleanupCandidate(url: entry.url, allocatedBytes: entry.allocatedBytes,
                                                       lastModified: snapshot.lastModified, reason: reason,
                                                       scope: scope, snapshot: snapshot))
                }
                visited += max(coverage.visited, observed)
                for issue in coverage.issues { addIssue("\(issue.url.path): \(issue.message)") }
                issueCount += max(0, coverage.issueCount - coverage.issues.count)
            } catch is CancellationError {
                throw CancellationError()
            } catch {
                visited += observed
                addIssue("\(volume.name): \(error.localizedDescription)")
            }
            progress(volume.url.path, visited)
        }
        try Task.checkCancellation()
        if limited { addIssue("A prévia atingiu o limite de \(candidateLimit) candidatos.") }
        if issueCount > issues.count { issues.append("Outras ocorrências omitidas: \(issueCount - issues.count).") }
        return MacCleanupReport(candidates: sorted(candidates), checkedLocations: volumes.count,
                                visitedEntries: visited, coverageIssueCount: issueCount, issues: issues)
    }

    public static func preview(report: ScanReport, now: Date = .now) -> [CleanupCandidate] {
        guard let home = accountHome() else { return [] }
        return preview(report: report, home: home, now: now)
    }

    private static func accountHome() -> URL? {
        var user = passwd()
        var result: UnsafeMutablePointer<passwd>?
        var buffer = [CChar](repeating: 0, count: 16_384)
        return buffer.withUnsafeMutableBufferPointer { storage in
            guard getpwuid_r(geteuid(), &user, storage.baseAddress, storage.count, &result) == 0,
                  result != nil, let raw = user.pw_dir, let path = String(validatingUTF8: raw),
                  path.hasPrefix("/") else { return nil }
            return URL(fileURLWithPath: path, isDirectory: true)
        }
    }

    static func preview(report: ScanReport, home: URL, now: Date) -> [CleanupCandidate] {
        guard let scannedHome = homeForScan(home, scannedPath: report.root.url.path) else { return [] }
        let cutoff = cutoff(for: now)
        var pending = [report.root]
        var result: [CleanupCandidate] = []
        while let entry = pending.popLast() {
            pending.append(contentsOf: entry.children)
            guard entry.kind == .file, entry.allocatedBytes > 0, let snapshot = entry.fingerprint,
                  let reason = reasonForEntry(entry.url, under: scannedHome),
                  qualifies(snapshot, cutoff: cutoff) else { continue }
            result.append(CleanupCandidate(url: entry.url, allocatedBytes: entry.allocatedBytes,
                                           lastModified: snapshot.lastModified, reason: reason,
                                           scope: .accountHome(home), snapshot: snapshot))
        }
        return sorted(result)
    }

    private static func sorted(_ candidates: [CleanupCandidate]) -> [CleanupCandidate] {
        candidates.sorted {
            if $0.allocatedBytes != $1.allocatedBytes { return $0.allocatedBytes > $1.allocatedBytes }
            return $0.url.path < $1.url.path
        }
    }

    public static func moveToTrash(_ candidate: CleanupCandidate) throws -> URL {
        try Task.checkCancellation()
        switch candidate.scope {
        case .accountHome(let home):
            guard let scannedHome = homeForScan(home, scannedPath: candidate.url.path),
                  reasonForEntry(candidate.url, under: scannedHome) != nil else { throw CleanupError.changed }
        case .pythonSource(let source):
            guard pythonSource(for: candidate.url) == source else { throw CleanupError.changed }
        }
        let destination: URL? = try VerifiedFileCapture.withFile(at: candidate.url, snapshot: candidate.snapshot,
                                                                  requirements: .quickCleanup) { fingerprint in
            qualifies(fingerprint, cutoff: cutoff(for: .now))
        } operate: { file in
            if case .pythonSource(let source) = candidate.scope {
                guard try checkPythonHeader(file),
                      pythonSourceExists(source, device: candidate.snapshot.identity.device, mounts: file.mounts) else {
                    throw CleanupError.changed
                }
            }
            try file.checkStagePath()
            var destination: NSURL?
            try FileManager.default.trashItem(at: file.url, resultingItemURL: &destination)
            return destination.map { $0 as URL }
        }
        guard let destination else { throw CleanupError.trashDestinationUnknown }
        return destination
    }

    private static func homeForScan(_ home: URL, scannedPath: String) -> URL? {
        let dataPrefix = startupDataPath + "/"
        guard scannedPath == startupDataPath || scannedPath.hasPrefix(dataPrefix) else { return home }
        guard home.path != startupDataPath else { return nil }
        if home.path.hasPrefix(dataPrefix) { return home }

        // A firmlink may give the same directory a second spelling on the startup Data volume.
        let alternate = URL(fileURLWithPath: startupDataPath + home.path, isDirectory: true)
        return try? LocalFilesystem.withoutMaterialization {
            let mounts = try LocalFilesystem.mounts()
            let original = try LocalFilesystem.openDirectory(home, mounts: mounts)
            defer { close(original.fd) }
            let alias = try LocalFilesystem.openDirectory(alternate, mounts: mounts)
            defer { close(alias.fd) }
            guard FileIdentity(original.metadata) == FileIdentity(alias.metadata) else {
                throw CleanupError.changed
            }
            return alias.url
        }
    }

    private static func cutoff(for now: Date) -> TimeInterval {
        now.addingTimeInterval(-minimumAge).timeIntervalSince1970
    }

    private static func qualifies(_ fingerprint: FileFingerprint, cutoff: TimeInterval) -> Bool {
        fingerprint.owner == geteuid() && fingerprint.links == 1
            && fingerprint.mode & mode_t(S_IFMT) == mode_t(S_IFREG)
            && fingerprint.flags & ~UInt32(UF_COMPRESSED) == 0
            && Double(fingerprint.accessedSeconds) < cutoff
            && Double(fingerprint.modificationSeconds) + Double(fingerprint.modificationNanos) / 1e9 < cutoff
    }

    private static let pythonFilename = try! NSRegularExpression(
        pattern: #"^(.+)\.cpython-[0-9]+(?:\.opt-[12])?\.pyc\z"#
    )

    private static func pythonSource(for url: URL) -> URL? {
        let cacheDirectory = url.deletingLastPathComponent()
        guard url.pathExtension == "pyc", cacheDirectory.lastPathComponent == "__pycache__",
              !ManualDeletion.protectedPath(url) else { return nil }
        let name = url.lastPathComponent
        guard let match = pythonFilename.firstMatch(in: name, range: NSRange(name.startIndex..., in: name)),
              let base = Range(match.range(at: 1), in: name) else { return nil }
        return cacheDirectory.deletingLastPathComponent().appendingPathComponent(String(name[base]) + ".py",
                                                                                 isDirectory: false)
    }

    private static func pythonSourceExists(_ source: URL, device: dev_t, mounts: LocalFilesystem.Mounts) -> Bool {
        guard let directory = try? LocalFilesystem.openDirectory(source.deletingLastPathComponent(), mounts: mounts) else {
            return false
        }
        defer { close(directory.fd) }
        guard let metadata = try? LocalFilesystem.readMetadata(parent: directory.fd, name: source.lastPathComponent,
                                                                url: source) else { return false }
        return metadata.st_dev == device && metadata.st_uid == geteuid()
            && LocalFilesystem.type(metadata) == S_IFREG && !LocalFilesystem.isDataless(metadata)
    }

    private static func checkPythonHeader(_ file: VerifiedFileCapture.CapturedFile) throws -> Bool {
        let fd = openat(file.parentFD, file.url.lastPathComponent, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { throw ScanError.filesystem(file.url.path, errno) }
        defer { close(fd) }
        var metadata = stat()
        guard fstat(fd, &metadata) == 0,
              VerifiedFileCapture.matches(FileFingerprint(metadata), file.metadata,
                                          changeTime: true, accessTime: true) else { throw CleanupError.changed }
        var header = [UInt8](repeating: 0, count: 16)
        let length = header.withUnsafeMutableBytes { pread(fd, $0.baseAddress, $0.count, 0) }
        if length < 0 { throw ScanError.filesystem(file.url.path, errno) }
        guard length == header.count else { return false }
        let current = try LocalFilesystem.readMetadata(parent: file.parentFD, name: file.url.lastPathComponent,
                                                        url: file.url)
        guard VerifiedFileCapture.matches(FileFingerprint(current), file.metadata,
                                          changeTime: true, accessTime: false) else { throw CleanupError.changed }
        return header[0] != 0 && header[2] == 13 && header[3] == 10 && [0, 1, 3].contains(header[4])
            && header[5..<8].allSatisfy { $0 == 0 }
    }

    private static func reasonForEntry(_ url: URL, under home: URL) -> String? {
        let directory = url.deletingLastPathComponent().path
        return rules.first {
            $0.directory(under: home).path == directory && $0.matches(url.lastPathComponent)
        }?.reason
    }
}

enum VerifiedFileCapture {
    enum Requirements {
        case quickCleanup, manualDeletion
    }

    static func hasPrivateOwner(_ directory: stat) -> Bool {
        directory.st_uid == geteuid() && directory.st_mode & mode_t(S_IWGRP | S_IWOTH) == 0
    }

    struct CapturedFile {
        let url: URL
        let parentFD: Int32
        let metadata: FileFingerprint
        let mounts: LocalFilesystem.Mounts

        func checkStagePath() throws {
            let checked = try LocalFilesystem.openDirectory(url.deletingLastPathComponent(), mounts: mounts)
            defer { close(checked.fd) }
            var stage = stat()
            guard fstat(parentFD, &stage) == 0, FileIdentity(checked.metadata) == FileIdentity(stage) else {
                throw CleanupError.changed
            }
        }
    }

    static func withFile<T>(
        at url: URL,
        snapshot: FileFingerprint,
        requirements: Requirements,
        eligible: (FileFingerprint) -> Bool,
        operate: (CapturedFile) throws -> T
    ) throws -> T {
        try Task.checkCancellation()
        return try LocalFilesystem.withoutMaterialization {
            let mounts = try LocalFilesystem.mounts()
            let parent = try LocalFilesystem.openDirectory(url.deletingLastPathComponent(), mounts: mounts)
            defer { close(parent.fd) }
            let quickCleanup = requirements == .quickCleanup
            if quickCleanup && !hasPrivateOwner(parent.metadata) {
                throw CleanupError.unsafeParent
            }
            let name = url.lastPathComponent
            let stageName = ".DiscoLume-" + UUID().uuidString
            let stageURL = parent.url.appendingPathComponent(stageName, isDirectory: true)
            let stagedFile = stageURL.appendingPathComponent(name, isDirectory: false)
            guard mkdirat(parent.fd, stageName, 0o700) == 0 else {
                throw ScanError.filesystem(stageURL.path, errno)
            }
            defer { _ = unlinkat(parent.fd, stageName, AT_REMOVEDIR) }
            let stage = openat(parent.fd, stageName, LocalFilesystem.directoryFlags)
            guard stage >= 0 else { throw ScanError.filesystem(stageURL.path, errno) }
            defer { close(stage) }

            let current = FileFingerprint(try LocalFilesystem.readMetadata(parent: parent.fd, name: name, url: url))
            guard matches(current, snapshot, changeTime: true, accessTime: quickCleanup),
                  eligible(current) else { throw CleanupError.changed }
            // Capture the directory entry before verifying what the rename actually moved.
            guard renameatx_np(parent.fd, name, stage, name, UInt32(RENAME_EXCL)) == 0 else {
                throw ScanError.filesystem(url.path, errno)
            }

            do {
                let captured = FileFingerprint(try LocalFilesystem.readMetadata(parent: stage, name: name, url: stagedFile))
                guard matches(captured, current, changeTime: false, accessTime: quickCleanup) else {
                    throw CleanupError.changed
                }
                try Task.checkCancellation()
                return try operate(CapturedFile(url: stagedFile, parentFD: stage, metadata: captured, mounts: mounts))
            } catch {
                if renameatx_np(stage, name, parent.fd, name, UInt32(RENAME_EXCL)) != 0 {
                    throw CleanupError.recoverableFile(stagedFile)
                }
                throw error
            }
        }
    }

    static func matches(
        _ current: FileFingerprint, _ snapshot: FileFingerprint, changeTime: Bool, accessTime: Bool
    ) -> Bool {
        current.identity == snapshot.identity && current.owner == snapshot.owner
            && current.mode == snapshot.mode && current.links == snapshot.links
            && current.flags == snapshot.flags && current.size == snapshot.size
            && current.blocks == snapshot.blocks
            && current.modificationSeconds == snapshot.modificationSeconds
            && current.modificationNanos == snapshot.modificationNanos
            && (!changeTime || (current.changeSeconds == snapshot.changeSeconds
                && current.changeNanos == snapshot.changeNanos))
            && (!accessTime || (current.accessedSeconds == snapshot.accessedSeconds
                && current.accessedNanos == snapshot.accessedNanos))
    }
}
