import Darwin
import Foundation

public struct CleanupCandidate: Identifiable, Sendable {
    public let url: URL
    public let allocatedBytes: Int64
    public let lastModified: Date
    public let reason: String
    public var name: String { url.lastPathComponent }
    public var id: URL { url }

    fileprivate let home: URL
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

public enum QuickCleanup {
    private static let minimumAge: TimeInterval = 30 * 24 * 60 * 60
    private static let startupDataPath = "/System/Volumes/Data"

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
        var pending = [report.root]
        var result: [CleanupCandidate] = []
        while let entry = pending.popLast() {
            pending.append(contentsOf: entry.children)
            guard entry.kind == .file, entry.allocatedBytes > 0, let snapshot = entry.fingerprint,
                  let reason = reasonForEntry(entry.url, under: scannedHome),
                  qualifies(snapshot, now: now) else { continue }
            result.append(CleanupCandidate(url: entry.url, allocatedBytes: entry.allocatedBytes,
                                           lastModified: snapshot.lastModified, reason: reason,
                                           home: home, snapshot: snapshot))
        }
        return result.sorted {
            if $0.allocatedBytes != $1.allocatedBytes { return $0.allocatedBytes > $1.allocatedBytes }
            return $0.url.path < $1.url.path
        }
    }

    public static func moveToTrash(_ candidate: CleanupCandidate) throws -> URL {
        guard let scannedHome = homeForScan(candidate.home, scannedPath: candidate.url.path),
              reasonForEntry(candidate.url, under: scannedHome) != nil else { throw CleanupError.changed }
        let destination: URL? = try VerifiedFileCapture.withFile(at: candidate.url, snapshot: candidate.snapshot,
                                                requirements: .quickCleanup) { fingerprint in
            qualifies(fingerprint, now: .now)
        } operate: { file in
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

    private static func qualifies(_ fingerprint: FileFingerprint, now: Date) -> Bool {
        let cutoff = now.addingTimeInterval(-minimumAge).timeIntervalSince1970
        return fingerprint.owner == geteuid() && fingerprint.links == 1
            && fingerprint.mode & mode_t(S_IFMT) == mode_t(S_IFREG)
            && fingerprint.flags & ~UInt32(UF_COMPRESSED) == 0
            && Double(fingerprint.accessedSeconds) < cutoff
            && fingerprint.lastModified.timeIntervalSince1970 < cutoff
    }

    private static func reasonForEntry(_ url: URL, under home: URL) -> String? {
        let directory = url.deletingLastPathComponent().path
        let name = url.lastPathComponent
        if directory == home.appendingPathComponent(".npm/_logs", isDirectory: true).path,
           name.range(of: #"^\d{4}-\d{2}-\d{2}T\d{2}_\d{2}_\d{2}_\d{3}Z-debug-\d+\.log$"#,
                      options: .regularExpression) != nil {
            return "Log de depuração antigo gerado pelo npm."
        }

        if directory == home.appendingPathComponent("Library/Caches/Homebrew/downloads", isDirectory: true).path,
           name.range(of: #"^[0-9a-f]{64}--[A-Za-z0-9+._-]+\.(tar\.(gz|bz2|xz|zst)|tgz|zip)$"#,
                      options: .regularExpression) != nil {
            return "Arquivo de download antigo que o Homebrew pode baixar novamente."
        }
        return nil
    }
}

enum VerifiedFileCapture {
    enum Requirements {
        case quickCleanup, manualDeletion
    }

    struct CapturedFile {
        let url: URL
        let parentFD: Int32
        let metadata: FileFingerprint
        fileprivate let mounts: LocalFilesystem.Mounts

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
            if quickCleanup && (parent.metadata.st_uid != geteuid()
                || parent.metadata.st_mode & mode_t(S_IWGRP | S_IWOTH) != 0) {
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
