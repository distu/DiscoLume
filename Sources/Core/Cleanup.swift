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
    case trashDestinationUnknown
    case recoverableFile(URL)

    public var errorDescription: String? {
        switch self {
        case .changed: return "O arquivo mudou desde a prévia. Analise a pasta novamente."
        case .trashDestinationUnknown: return "O macOS não forneceu a localização do arquivo na Lixeira."
        case .recoverableFile(let url):
            return "O arquivo continua recuperável em \(url.path). O local original está ocupado ou indisponível."
        }
    }
}

public enum QuickCleanup {
    private static let minimumAge: TimeInterval = 30 * 24 * 60 * 60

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
        var pending = [report.root]
        var result: [CleanupCandidate] = []
        while let entry = pending.popLast() {
            pending.append(contentsOf: entry.children)
            guard entry.kind == .file, entry.allocatedBytes > 0, let snapshot = entry.fingerprint,
                  let reason = reasonForEntry(entry.url, under: home),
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
        try Task.checkCancellation()
        return try LocalFilesystem.withoutMaterialization {
            try trash(candidate)
        }
    }

    private static func trash(_ candidate: CleanupCandidate) throws -> URL {
        let mounts = try LocalFilesystem.mounts()
        guard reasonForEntry(candidate.url, under: candidate.home) != nil else { throw CleanupError.changed }
        let parent = try LocalFilesystem.openDirectory(candidate.url.deletingLastPathComponent(), mounts: mounts)
        defer { close(parent.fd) }
        guard parent.metadata.st_uid == geteuid(),
              parent.metadata.st_mode & mode_t(S_IWGRP | S_IWOTH) == 0 else { throw CleanupError.changed }

        let name = candidate.name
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

        let current = try LocalFilesystem.readMetadata(parent: parent.fd, name: name, url: candidate.url)
        guard FileFingerprint(current) == candidate.snapshot, qualifies(candidate.snapshot, now: .now) else {
            throw CleanupError.changed
        }
        guard renameatx_np(parent.fd, name, stage, name, UInt32(RENAME_EXCL)) == 0 else {
            throw ScanError.filesystem(candidate.url.path, errno)
        }

        var destination: NSURL?
        do {
            let captured = try LocalFilesystem.readMetadata(parent: stage, name: name, url: stagedFile)
            let checked = try LocalFilesystem.openDirectory(stageURL, mounts: mounts)
            defer { close(checked.fd) }
            var stageMetadata = stat()
            guard fstat(stage, &stageMetadata) == 0,
                  FileIdentity(checked.metadata) == FileIdentity(stageMetadata),
                  matchesAfterRename(FileFingerprint(captured), candidate.snapshot) else {
                throw CleanupError.changed
            }
            try FileManager.default.trashItem(at: stagedFile, resultingItemURL: &destination)
        } catch {
            if renameatx_np(stage, name, parent.fd, name, UInt32(RENAME_EXCL)) != 0 {
                throw CleanupError.recoverableFile(stagedFile)
            }
            throw error
        }
        guard let destination else { throw CleanupError.trashDestinationUnknown }
        return destination as URL
    }

    private static func matchesAfterRename(_ captured: FileFingerprint, _ snapshot: FileFingerprint) -> Bool {
        captured.identity == snapshot.identity && captured.owner == snapshot.owner
            && captured.mode == snapshot.mode && captured.links == snapshot.links
            && captured.flags == snapshot.flags && captured.size == snapshot.size
            && captured.blocks == snapshot.blocks
            && captured.modificationSeconds == snapshot.modificationSeconds
            && captured.modificationNanos == snapshot.modificationNanos
            && captured.accessedSeconds == snapshot.accessedSeconds
            && captured.accessedNanos == snapshot.accessedNanos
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
