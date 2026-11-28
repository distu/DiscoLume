import Darwin
import Foundation

public enum ManualDeletionError: LocalizedError, Sendable {
    case unsupportedItem
    case protectedData
    case unreadableFile

    public var errorDescription: String? {
        switch self {
        case .unsupportedItem:
            return "Selecione um arquivo regular sem outros links ou atributos que impeçam a exclusão."
        case .protectedData:
            return "Exclusão bloqueada para dados de banco, máquina virtual, volume ou Docker."
        case .unreadableFile:
            return "O arquivo não pôde ser lido para verificar se contém dados protegidos."
        }
    }
}

public enum ManualDeletion {
    /// Checks the scan metadata and path. Deletion also verifies the current file and its signature.
    public static func canDelete(_ entry: DiskEntry) -> Bool {
        entry.kind == .file && entry.isComplete && entry.fingerprint.map(eligible) == true
            && !protectedPath(entry.url)
    }

    public static func delete(_ entry: DiskEntry) throws {
        guard !protectedPath(entry.url) else { throw ManualDeletionError.protectedData }
        guard entry.kind == .file, entry.isComplete, let snapshot = entry.fingerprint, eligible(snapshot) else {
            throw ManualDeletionError.unsupportedItem
        }
        try VerifiedFileCapture.withFile(at: entry.url, snapshot: snapshot,
                                         requirements: .manualDeletion, eligible: eligible) { file in
            let name = file.url.lastPathComponent
            let fd = openat(file.parentFD, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            guard fd >= 0 else { throw ManualDeletionError.unreadableFile }
            defer { close(fd) }
            var metadata = stat()
            guard fstat(fd, &metadata) == 0,
                  VerifiedFileCapture.matches(FileFingerprint(metadata), file.metadata,
                                              changeTime: true, accessTime: false) else {
                throw CleanupError.changed
            }
            guard try !protectedContent(fd: fd, size: file.metadata.size) else {
                throw ManualDeletionError.protectedData
            }
            try file.checkStagePath()
            let current = try LocalFilesystem.readMetadata(parent: file.parentFD, name: name, url: file.url)
            guard VerifiedFileCapture.matches(FileFingerprint(current), file.metadata,
                                              changeTime: true, accessTime: false) else {
                throw CleanupError.changed
            }
            try Task.checkCancellation()
            guard unlinkat(file.parentFD, name, 0) == 0 else {
                throw ScanError.filesystem(entry.url.path, errno)
            }
        }
    }

    private static func eligible(_ fingerprint: FileFingerprint) -> Bool {
        let blockedFlags = UInt32(UF_IMMUTABLE | SF_IMMUTABLE | UF_APPEND | SF_APPEND | SF_NOUNLINK | SF_DATALESS)
        return fingerprint.links == 1 && fingerprint.mode & mode_t(S_IFMT) == mode_t(S_IFREG)
            && fingerprint.flags & blockedFlags == 0
    }

    private static let protectedComponents: Set<String> = [
        ".docker", "docker-desktop", ".colima", ".orbstack", ".lima", ".finch",
        ".rancher-desktop", "rancher-desktop", ".podman", "podman", "containerd",
        "docker-volumes", "docker_volumes", "docker-data", "docker_data",
        "pgdata", "pg_wal", "pg_xlog", "pg_tblspc", "postgresql", "mysql", "mariadb",
        "mongodb", "redis", "valkey", "cassandra", "cockroach", "database", "databases"
    ]

    private static let protectedExtensions: Set<String> = [
        "qcow", "qcow2",
        "qed", "vmdk", "vdi", "vhd", "vhdx", "hdd", "vmem", "vmsn", "utm", "pvm",
        "db", "db3", "sqlite", "sqlite2", "sqlite3", "duckdb", "sql", "dump", "bak",
        "rdb", "aof", "mdb", "accdb", "ibd", "myd", "myi", "sst", "ldb", "bson", "realm", "wal"
    ]

    private static let knownDiskNames: Set<String> = [
        "docker.raw", "docker.qcow2", "vm.raw", "vm.img", "disk.img", "disk.raw"
    ]

    private static func protectedPath(_ url: URL) -> Bool {
        let components = url.pathComponents.map { $0.precomposedStringWithCanonicalMapping.lowercased() }
        guard let name = components.last else { return true }
        return knownDiskNames.contains(name)
            || zip(components, components.dropFirst()).contains { $0 == "lib" && $1 == "docker" }
            || components.contains {
                protectedComponents.contains($0) || $0.hasPrefix("com.docker.")
                    || $0.hasPrefix("io.podman.") || $0.hasPrefix("dev.orbstack.")
            }
            || name.split(separator: ".", omittingEmptySubsequences: false).dropFirst()
                .contains { protectedExtensions.contains(String($0)) }
            || [".sqlite-wal", ".sqlite-shm", ".db-wal", ".db-shm", ".sqlite3-wal", ".sqlite3-shm",
                ".sqlite-journal", ".sqlite3-journal", ".db-journal"].contains(where: name.hasSuffix)
            || name == "pg_version"
    }

    private static func protectedContent(fd: Int32, size: Int64) throws -> Bool {
        let header = try read(fd: fd, at: 0, count: 72)
        let signatures: [[UInt8]] = [
            Array("SQLite format 3\0".utf8), Array("PGDMP".utf8), Array("REDIS".utf8), Array("vhdxfile".utf8),
            Array("KDMV".utf8), Array("COWD".utf8), Array("<<< Oracle VM VirtualBox Disk Image >>>".utf8),
            [0x51, 0x46, 0x49, 0xfb], [0x51, 0x45, 0x44, 0x00]
        ]
        if signatures.contains(where: { header.starts(with: $0) }) { return true }
        if header.count >= 68, header[64..<68].elementsEqual([0x7f, 0x10, 0xda, 0xbe]) { return true }
        if size >= 512 {
            let trailer = try read(fd: fd, at: size - 512, count: 8)
            if trailer.starts(with: "conectix".utf8) { return true }
        }
        return false
    }

    private static func read(fd: Int32, at offset: Int64, count: Int) throws -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: count)
        let received = bytes.withUnsafeMutableBytes { pread(fd, $0.baseAddress, count, offset) }
        guard received >= 0 else { throw ManualDeletionError.unreadableFile }
        return Array(bytes.prefix(received))
    }
}
