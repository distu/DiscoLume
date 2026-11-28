import Darwin
import Foundation
import UniformTypeIdentifiers

public struct ScanOptions: Sendable {
    public let maxEntries: Int
    public let maxDepth: Int

    public init(maxEntries: Int = 150_000, maxDepth: Int = 64) {
        self.maxEntries = min(500_000, max(1, maxEntries))
        self.maxDepth = min(128, max(0, maxDepth))
    }
}

public struct ScanProgress: Sendable {
    public let visitedEntries: Int
    public let currentPath: String
}

public struct ScanIssue: Identifiable, Sendable {
    public let url: URL
    public let message: String
    public var id: String { url.path + "\u{0}" + message }
}

public struct DiskEntry: Identifiable, Sendable {
    public enum Kind: String, Sendable {
        case directory, file, symbolicLink, package, skipped
    }

    public let url: URL
    public let kind: Kind
    public let logicalBytes: Int64
    public let allocatedBytes: Int64
    public let children: [DiskEntry]
    public let isComplete: Bool
    public var name: String { url.path == "/" ? "/" : url.lastPathComponent }
    public var id: URL { url }

    let fingerprint: FileFingerprint?
}

public struct ScanReport: Sendable {
    public let root: DiskEntry
    public let issues: [ScanIssue]
    public let issueCount: Int
    public let visitedEntries: Int
    public var isComplete: Bool { root.isComplete }
}

public enum ScanError: LocalizedError, Sendable {
    case invalidRoot
    case excludedLocation(String)
    case filesystem(String, Int32)

    public var errorDescription: String? {
        switch self {
        case .invalidRoot: return "Escolha uma pasta local comum."
        case .excludedLocation(let path): return "Local fora do escopo da análise local: \(path)"
        case .filesystem(let path, let code):
            return "\(path): \(String(cString: strerror(code)))"
        }
    }
}

public enum DiskScanner {
    public static func scan(
        root: URL,
        options: ScanOptions = .init(),
        progress: @escaping @Sendable (ScanProgress) -> Void = { _ in }
    ) async throws -> ScanReport {
        try scanSynchronously(root: root, options: options, progress: progress)
    }

    static func scanSynchronously(
        root: URL,
        options: ScanOptions = .init(),
        progress: @escaping @Sendable (ScanProgress) -> Void = { _ in }
    ) throws -> ScanReport {
        try Task.checkCancellation()
        return try LocalFilesystem.withoutMaterialization {
            try performScan(root: root, options: options, progress: progress)
        }
    }

    private static func performScan(
        root: URL,
        options: ScanOptions,
        progress: @escaping @Sendable (ScanProgress) -> Void
    ) throws -> ScanReport {
        let mounts = try LocalFilesystem.mounts()
        let location = try LocalFilesystem.openDirectory(root, mounts: mounts)
        defer { close(location.fd) }
        var worker = Scanner(options: options, progress: progress, device: location.metadata.st_dev, mounts: mounts.mountpoints)
        let entry = try worker.walk(url: location.url, metadata: location.metadata, opened: location.fd, depth: 0)
        progress(ScanProgress(visitedEntries: worker.visited, currentPath: location.url.path))
        try Task.checkCancellation()
        return ScanReport(root: entry, issues: worker.issues, issueCount: worker.issueCount, visitedEntries: worker.visited)
    }
}

struct FileIdentity: Hashable, Sendable {
    let device: dev_t
    let inode: ino_t

    init(_ metadata: stat) {
        device = metadata.st_dev
        inode = metadata.st_ino
    }
}

struct FileFingerprint: Equatable, Sendable {
    let identity: FileIdentity
    let owner: uid_t
    let mode: mode_t
    let links: nlink_t
    let flags: UInt32
    let size: off_t
    let blocks: blkcnt_t
    let modificationSeconds: Int
    let modificationNanos: Int
    let changeSeconds: Int
    let changeNanos: Int
    let accessedSeconds: Int
    let accessedNanos: Int

    init(_ metadata: stat) {
        identity = FileIdentity(metadata)
        owner = metadata.st_uid
        mode = metadata.st_mode
        links = metadata.st_nlink
        flags = metadata.st_flags
        size = metadata.st_size
        blocks = metadata.st_blocks
        modificationSeconds = metadata.st_mtimespec.tv_sec
        modificationNanos = metadata.st_mtimespec.tv_nsec
        changeSeconds = metadata.st_ctimespec.tv_sec
        changeNanos = metadata.st_ctimespec.tv_nsec
        accessedSeconds = metadata.st_atimespec.tv_sec
        accessedNanos = metadata.st_atimespec.tv_nsec
    }

    var lastModified: Date {
        Date(timeIntervalSince1970: Double(modificationSeconds) + Double(modificationNanos) / 1e9)
    }
}

enum LocalFilesystem {
    struct Directory {
        let url: URL
        let fd: Int32
        let metadata: stat
    }

    static let directoryFlags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK

    struct Mounts {
        let mountpoints: Set<String>
        let remoteOrAutomounted: Set<String>

        static func pathKey(_ path: String) -> String {
            path.precomposedStringWithCanonicalMapping.lowercased()
        }
    }

    static func withoutMaterialization<T>(_ work: () throws -> T) throws -> T {
        let policy = IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES
        let scope = IOPOL_SCOPE_THREAD
        let original = getiopolicy_np(policy, scope)
        guard original >= 0, setiopolicy_np(policy, scope, IOPOL_MATERIALIZE_DATALESS_FILES_OFF) == 0 else {
            throw ScanError.filesystem("Proteção de arquivos sob demanda", errno)
        }
        defer { _ = setiopolicy_np(policy, scope, original) }
        return try work()
    }

    struct MountedFilesystem: Sendable {
        let path: String
        let source: String
        let filesystem: String
        let identity: String
        let flags: UInt32
        let capacityBytes: Int64?

        var isLocal: Bool { flags & UInt32(MNT_LOCAL) != 0 && flags & UInt32(MNT_AUTOMOUNTED) == 0 }
        var isBrowsable: Bool { flags & UInt32(MNT_DONTBROWSE) == 0 }
        var isReadOnly: Bool { flags & UInt32(MNT_RDONLY) != 0 }
    }

    static func mountTable() throws -> [MountedFilesystem] {
        let wait = Int32(MNT_NOWAIT)
        let count = getfsstat(nil, 0, wait)
        guard count > 0, count < 16_384 else {
            throw ScanError.filesystem("Tabela de volumes", count < 0 ? errno : EOVERFLOW)
        }
        let capacity = Int(count) + 16
        var entries = Array(repeating: statfs(), count: capacity)
        let returned = entries.withUnsafeMutableBufferPointer {
            getfsstat($0.baseAddress, Int32($0.count * MemoryLayout.stride(ofValue: statfs())), wait)
        }
        guard returned >= 0, Int(returned) < capacity else {
            throw ScanError.filesystem("Tabela de volumes", returned < 0 ? errno : EOVERFLOW)
        }
        return entries.prefix(Int(returned)).compactMap { entry in
            guard let path = string(from: entry.f_mntonname) else { return nil }
            let source = string(from: entry.f_mntfromname) ?? ""
            let filesystem = string(from: entry.f_fstypename) ?? ""
            let (bytes, overflow) = entry.f_blocks.multipliedReportingOverflow(by: UInt64(entry.f_bsize))
            return MountedFilesystem(path: path, source: source, filesystem: filesystem,
                                     identity: mountIdentity(entry), flags: entry.f_flags,
                                     capacityBytes: overflow || bytes == 0 ? nil : Int64(exactly: bytes))
        }
    }

    private static func mountIdentity(_ mount: statfs) -> String {
        let id = mount.f_fsid.val
        return "\(id.0):\(id.1)"
    }

    private static func string<T>(from value: T) -> String? {
        withUnsafeBytes(of: value) { bytes in
            let end = bytes.firstIndex(of: 0) ?? bytes.count
            return String(bytes: bytes.prefix(end), encoding: .utf8)
        }
    }

    static func mounts() throws -> Mounts {
        let entries = try mountTable()
        return Mounts(mountpoints: Set(entries.map { Mounts.pathKey($0.path) }),
                      remoteOrAutomounted: Set(entries.filter { !$0.isLocal }.map { Mounts.pathKey($0.path) }))
    }

    static func openDirectory(_ input: URL, mounts: Mounts, expectedMountIdentity: String? = nil,
                              includeResidentDirectories: Bool = false) throws -> Directory {
        guard input.isFileURL, input.host.map({ $0.isEmpty || $0 == "localhost" }) ?? true,
              input.path.hasPrefix("/"), !input.path.utf8.contains(0),
              !input.pathComponents.contains("..") else { throw ScanError.invalidRoot }
        var path = URL(fileURLWithPath: "/", isDirectory: true)
        for component in input.pathComponents.dropFirst() where component != "." {
            try Task.checkCancellation()
            path.appendPathComponent(component, isDirectory: true)
            guard !mounts.remoteOrAutomounted.contains(Mounts.pathKey(path.path)),
                  includeResidentDirectories || (!isManagedCloud(path) && !isPackage(path)) else {
                throw ScanError.excludedLocation(path.path)
            }
        }

        let fd = open(path.path, (directoryFlags & ~O_NOFOLLOW) | O_NOFOLLOW_ANY)
        guard fd >= 0 else { throw ScanError.filesystem(path.path, errno) }
        do {
            var metadata = stat()
            try checkLocal(fd, url: path, expectedMountIdentity: expectedMountIdentity)
            guard fstat(fd, &metadata) == 0 else { throw ScanError.filesystem(path.path, errno) }
            guard !isDataless(metadata) else { throw ScanError.excludedLocation(path.path) }
            return Directory(url: path, fd: fd, metadata: metadata)
        } catch {
            close(fd)
            throw error
        }
    }

    static func readMetadata(parent: Int32, name: String, url: URL) throws -> stat {
        var metadata = stat()
        guard fstatat(parent, name, &metadata, AT_SYMLINK_NOFOLLOW) == 0 else {
            throw ScanError.filesystem(url.path, errno)
        }
        return metadata
    }

    static func checkLocal(_ fd: Int32, url: URL, expectedMountIdentity: String? = nil) throws {
        var mount = statfs()
        guard fstatfs(fd, &mount) == 0 else { throw ScanError.filesystem(url.path, errno) }
        guard mount.f_flags & UInt32(MNT_LOCAL) != 0, mount.f_flags & UInt32(MNT_AUTOMOUNTED) == 0 else {
            throw ScanError.excludedLocation(url.path)
        }
        if let expectedMountIdentity, mountIdentity(mount) != expectedMountIdentity {
            throw ScanError.excludedLocation("O volume montado mudou ou foi desconectado: \(url.path)")
        }
    }

    static func type(_ metadata: stat) -> mode_t { metadata.st_mode & mode_t(S_IFMT) }
    static func isDataless(_ metadata: stat) -> Bool { metadata.st_flags & UInt32(SF_DATALESS) != 0 }

    static func isPackage(_ url: URL) -> Bool {
        let ext = url.pathExtension.lowercased()
        guard !ext.isEmpty else { return false }
        guard let type = UTType(filenameExtension: ext, conformingTo: .directory) else { return false }
        return type.conforms(to: .package) || type.conforms(to: .bundle)
    }

    static func isManagedCloud(_ url: URL) -> Bool {
        // File Provider and iCloud containers may contain both resident and dataless files.
        let components = url.pathComponents
        return components.indices.dropLast().contains { index in
            components[index].caseInsensitiveCompare("Library") == .orderedSame
                && ["cloudstorage", "mobile documents"].contains(components[index + 1].lowercased())
        }
    }
}

private struct Scanner {
    let options: ScanOptions
    let progress: @Sendable (ScanProgress) -> Void
    let device: dev_t
    let mounts: Set<String>
    var visited = 0
    var filesWithMultipleLinks: Set<FileIdentity> = []
    var issues: [ScanIssue] = []
    var issueCount = 0

    mutating func walk(url: URL, metadata: stat, opened: Int32? = nil, depth: Int) throws -> DiskEntry {
        try Task.checkCancellation()
        visit(url)
        if metadata.st_dev != device || LocalFilesystem.isDataless(metadata) || LocalFilesystem.isManagedCloud(url) {
            return skipped(url, "Volume diferente, local na nuvem ou conteúdo sob demanda.")
        }

        switch LocalFilesystem.type(metadata) {
        case S_IFLNK:
            return DiskEntry(url: url, kind: .symbolicLink, logicalBytes: 0, allocatedBytes: 0,
                             children: [], isComplete: true, fingerprint: nil)
        case S_IFREG:
            let fingerprint = FileFingerprint(metadata)
            let countBlocks = fingerprint.links <= 1 || filesWithMultipleLinks.insert(fingerprint.identity).inserted
            let blocks = max(0, Int64(metadata.st_blocks))
            let bytes = blocks > Int64.max / 512 ? Int64.max : blocks * 512
            return DiskEntry(url: url, kind: .file, logicalBytes: max(0, metadata.st_size),
                             allocatedBytes: countBlocks ? bytes : 0, children: [], isComplete: true,
                             fingerprint: fingerprint)
        case S_IFDIR:
            if LocalFilesystem.isPackage(url) { return skipped(url, "Pacote ignorado.", kind: .package) }
            if depth >= options.maxDepth { return skipped(url, "Limite de profundidade atingido.") }
            return try walkDirectory(url: url, metadata: metadata, opened: opened, depth: depth)
        default:
            return skipped(url, "Tipo especial de arquivo ignorado.")
        }
    }

    private mutating func walkDirectory(url: URL, metadata: stat, opened: Int32?, depth: Int) throws -> DiskEntry {
        guard let opened else { return skipped(url, "A pasta mudou ou não pôde ser aberta.") }
        let copy = dup(opened)
        guard copy >= 0 else { return skipped(url, String(cString: strerror(errno))) }
        guard let stream = fdopendir(copy) else {
            let message = String(cString: strerror(errno))
            close(copy)
            return skipped(url, message)
        }
        defer { closedir(stream) }

        var children: [DiskEntry] = []
        var complete = true
        while true {
            try Task.checkCancellation()
            errno = 0
            guard let next = readdir(stream) else {
                if errno != 0 {
                    addIssue(url, String(cString: strerror(errno)))
                    complete = false
                }
                break
            }
            let name = withUnsafePointer(to: &next.pointee.d_name) { pointer in
                pointer.withMemoryRebound(to: CChar.self, capacity: Int(next.pointee.d_namlen) + 1) {
                    String(validatingUTF8: $0)
                }
            }
            if name == "." || name == ".." { continue }
            guard visited < options.maxEntries else {
                addIssue(url, "Limite de itens atingido.")
                complete = false
                break
            }
            guard let name else {
                visit(url)
                addIssue(url, "Nome de arquivo não representável em UTF-8.")
                complete = false
                continue
            }
            let childURL = url.appendingPathComponent(name, isDirectory: false)
            if mounts.contains(LocalFilesystem.Mounts.pathKey(childURL.path)) {
                visit(childURL)
                children.append(skipped(childURL, "Outro volume montado."))
                complete = false
                continue
            }
            do {
                let child = try LocalFilesystem.readMetadata(parent: opened, name: name, url: childURL)
                let childFD = openChildDirectory(parent: opened, url: childURL, name: name, metadata: child,
                                                 depth: depth + 1)
                defer { if let childFD { close(childFD) } }
                let entry = try walk(url: childURL, metadata: child, opened: childFD, depth: depth + 1)
                children.append(entry)
                complete = complete && entry.isComplete
            } catch is CancellationError {
                throw CancellationError()
            } catch {
                visit(childURL)
                children.append(skipped(childURL, error.localizedDescription))
                complete = false
            }
        }
        var current = stat()
        // A directory's access time can advance simply by enumerating it.
        if fstat(opened, &current) != 0 || current.st_ino != metadata.st_ino
            || current.st_mtimespec.tv_sec != metadata.st_mtimespec.tv_sec
            || current.st_mtimespec.tv_nsec != metadata.st_mtimespec.tv_nsec
            || current.st_ctimespec.tv_sec != metadata.st_ctimespec.tv_sec
            || current.st_ctimespec.tv_nsec != metadata.st_ctimespec.tv_nsec {
            addIssue(url, "A pasta mudou durante a análise.")
            complete = false
        }
        children.sort {
            if $0.allocatedBytes != $1.allocatedBytes { return $0.allocatedBytes > $1.allocatedBytes }
            return $0.name < $1.name
        }
        return DiskEntry(url: url, kind: .directory,
                         logicalBytes: children.reduce(0) { saturatingAdd($0, $1.logicalBytes) },
                         allocatedBytes: children.reduce(0) { saturatingAdd($0, $1.allocatedBytes) },
                         children: children, isComplete: complete, fingerprint: nil)
    }

    private func openChildDirectory(parent: Int32, url: URL, name: String, metadata: stat, depth: Int) -> Int32? {
        guard depth < options.maxDepth, LocalFilesystem.type(metadata) == S_IFDIR, metadata.st_dev == device,
              !LocalFilesystem.isDataless(metadata), !LocalFilesystem.isManagedCloud(url),
              !LocalFilesystem.isPackage(url) else { return nil }
        let fd = openat(parent, name, LocalFilesystem.directoryFlags)
        guard fd >= 0 else { return nil }
        var current = stat()
        guard fstat(fd, &current) == 0, !LocalFilesystem.isDataless(current),
              FileIdentity(current) == FileIdentity(metadata),
              (try? LocalFilesystem.checkLocal(fd, url: url)) != nil else {
            close(fd)
            return nil
        }
        return fd
    }

    private mutating func visit(_ url: URL) {
        visited += 1
        if visited == 1 || visited.isMultiple(of: 128) {
            progress(ScanProgress(visitedEntries: visited, currentPath: url.path))
        }
    }

    private mutating func skipped(_ url: URL, _ message: String, kind: DiskEntry.Kind = .skipped) -> DiskEntry {
        addIssue(url, message)
        return DiskEntry(url: url, kind: kind, logicalBytes: 0, allocatedBytes: 0, children: [],
                         isComplete: false, fingerprint: nil)
    }

    private mutating func addIssue(_ url: URL, _ message: String) {
        issueCount += 1
        if issues.count < 200 { issues.append(ScanIssue(url: url, message: message)) }
    }

    private func saturatingAdd(_ lhs: Int64, _ rhs: Int64) -> Int64 {
        lhs > Int64.max - rhs ? Int64.max : lhs + rhs
    }
}
