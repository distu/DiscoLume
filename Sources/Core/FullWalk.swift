import Darwin
import Foundation

public enum WalkKind: Sendable { case directoryEnter, directoryLeave, file }
public struct WalkItem: Sendable {
    public let url: URL
    public let kind: WalkKind
    public let entry: DiskEntry?
    public let depth: Int
}
public struct WalkCoverage: Sendable {
    public fileprivate(set) var visited = 0
    public fileprivate(set) var issueCount = 0
    public fileprivate(set) var issues: [ScanIssue] = []

    fileprivate mutating func issue(_ url: URL, _ reason: String) {
        issueCount += 1
        if issues.count < 200 { issues.append(ScanIssue(url: url, message: reason)) }
    }
}

/// Depth-first enumeration retains directory streams only for the current branch.
/// Names are resolved at their open parent descriptor. Children on other mounts
/// are handled at their own volume root, never as an implicit network access.
public enum FullWalk {
    private final class Frame {
        let stream: UnsafeMutablePointer<DIR>
        let url: URL
        let baseline: Int
        init(stream: UnsafeMutablePointer<DIR>, url: URL, baseline: Int) {
            self.stream = stream; self.url = url; self.baseline = baseline
        }
        deinit { closedir(stream) }
    }

    struct MountBoundary {
        private let root: (Int32, Int32)?

        init(directory: LocalFilesystem.Directory, mounts: LocalFilesystem.Mounts) throws {
            // Volume-wide analysis owns one mount. An explicitly chosen subfolder
            // can still contain readable firmlinks on the same device.
            if mounts.mountpoints.contains(LocalFilesystem.Mounts.pathKey(directory.url.path)) {
                root = try Self.mountID(at: directory.fd, url: directory.url)
            } else {
                root = nil
            }
        }

        func contains(_ fd: Int32, at url: URL) throws -> Bool {
            guard let root else { return true }
            // APFS firmlinks can keep st_dev unchanged across different mounts.
            return try Self.mountID(at: fd, url: url) == root
        }

        private static func mountID(at fd: Int32, url: URL) throws -> (Int32, Int32) {
            var mount = statfs()
            guard fstatfs(fd, &mount) == 0 else { throw ScanError.filesystem(url.path, errno) }
            return mount.f_fsid.val
        }
    }

    public static func run(root: URL, expectedMountIdentity: String? = nil,
                           visit: (WalkItem) throws -> Void) throws -> WalkCoverage {
        try LocalFilesystem.withoutMaterialization {
            let mounts = try LocalFilesystem.mounts()
            let location = try LocalFilesystem.openDirectory(root, mounts: mounts, expectedMountIdentity: expectedMountIdentity,
                                                            includeResidentDirectories: true)
            let boundary: MountBoundary
            do {
                boundary = try MountBoundary(directory: location, mounts: mounts)
            } catch {
                close(location.fd)
                throw error
            }
            guard let stream = fdopendir(location.fd) else {
                let code = errno; close(location.fd); throw ScanError.filesystem(root.path, code)
            }
            var coverage = WalkCoverage()
            var stack = [Frame(stream: stream, url: location.url, baseline: 0)]
            let mountNames = Set(mounts.mountpoints.map { ($0 as NSString).lastPathComponent.lowercased() })
            func directory(_ url: URL, _ kind: WalkKind, _ depth: Int, _ complete: Bool) throws {
                let entry = DiskEntry(url: url, kind: .directory, logicalBytes: 0, allocatedBytes: 0,
                                      children: [], isComplete: complete, fingerprint: nil)
                try visit(WalkItem(url: url, kind: kind, entry: entry, depth: depth))
            }
            coverage.visited += 1
            try directory(location.url, .directoryEnter, 0, true)
            while let frame = stack.last {
                try Task.checkCancellation()
                errno = 0
                guard let next = readdir(frame.stream) else {
                    let code = errno
                    if code != 0 { coverage.issue(frame.url, String(cString: strerror(code))) }
                    try directory(frame.url, .directoryLeave, stack.count - 1, frame.baseline == coverage.issueCount)
                    stack.removeLast()
                    continue
                }
                let name = withUnsafePointer(to: &next.pointee.d_name) {
                    $0.withMemoryRebound(to: CChar.self, capacity: Int(next.pointee.d_namlen) + 1) { String(validatingUTF8: $0) }
                }
                guard let name else { coverage.issue(frame.url, "Nome de arquivo inválido para UTF-8."); continue }
                if name == "." || name == ".." { continue }
                coverage.visited += 1
                let url = frame.url.appendingPathComponent(name, isDirectory: false)
                if mountNames.contains(name.lowercased()), mounts.mountpoints.contains(LocalFilesystem.Mounts.pathKey(url.path)) { continue }
                let fd = dirfd(frame.stream)
                var st = stat()
                guard fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 else {
                    let code = errno; coverage.issue(url, String(cString: strerror(code))); continue
                }
                if st.st_dev != location.metadata.st_dev { continue }
                if LocalFilesystem.isDataless(st) {
                    coverage.issue(url, "Conteúdo disponível apenas sob demanda."); continue
                }
                switch LocalFilesystem.type(st) {
                case S_IFDIR:
                    let folder = frame.url.appendingPathComponent(name, isDirectory: true)
                    let depth = stack.count
                    let child = openat(fd, name, LocalFilesystem.directoryFlags)
                    var opened = stat()
                    var failure: String
                    if child < 0 {
                        failure = String(cString: strerror(errno))
                    } else if fstat(child, &opened) != 0 {
                        failure = String(cString: strerror(errno))
                    } else if FileIdentity(opened) != FileIdentity(st) || LocalFilesystem.isDataless(opened) {
                        failure = String(cString: strerror(ESTALE))
                    } else {
                        let containsChild: Bool?
                        do {
                            containsChild = try boundary.contains(child, at: folder)
                            failure = ""
                        } catch {
                            containsChild = nil
                            failure = error.localizedDescription
                        }
                        if let containsChild {
                            guard containsChild else {
                                close(child)
                                continue
                            }
                            if let childStream = fdopendir(child) {
                                stack.append(Frame(stream: childStream, url: folder, baseline: coverage.issueCount))
                                try directory(folder, .directoryEnter, depth, true)
                                continue
                            }
                            failure = String(cString: strerror(errno))
                        }
                    }
                    if child >= 0 { close(child) }
                    try directory(folder, .directoryEnter, depth, true)
                    coverage.issue(folder, failure)
                    try directory(folder, .directoryLeave, depth, false)
                case S_IFREG:
                    let entry = DiskEntry(url: url, kind: .file, logicalBytes: max(0, st.st_size),
                                          allocatedBytes: max(0, st.st_blocks) * 512, children: [],
                                          isComplete: true, fingerprint: FileFingerprint(st))
                    try visit(WalkItem(url: url, kind: .file, entry: entry, depth: stack.count))
                default: continue
                }
            }
            return coverage
        }
    }
}
