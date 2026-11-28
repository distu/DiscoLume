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
/// Names are resolved at their open parent descriptor. Children on other devices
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

    public static func run(root: URL, expectedMountIdentity: String? = nil,
                           visit: (WalkItem) throws -> Void) throws -> WalkCoverage {
        try LocalFilesystem.withoutMaterialization {
            let mounts = try LocalFilesystem.mounts()
            let location = try LocalFilesystem.openDirectory(root, mounts: mounts, expectedMountIdentity: expectedMountIdentity,
                                                            includeResidentDirectories: true)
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
                    try directory(folder, .directoryEnter, stack.count, true)
                    let child = openat(fd, name, LocalFilesystem.directoryFlags)
                    var opened = stat()
                    var failure: Int32 = 0
                    if child < 0 { failure = errno }
                    else if fstat(child, &opened) != 0 { failure = errno }
                    else if FileIdentity(opened) != FileIdentity(st) || LocalFilesystem.isDataless(opened) { failure = ESTALE }
                    else if let childStream = fdopendir(child) {
                        stack.append(Frame(stream: childStream, url: folder, baseline: coverage.issueCount))
                        continue
                    } else { failure = errno }
                    if child >= 0 { close(child) }
                    coverage.issue(folder, String(cString: strerror(failure)))
                    try directory(folder, .directoryLeave, stack.count, false)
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
