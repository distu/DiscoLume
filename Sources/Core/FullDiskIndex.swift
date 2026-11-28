import Darwin
import Foundation
import SQLite3

private let copyText = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

private struct IndexError: LocalizedError {
    let errorDescription: String?
    init(_ db: OpaquePointer?) { errorDescription = "Índice da varredura: " + String(cString: sqlite3_errmsg(db)) }
}

private final class IndexStatement {
    let raw: OpaquePointer
    let db: OpaquePointer
    init(_ db: OpaquePointer, _ sql: String) throws {
        self.db = db
        var value: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &value, nil) == SQLITE_OK, let value else { throw IndexError(db) }
        raw = value
    }
    deinit { sqlite3_finalize(raw) }
    func integer(_ at: Int32, _ value: Int64) { sqlite3_bind_int64(raw, at, value) }
    func text(_ at: Int32, _ value: String) throws {
        guard sqlite3_bind_text(raw, at, value, -1, copyText) == SQLITE_OK else { throw IndexError(db) }
    }
    func step() throws -> Bool {
        switch sqlite3_step(raw) {
        case SQLITE_ROW: return true
        case SQLITE_DONE: return false
        case SQLITE_INTERRUPT: throw CancellationError()
        default: throw IndexError(db)
        }
    }
    func run() throws {
        _ = try step()
        sqlite3_reset(raw)
        sqlite3_clear_bindings(raw)
    }
    func number(_ i: Int32) -> Int64 { sqlite3_column_int64(raw, i) }
    func string(_ i: Int32) -> String { String(cString: sqlite3_column_text(raw, i)) }
}

private extension FileFingerprint {
    // This scratch database lives only for this instance. The fixed integer record
    // avoids writing Swift padding, retaining a Swift object, or archiving paths.
    var fields: [Int64] {
        [Int64(identity.device), Int64(bitPattern: UInt64(identity.inode)), Int64(owner),
         Int64(mode), Int64(links), Int64(flags), size, blocks, Int64(modificationSeconds),
         Int64(modificationNanos), Int64(changeSeconds), Int64(changeNanos), Int64(accessedSeconds), Int64(accessedNanos)]
    }
    init?(statement: IndexStatement, column: Int32) {
        guard sqlite3_column_bytes(statement.raw, column) == 14 * 8,
              let data = sqlite3_column_blob(statement.raw, column) else { return nil }
        func field(_ i: Int) -> Int64 { data.loadUnaligned(fromByteOffset: i * 8, as: Int64.self) }
        var st = stat()
        st.st_dev = dev_t(field(0)); st.st_ino = ino_t(bitPattern: field(1)); st.st_uid = uid_t(field(2))
        st.st_mode = mode_t(field(3)); st.st_nlink = nlink_t(field(4)); st.st_flags = UInt32(field(5))
        st.st_size = field(6); st.st_blocks = field(7)
        st.st_mtimespec = timespec(tv_sec: Int(field(8)), tv_nsec: Int(field(9)))
        st.st_ctimespec = timespec(tv_sec: Int(field(10)), tv_nsec: Int(field(11)))
        st.st_atimespec = timespec(tv_sec: Int(field(12)), tv_nsec: Int(field(13)))
        self.init(st)
    }
}

/// SQLite's empty filename creates a private temporary database automatically
/// unlinked by SQLite. Directory paths are stored once; files store just the
/// parent row, basename and the fingerprint needed for explicit actions.
public final class FullDiskIndex: @unchecked Sendable {
    private let db: OpaquePointer
    public let root: URL
    private var issues = [ScanIssue]()
    private var issueCount = 0
    private var visited = 0

    private init(root: URL) throws {
        self.root = root
        var connection: OpaquePointer?
        guard sqlite3_open_v2("", &connection, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK,
              let connection else {
            let error = IndexError(connection); sqlite3_close(connection); throw error
        }
        db = connection
        sqlite3_progress_handler(db, 4096, { _ in Task.isCancelled ? 1 : 0 }, nil)
    }
    deinit { sqlite3_close(db) }

    public static func scan(root: URL, expectedMountIdentity: String? = nil,
                            progress: @escaping @Sendable (ScanProgress) -> Void = { _ in }) async throws -> FullDiskIndex {
        let index = try FullDiskIndex(root: root)
        try index.build(expectedMountIdentity: expectedMountIdentity, progress: progress)
        return index
    }

    private func execute(_ sql: String) throws {
        let result = sqlite3_exec(db, sql, nil, nil, nil)
        if result == SQLITE_INTERRUPT { throw CancellationError() }
        if result != SQLITE_OK { throw IndexError(db) }
    }

    private struct Folder {
        let id: Int64
        var logical: Int64 = 0
        var allocated: Int64 = 0
    }

    private func build(expectedMountIdentity: String?, progress: @Sendable (ScanProgress) -> Void) throws {
        try execute("""
        PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-16384; PRAGMA temp_store=FILE;
        CREATE TABLE items(id INTEGER PRIMARY KEY,parent INTEGER,name TEXT,folder TEXT,logical INTEGER,allocated INTEGER,complete INTEGER,fp BLOB,search TEXT);
        CREATE TABLE hardlinks(dev INTEGER,ino INTEGER,PRIMARY KEY(dev,ino)) WITHOUT ROWID;
        BEGIN;
        """)
        let insert = try IndexStatement(db, "INSERT INTO items(parent,name,folder,logical,allocated,complete,fp,search) VALUES(?,?,?,?,?,1,?,?)")
        let update = try IndexStatement(db, "UPDATE items SET logical=?,allocated=?,complete=? WHERE id=?")
        let link = try IndexStatement(db, "INSERT OR IGNORE INTO hardlinks VALUES(?,?)")
        var primary = Folder(id: 0)
        var primaryComplete = true
        func walk(_ path: URL, mount: String?, asSystem: Bool) throws {
            var folders = [Folder]()
            var events = 0
            let base = visited
            let coverage = try FullWalk.run(root: path, expectedMountIdentity: mount) { item in
                if item.kind != .directoryLeave {
                    events += 1
                    if events == 1 || events.isMultiple(of: 4096) {
                        progress(ScanProgress(visitedEntries: base + events, currentPath: item.url.path))
                    }
                }
                switch item.kind {
                case .directoryEnter:
                    insert.integer(1, folders.last?.id ?? (asSystem ? primary.id : 0))
                    try insert.text(2, asSystem && item.url.path == "/" ? "Sistema do macOS" : item.url.lastPathComponent)
                    try insert.text(3, item.url.path)
                    try bindSearchSpelling(item.url.path, to: insert)
                    try insert.run()
                    folders.append(Folder(id: sqlite3_last_insert_rowid(db)))
                case .file:
                    guard let entry = item.entry, let fp = entry.fingerprint, !folders.isEmpty else { return }
                    var allocated = entry.allocatedBytes
                    if fp.links > 1 {
                        link.integer(1, Int64(fp.identity.device)); link.integer(2, Int64(bitPattern: fp.identity.inode))
                        try link.run()
                        if sqlite3_changes(db) == 0 { allocated = 0 }
                    }
                    insert.integer(1, folders[folders.count-1].id)
                    try insert.text(2, item.url.lastPathComponent)
                    try bindSearchSpelling(item.url.lastPathComponent, to: insert)
                    insert.integer(4, entry.logicalBytes); insert.integer(5, allocated)
                    let rc = fp.fields.withUnsafeBytes { sqlite3_bind_blob(insert.raw, 6, $0.baseAddress, Int32($0.count), copyText) }
                    guard rc == SQLITE_OK else { throw IndexError(db) }
                    try insert.run()
                    folders[folders.count-1].allocated += allocated
                    folders[folders.count-1].logical += entry.logicalBytes
                case .directoryLeave:
                    guard let folder = folders.popLast() else { throw IndexError(db) }
                    let complete = item.entry?.isComplete == true
                    update.integer(1, folder.logical); update.integer(2, folder.allocated)
                    update.integer(3, complete ? 1 : 0); update.integer(4, folder.id); try update.run()
                    if !folders.isEmpty {
                        folders[folders.count-1].logical += folder.logical
                        folders[folders.count-1].allocated += folder.allocated
                    } else if asSystem {
                        primary.logical += folder.logical; primary.allocated += folder.allocated
                        primaryComplete = primaryComplete && complete
                    } else { primary = folder; primaryComplete = complete }
                }
            }
            visited += coverage.visited
            issueCount += coverage.issueCount
            issues.append(contentsOf: coverage.issues.prefix(max(0, 200 - issues.count)))
        }
        try walk(root, mount: expectedMountIdentity, asSystem: false)
        if root.path == "/System/Volumes/Data" {
            let parts = try LocalVolumes.analysisRoots(for: LocalVolumes.discover())
            for system in parts where system.id.hasPrefix("system:") {
                do { try walk(system.url, mount: system.mountedIdentity, asSystem: true) }
                catch let error as ScanError {
                    primaryComplete = false; issueCount += 1
                    if issues.count < 200 { issues.append(ScanIssue(url: system.url, message: error.localizedDescription)) }
                }
                update.integer(1,primary.logical); update.integer(2,primary.allocated)
                update.integer(3,primaryComplete ? 1 : 0); update.integer(4,primary.id); try update.run()
            }
        }
        progress(ScanProgress(visitedEntries: visited, currentPath: "Organizando o índice local…"))
        try Task.checkCancellation()
        try execute("""
        CREATE UNIQUE INDEX directory_path ON items(folder) WHERE folder IS NOT NULL;
        CREATE INDEX siblings ON items(parent,allocated DESC,name);
        CREATE INDEX largest_files ON items(allocated DESC,id) WHERE folder IS NULL;
        CREATE INDEX child_name ON items(parent,name);
        COMMIT;
        """)
        try Task.checkCancellation()
    }

    private func bindSearchSpelling(_ value: String, to statement: IndexStatement) throws {
        let folded = value.lowercased().precomposedStringWithCanonicalMapping
        if !value.utf8.elementsEqual(folded.utf8) { try statement.text(7, folded) }
    }

    private let columns = "i.name,i.folder,i.logical,i.allocated,i.complete,i.fp,p.folder"
    private func decode(_ q: IndexStatement) -> DiskEntry {
        let isDir = sqlite3_column_type(q.raw, 1) != SQLITE_NULL
        let url = isDir ? URL(fileURLWithPath: q.string(1), isDirectory: true)
            : URL(fileURLWithPath: q.string(6), isDirectory: true).appendingPathComponent(q.string(0), isDirectory: false)
        return DiskEntry(url: url, kind: isDir ? .directory : .file, logicalBytes: q.number(2),
                         allocatedBytes: q.number(3), children: [], isComplete: q.number(4) != 0,
                         fingerprint: FileFingerprint(statement: q, column: 5))
    }
    private func values(_ q: IndexStatement) throws -> [DiskEntry] {
        var result = [DiskEntry]()
        while try q.step() { result.append(decode(q)) }
        return result
    }
    public func entry(at url: URL) throws -> DiskEntry? {
        let directory = try IndexStatement(db, "SELECT " + columns + " FROM items i LEFT JOIN items p ON p.id=i.parent WHERE i.folder=?")
        try directory.text(1,url.path)
        if try directory.step() { return decode(directory) }
        let file = try IndexStatement(db, "SELECT " + columns + " FROM items i JOIN items p ON p.id=i.parent WHERE p.folder=? AND i.name=?")
        try file.text(1,url.deletingLastPathComponent().path); try file.text(2,url.lastPathComponent)
        return try file.step() ? decode(file) : nil
    }
    public func childrenCount(of url: URL) throws -> Int {
        let q = try IndexStatement(db, "SELECT count(*) FROM items WHERE parent=(SELECT id FROM items WHERE folder=?)")
        try q.text(1,url.path); _ = try q.step(); return Int(q.number(0))
    }
    public func ancestry(of url: URL) throws -> [DiskEntry] {
        let q = try IndexStatement(db, """
        WITH RECURSIVE chain(id,parent,level) AS (
          SELECT id,parent,0 FROM items WHERE folder=?
          UNION ALL SELECT i.id,i.parent,c.level+1 FROM items i JOIN chain c ON i.id=c.parent
        )
        SELECT \(columns) FROM chain c JOIN items i ON i.id=c.id LEFT JOIN items p ON p.id=i.parent ORDER BY c.level DESC
        """)
        try q.text(1,url.path)
        return try values(q)
    }
    public func report(for directory: URL, offset: Int = 0, limit: Int = 50) throws -> ScanReport {
        guard let folder = try entry(at: directory), folder.kind == .directory else { throw ScanError.invalidRoot }
        let q = try IndexStatement(db, "SELECT " + columns + " FROM items i JOIN items p ON p.id=i.parent WHERE p.folder=? ORDER BY i.allocated DESC,i.name LIMIT ? OFFSET ?")
        try q.text(1,directory.path); q.integer(2,Int64(max(0,limit))); q.integer(3,Int64(max(0,offset)))
        let displayed = DiskEntry(url: folder.url, kind: .directory, logicalBytes: folder.logicalBytes,
                                  allocatedBytes: folder.allocatedBytes, children: try values(q), isComplete: folder.isComplete, fingerprint: nil)
        return ScanReport(root: displayed, issues: issues, issueCount: issueCount, visitedEntries: visited)
    }

    private func search(_ term: String, count: Bool) throws -> IndexStatement {
        let query = term.trimmingCharacters(in: .whitespacesAndNewlines)
        let select = count ? "count(*)" : columns
        let parent = count && query.isEmpty ? "" : " JOIN items p ON p.id=i.parent "
        let filter = query.isEmpty ? "" : " AND instr(coalesce(p.search,p.folder) || '/' || coalesce(i.search,i.name),?1) > 0"
        let order = count ? "" : " ORDER BY i.allocated DESC,i.id LIMIT ?2 OFFSET ?3"
        let q = try IndexStatement(db, "SELECT " + select + " FROM items i" + parent + " WHERE i.folder IS NULL" + filter + order)
        if !query.isEmpty { try q.text(1,query.lowercased().precomposedStringWithCanonicalMapping) }
        return q
    }
    public func filesCount(query: String) throws -> Int {
        let q = try search(query,count:true); _ = try q.step(); return Int(q.number(0))
    }
    public func largest(query: String, offset: Int, limit: Int) throws -> [DiskEntry] {
        let q = try search(query,count:false); q.integer(2,Int64(max(0,limit))); q.integer(3,Int64(max(0,offset)))
        return try values(q)
    }
}
