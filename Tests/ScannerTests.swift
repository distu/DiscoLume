import Darwin
import Foundation
import XCTest
@testable import DiskCore

final class ScannerTests: XCTestCase {
    func testScanCountsSparseFilesAndHardLinksWithoutFollowingSymlinksOrPackages() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        let original = try fixture.file("ordinary.bin")
        let linked = fixture.url("second.bin")
        XCTAssertEqual(link(original.path, linked.path), 0)
        let sparse = try fixture.file("sparse.bin")
        let fd = open(sparse.path, O_WRONLY)
        XCTAssertGreaterThanOrEqual(fd, 0)
        XCTAssertEqual(ftruncate(fd, 20_000_000), 0)
        close(fd)
        _ = try fixture.file("Example.app/Contents/private.dat")
        _ = try fixture.file("Library/CloudStorage/Provider/placeholder")
        let symlink = fixture.url("loop")
        try FileManager.default.createSymbolicLink(at: symlink, withDestinationURL: fixture.root)

        let result = try await DiskScanner.scan(root: fixture.root)
        let entries = Dictionary(uniqueKeysWithValues: result.root.children.map { ($0.name, $0) })
        XCTAssertEqual(entries["loop"]?.kind, .symbolicLink)
        XCTAssertEqual(entries["loop"]?.children.count, 0)
        XCTAssertEqual(entries["Example.app"]?.kind, .package)
        XCTAssertEqual(entries["Example.app"]?.children.count, 0)
        XCTAssertEqual(entries["Library"]?.children.first?.kind, .skipped)
        XCTAssertEqual(entries["Library"]?.children.first?.children.count, 0)
        XCTAssertFalse(result.isComplete)
        XCTAssertGreaterThanOrEqual(result.issueCount, 2)
        let ordinaryAllocation = try XCTUnwrap(entries["ordinary.bin"]?.allocatedBytes)
        let linkedAllocation = try XCTUnwrap(entries["second.bin"]?.allocatedBytes)
        XCTAssertEqual(min(ordinaryAllocation, linkedAllocation), 0)
        XCTAssertGreaterThan(max(ordinaryAllocation, linkedAllocation), 0)
        let sparseAllocation = try XCTUnwrap(entries["sparse.bin"]?.allocatedBytes)
        XCTAssertLessThan(sparseAllocation, 20_000_000)
        XCTAssertEqual(result.root.logicalBytes, 20_000_000 + 2 * 4096)
        XCTAssertEqual(result.root.allocatedBytes, ordinaryAllocation + linkedAllocation + sparseAllocation)
    }

    func testRejectsSymlinkAncestorAndCloudRoots() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        _ = try fixture.file("actual/inner/file")
        _ = try fixture.file("Library/Mobile Documents/Provider/file")
        let symlink = fixture.url("shortcut")
        try FileManager.default.createSymbolicLink(at: symlink, withDestinationURL: fixture.url("actual"))
        for root in [symlink, fixture.url("shortcut/inner"), fixture.url("Library/Mobile Documents/Provider")] {
            do {
                _ = try await DiskScanner.scan(root: root)
                XCTFail("Unexpected authorization for \(root)")
            } catch is ScanError {}
        }
    }

    func testReportsLimitsAndCancellationDuringScan() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        for index in 0..<220 { _ = try fixture.file("nested/entry-\(index)") }
        let capped = try await DiskScanner.scan(root: fixture.root, options: .init(maxEntries: 10))
        XCTAssertEqual(capped.visitedEntries, 10)
        XCTAssertFalse(capped.isComplete)
        XCTAssertTrue(capped.issues.contains { $0.message.contains("itens") })
        let shallow = try await DiskScanner.scan(root: fixture.root, options: .init(maxDepth: 1))
        XCTAssertFalse(shallow.isComplete)
        XCTAssertEqual(shallow.visitedEntries, 2)
        XCTAssertTrue(shallow.issues.contains { $0.message.contains("profundidade") })

        let gate = DispatchSemaphore(value: 0)
        let reachedBatch = expectation(description: "128 entries visited")
        let task = Task {
            try await DiskScanner.scan(root: fixture.root) { progress in
                if progress.visitedEntries == 128 {
                    reachedBatch.fulfill()
                    gate.wait()
                }
            }
        }
        await fulfillment(of: [reachedBatch], timeout: 3)
        task.cancel()
        gate.signal()
        do {
            _ = try await task.value
            XCTFail("Cancelled scan unexpectedly completed")
        } catch is CancellationError {}
    }

    func testCleanupPreviewOnlyIncludesExactStaleOwnedAllowlistEntries() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        let cache = try fixture.file("Library/Caches/Homebrew/downloads/\(String(repeating: "a", count: 64))--source.tar.gz")
        let log = try fixture.file(".npm/_logs/2024-03-02T11_05_00_000Z-debug-0.log")
        let recent = try fixture.file(".npm/_logs/2024-03-02T11_05_00_001Z-debug-0.log")
        let oldAccessed = try fixture.file(".npm/_logs/2024-03-02T11_05_00_002Z-debug-0.log")
        let hardlinked = try fixture.file(".npm/_logs/2024-03-02T11_05_00_003Z-debug-0.log")
        XCTAssertEqual(link(hardlinked.path, fixture.url("outside").path), 0)
        let interrupted = try fixture.file(cache.path.replacingOccurrences(of: fixture.root.path + "/", with: "") + ".incomplete")
        let db = try fixture.file("Library/Caches/Homebrew/downloads/\(String(repeating: "b", count: 64))--state.sqlite")
        let list = try fixture.file("Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw")
        let project = try fixture.file("src/project/.npm/_logs/2024-03-02T11_05_00_004Z-debug-0.log")
        let ordinary = try fixture.file(".npm/_logs/notes.log")
        let old = Date.now.addingTimeInterval(-60 * 24 * 60 * 60)
        for item in [cache, log, oldAccessed, hardlinked, interrupted, db, list, project, ordinary] {
            try fixture.age(item, modified: old, accessed: item == oldAccessed ? .now : old)
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: recent.path))

        let report = try await DiskScanner.scan(root: fixture.root)
        let candidates = QuickCleanup.preview(report: report, home: fixture.root, now: .now)
        XCTAssertEqual(Set(candidates.map(\.url.path)), Set([cache.path, log.path]))
    }

    func testCleanupRevalidatesReplacementAndMovesDisposableCandidateToRealTrash() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        let original = try fixture.file(".npm/_logs/2024-03-02T11_05_00_000Z-debug-0.log")
        let old = Date.now.addingTimeInterval(-60 * 24 * 60 * 60)
        try fixture.age(original, modified: old, accessed: old)
        let report = try await DiskScanner.scan(root: fixture.root)
        let stale = try XCTUnwrap(QuickCleanup.preview(report: report, home: fixture.root, now: .now).first)
        let relocated = fixture.url("renamed")
        try FileManager.default.moveItem(at: original, to: relocated)
        let replacement = try fixture.file(".npm/_logs/2024-03-02T11_05_00_000Z-debug-0.log")
        try fixture.age(replacement, modified: old, accessed: old)
        XCTAssertThrowsError(try QuickCleanup.moveToTrash(stale))
        XCTAssertTrue(FileManager.default.fileExists(atPath: replacement.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: relocated.path))

        let latest = try await DiskScanner.scan(root: fixture.root)
        let current = try XCTUnwrap(QuickCleanup.preview(report: latest, home: fixture.root, now: .now).first)
        let trashed = try QuickCleanup.moveToTrash(current)
        XCTAssertFalse(FileManager.default.fileExists(atPath: replacement.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: trashed.path))
        try FileManager.default.moveItem(at: trashed, to: replacement)
        XCTAssertTrue(FileManager.default.fileExists(atPath: replacement.path))
    }

    func testCleanupUsesVerifiedStartupDataAliasAndKeepsScannedURL() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        let relativePath = ".npm/_logs/2024-03-02T11_05_00_000Z-debug-0.log"
        let original = try fixture.file(relativePath)
        let old = Date.now.addingTimeInterval(-60 * 24 * 60 * 60)
        try fixture.age(original, modified: old, accessed: old)

        let dataAlias = URL(fileURLWithPath: "/System/Volumes/Data" + fixture.root.path, isDirectory: true)
        let report = try await DiskScanner.scan(root: dataAlias)
        XCTAssertEqual(report.root.url.path, dataAlias.path)
        let candidates = QuickCleanup.preview(report: report, home: fixture.root, now: .now)
        XCTAssertEqual(candidates.map(\.url.path), [dataAlias.path + "/" + relativePath])
        let candidate = try XCTUnwrap(candidates.first)

        let saved = URL(fileURLWithPath: fixture.root.path + "-saved", isDirectory: true)
        try FileManager.default.moveItem(at: fixture.root, to: saved)
        defer { try? FileManager.default.moveItem(at: saved, to: fixture.root) }
        XCTAssertTrue(QuickCleanup.preview(report: report, home: fixture.root, now: .now).isEmpty)
        XCTAssertThrowsError(try QuickCleanup.moveToTrash(candidate)) {
            guard case CleanupError.changed = $0 else {
                return XCTFail("Expected revoked alias identity, got \($0)")
            }
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: saved.path + "/" + relativePath))
        try FileManager.default.moveItem(at: saved, to: fixture.root)

        let trashed = try QuickCleanup.moveToTrash(candidate)
        XCTAssertFalse(FileManager.default.fileExists(atPath: original.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: trashed.path))
        try FileManager.default.moveItem(at: trashed, to: original)
    }

    private struct Fixture {
        let root: URL

        init() throws {
            // /tmp itself is a symlink on macOS. Use the real location.
            root = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
                .appendingPathComponent("DiscoLumeTests-" + UUID().uuidString, isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
                                                    attributes: [.posixPermissions: 0o700])
        }

        func url(_ path: String) -> URL { root.appendingPathComponent(path, isDirectory: false) }

        func file(_ path: String) throws -> URL {
            let result = url(path)
            try FileManager.default.createDirectory(at: result.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)
            try Data(repeating: 42, count: 4096).write(to: result)
            return result
        }

        func age(_ url: URL, modified: Date, accessed: Date) throws {
            let times = [
                timespec(tv_sec: Int(accessed.timeIntervalSince1970), tv_nsec: 0),
                timespec(tv_sec: Int(modified.timeIntervalSince1970), tv_nsec: 0)
            ]
            guard utimensat(AT_FDCWD, url.path, times, 0) == 0 else {
                throw ScanError.filesystem(url.path, errno)
            }
        }

        func remove() { try? FileManager.default.removeItem(at: root) }
    }
}
