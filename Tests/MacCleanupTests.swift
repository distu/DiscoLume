import Darwin
import Foundation
import XCTest
@testable import DiskCore

final class MacCleanupTests: XCTestCase {
    func testGlobalDiscoveryConsidersOnlyExactStaleRulesAndDoesNotMutateFiles() throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        let npm = try fixture.add(".npm/_logs/2024-03-02T11_05_00_000Z-debug-0.log")
        let archive = String(repeating: "a", count: 64) + "--source.tar.gz"
        let brew = try fixture.add("Library/Caches/Homebrew/downloads/" + archive)
        let recent = try fixture.add(".npm/_logs/2024-03-02T11_05_00_001Z-debug-0.log", stale: false)
        let nested = try fixture.add(".npm/_logs/nested/2024-03-02T11_05_00_002Z-debug-0.log")
        let interrupted = try fixture.add("Library/Caches/Homebrew/downloads/" + archive + ".incomplete")
        let unrelated = try fixture.add("Projects/demo/.npm/_logs/2024-03-02T11_05_00_003Z-debug-0.log")
        let database = try fixture.add("Library/Caches/Homebrew/downloads/" + String(repeating: "b", count: 64) + "--state.sqlite")
        let hiddenSuffix = try fixture.add(".npm/_logs/2024-03-02T11_05_00_004Z-debug-0.log\n")
        let linkedPath = fixture.root.appendingPathComponent(".npm/_logs/2024-03-02T11_05_00_005Z-debug-0.log")
        try FileManager.default.createSymbolicLink(at: linkedPath, withDestinationURL: unrelated)

        let result = try QuickCleanup.discover(volumes: [fixture.volume], home: fixture.root, now: fixture.now)
        XCTAssertTrue(result.isComplete)
        XCTAssertEqual(result.checkedLocations, 1)
        XCTAssertEqual(Set(result.candidates.map(\.url.path)), Set([npm.path, brew.path]))
        for file in [npm, brew, recent, nested, interrupted, unrelated, database, hiddenSuffix, linkedPath] {
            XCTAssertTrue(FileManager.default.fileExists(atPath: file.path), file.path)
        }
    }

    func testAbsentKnownLocationIsNormalAndDeniedFolderLeavesPartialReport() throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        let eligible = try fixture.add(".npm/_logs/2024-03-02T11_05_00_000Z-debug-0.log")
        let absent = try QuickCleanup.discover(volumes: [fixture.volume], home: fixture.root, now: fixture.now)
        XCTAssertTrue(absent.isComplete)
        XCTAssertEqual(absent.checkedLocations, 1)
        XCTAssertEqual(absent.candidates.first?.url.path, eligible.path)

        let hidden = try fixture.add("protected/unrelated.txt")
        let directory = hidden.deletingLastPathComponent().path
        XCTAssertEqual(chmod(directory, 0), 0)
        defer { XCTAssertEqual(chmod(directory, 0o700), 0) }
        let partial = try QuickCleanup.discover(volumes: [fixture.volume], home: fixture.root, now: fixture.now)
        XCTAssertFalse(partial.isComplete)
        XCTAssertEqual(partial.checkedLocations, 1)
        XCTAssertEqual(partial.candidates.map(\.url.path), [eligible.path])
        XCTAssertTrue(partial.issues.contains { $0.contains(directory) })
    }

    func testCandidateLimitDoesNotStopTraversal() throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        for index in 0..<4 {
            _ = try fixture.add(".npm/_logs/2024-03-02T11_05_00_000Z-debug-\(index).log")
        }
        _ = try fixture.add("Other/Deep/Bundle.app/Contents/Resources/unmatched")
        let report = try QuickCleanup.discover(volumes: [fixture.volume], home: fixture.root, now: fixture.now,
                                               candidateLimit: 2)
        XCTAssertEqual(report.candidates.count, 2)
        XCTAssertGreaterThanOrEqual(report.visitedEntries, 13)
        XCTAssertFalse(report.isComplete)
        XCTAssertTrue(report.issues.contains { $0.contains("limite de 2 candidatos") })
    }

    func testPythonCandidatesOutsideHomeRequirePresentSourceAndSafePath() throws {
        let home = try Fixture()
        let secondDisk = try Fixture()
        defer { home.remove(); secondDisk.remove() }
        let pycHeader = Data([0xCB, 0x0D, 13, 10, 0, 0, 0, 0] + [UInt8](repeating: 0, count: 16))
        let source = try secondDisk.add("project/module.py")
        let cache = try secondDisk.add("project/__pycache__/module.cpython-311.pyc", data: pycHeader)
        let orphan = try secondDisk.add("project/__pycache__/orphan.cpython-311.pyc", data: pycHeader)
        _ = try secondDisk.add(".docker/sandbox/module.py")
        let protected = try secondDisk.add(".docker/sandbox/__pycache__/module.cpython-311.pyc", data: pycHeader)
        let invalid = try secondDisk.add("project/__pycache__/module.cpython-311.opt-1.pyc")
        let report = try QuickCleanup.discover(volumes: [home.volume, secondDisk.volume], home: home.root, now: home.now)
        XCTAssertEqual(report.checkedLocations, 2)
        XCTAssertEqual(Set(report.candidates.map(\.url.path)), Set([cache.path, invalid.path]))
        let invalidCandidate = try XCTUnwrap(report.candidates.first { $0.url.path == invalid.path })
        XCTAssertThrowsError(try QuickCleanup.moveToTrash(invalidCandidate))
        XCTAssertTrue(FileManager.default.fileExists(atPath: invalid.path))

        let savedSource = secondDisk.root.appendingPathComponent("source-relocated.py")
        try FileManager.default.moveItem(at: source, to: savedSource)
        let candidate = try XCTUnwrap(report.candidates.first { $0.url.path == cache.path })
        XCTAssertThrowsError(try QuickCleanup.moveToTrash(candidate))
        XCTAssertTrue(FileManager.default.fileExists(atPath: cache.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: orphan.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: protected.path))

        try FileManager.default.moveItem(at: savedSource, to: source)
        let refreshed = try QuickCleanup.discover(volumes: [secondDisk.volume], home: home.root, now: home.now)
        let fresh = try XCTUnwrap(refreshed.candidates.first { $0.url.path == cache.path })
        let trashed = try QuickCleanup.moveToTrash(fresh)
        XCTAssertFalse(FileManager.default.fileExists(atPath: cache.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: source.path))
        try FileManager.default.moveItem(at: trashed, to: cache)
    }

    func testCancellationStopsDiscoveryBeforeInspection() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        _ = try fixture.add(".npm/_logs/2024-03-02T11_05_00_000Z-debug-0.log")
        let gate = DispatchSemaphore(value: 0)
        let began = expectation(description: "First volume reported")
        let task = Task {
            try QuickCleanup.discover(volumes: [fixture.volume], home: fixture.root, now: fixture.now) { _, count in
                if count == 0 {
                    began.fulfill()
                    gate.wait()
                }
            }
        }
        await fulfillment(of: [began], timeout: 3)
        task.cancel()
        gate.signal()
        do {
            _ = try await task.value
            XCTFail("Consultation returned after cancellation")
        } catch is CancellationError {}
    }

    private struct Fixture {
        let root: URL
        let now = Date.now

        init() throws {
            root = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
                .appendingPathComponent("DiscoLume-MacCleanupTests-" + UUID().uuidString, isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
                                                    attributes: [.posixPermissions: 0o700])
        }

        var volume: LocalVolume {
            LocalVolume(id: root.path, name: root.lastPathComponent, url: root, isInternal: true,
                        locationIsKnown: true, isStartup: false, capacityBytes: nil, persistentID: nil,
                        mountedIdentity: nil)
        }

        func add(_ relative: String, stale: Bool = true, data: Data = Data(repeating: 42, count: 4096)) throws -> URL {
            let url = root.appendingPathComponent(relative, isDirectory: false)
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)
            try data.write(to: url)
            if stale {
                let old = timespec(tv_sec: Int(now.addingTimeInterval(-60 * 24 * 60 * 60).timeIntervalSince1970), tv_nsec: 0)
                guard utimensat(AT_FDCWD, url.path, [old, old], 0) == 0 else {
                    throw ScanError.filesystem(url.path, errno)
                }
            }
            return url
        }

        func remove() { try? FileManager.default.removeItem(at: root) }
    }
}
