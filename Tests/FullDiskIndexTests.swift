import Darwin
import Foundation
import XCTest
@testable import DiskCore

final class FullDiskIndexTests: XCTestCase {
    func testDirectoryTotalsHardLinksPaginationAndLargestFileSearch() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        let original = try fixture.file("Photos/large.mov", size: 65_536)
        let linked = fixture.url("linked.mov")
        XCTAssertEqual(link(original.path, linked.path), 0)
        let middle = try fixture.file("Photos/middle.mov", size: 16_384)
        let small = try fixture.file("small.txt", size: 4096)
        let unicode = try fixture.file("Relatórios/ação.txt", size: 1024)
        let index = try await FullDiskIndex.scan(root: fixture.root)

        let report = try index.report(for: fixture.root, limit: 50)
        XCTAssertTrue(report.isComplete)
        XCTAssertEqual(report.visitedEntries, 8)
        XCTAssertEqual(report.root.logicalBytes, 2 * 65_536 + 16_384 + 4096 + 1024)
        let originalAllocated = try fixture.allocation(of: original)
        let middleAllocated = try fixture.allocation(of: middle)
        let smallAllocated = try fixture.allocation(of: small)
        let unicodeAllocated = try fixture.allocation(of: unicode)
        XCTAssertEqual(report.root.allocatedBytes, originalAllocated + middleAllocated + smallAllocated + unicodeAllocated)

        let first = try XCTUnwrap(index.entry(at: original))
        let second = try XCTUnwrap(index.entry(at: linked))
        XCTAssertEqual(first.allocatedBytes + second.allocatedBytes, originalAllocated)
        XCTAssertEqual(min(first.allocatedBytes, second.allocatedBytes), 0)
        XCTAssertEqual(first.logicalBytes, second.logicalBytes)
        XCTAssertEqual(first.fingerprint?.identity, second.fingerprint?.identity)

        XCTAssertEqual(try index.childrenCount(of: fixture.root), 4)
        let leading = try index.report(for: fixture.root, offset: 0, limit: 2)
        let trailing = try index.report(for: fixture.root, offset: 2, limit: 2)
        XCTAssertEqual((leading.root.children + trailing.root.children).map(\.url.path),
                       report.root.children.map(\.url.path))
        XCTAssertEqual(leading.root.allocatedBytes, report.root.allocatedBytes)
        XCTAssertTrue(try index.report(for: fixture.root, offset: 4, limit: 2).root.children.isEmpty)
        XCTAssertEqual(try index.report(for: fixture.url("Photos")).root.logicalBytes, 65_536 + 16_384)

        XCTAssertEqual(try index.filesCount(query: ""), 5)
        XCTAssertEqual(try index.filesCount(query: "  PHOTOS/ "), 2)
        XCTAssertEqual(try index.filesCount(query: "ação"), 1)
        XCTAssertEqual(try index.filesCount(query: "AÇÃO"), 1)
        XCTAssertEqual(try index.filesCount(query: "missing"), 0)
        let winners = try index.largest(query: "", offset: 0, limit: 2)
        XCTAssertEqual(winners.first?.allocatedBytes, originalAllocated)
        XCTAssertEqual(winners.last?.url.path, middle.path)
        let inPhotos = try index.largest(query: "photos/", offset: 1, limit: 1)
        let sortedPhotos = [first, try XCTUnwrap(index.entry(at: middle))]
            .sorted { $0.allocatedBytes > $1.allocatedBytes }
        XCTAssertEqual(inPhotos.first?.url.path, sortedPhotos.last?.url.path)
        XCTAssertEqual(try index.largest(query: "ação", offset: 0, limit: 1).first?.url.path, unicode.path)
        XCTAssertNil(try index.entry(at: fixture.url("Photos/missing")))
    }

    func testDeepPackagesAndDeniedFolderRemainAddressable() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        let deepPath = (1...75).map { "d\($0)" }.joined(separator: "/")
        let deepFile = try fixture.file(deepPath + "/terminal.bin")
        let packageFile = try fixture.file("Example.app/Contents/Resources/asset.bin")
        let deniedFile = try fixture.file("unreadable/hidden.bin")
        let denied = deniedFile.deletingLastPathComponent()
        XCTAssertEqual(chmod(denied.path, 0), 0)
        defer { XCTAssertEqual(chmod(denied.path, 0o700), 0) }

        let index = try await FullDiskIndex.scan(root: fixture.root)
        let report = try index.report(for: fixture.root)
        XCTAssertFalse(report.isComplete)
        XCTAssertTrue(report.issues.contains { $0.url.path == denied.path })
        XCTAssertEqual(try index.entry(at: denied)?.isComplete, false)
        XCTAssertNil(try index.entry(at: deniedFile))
        XCTAssertEqual(try index.entry(at: deepFile)?.logicalBytes, 4096)
        XCTAssertEqual(try index.entry(at: packageFile)?.logicalBytes, 4096)
        XCTAssertEqual(try index.entry(at: fixture.url("Example.app"))?.kind, .directory)
        XCTAssertTrue(try index.report(for: fixture.url("Example.app")).isComplete)
        XCTAssertEqual(try index.filesCount(query: ".bin"), 2)
    }

    func testPagedFingerprintsSupportManualActionsAndRejectReplacement() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        let stale = try fixture.file("stale.txt", size: 8192)
        let selected = try fixture.file("selected.txt", size: 4096)
        let index = try await FullDiskIndex.scan(root: fixture.root)
        let firstPage = try index.report(for: fixture.root, offset: 0, limit: 1)
        let secondPage = try index.report(for: fixture.root, offset: 1, limit: 1)
        let staleEntry = try XCTUnwrap(firstPage.root.children.first)
        let selectedEntry = try XCTUnwrap(secondPage.root.children.first)
        XCTAssertEqual(selectedEntry.url.path, selected.path)
        XCTAssertEqual(staleEntry.url.path, stale.path)
        var metadata = stat()
        XCTAssertEqual(lstat(selected.path, &metadata), 0)
        XCTAssertEqual(selectedEntry.fingerprint, FileFingerprint(metadata))
        XCTAssertTrue(ManualDeletion.canDelete(selectedEntry))
        try ManualDeletion.delete(selectedEntry)
        XCTAssertFalse(FileManager.default.fileExists(atPath: selected.path))

        let retained = fixture.url("retained.txt")
        try FileManager.default.moveItem(at: stale, to: retained)
        _ = try fixture.file("stale.txt", size: 8192)
        XCTAssertThrowsError(try ManualDeletion.delete(staleEntry)) {
            guard case CleanupError.changed = $0 else { return XCTFail("Expected stale fingerprint, got \($0)") }
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: stale.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: retained.path))
    }

    func testCancelsAfterTraversalBeforePublishingIndex() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        for index in 0..<8 { _ = try fixture.file("sample-\(index)") }
        let reachedFinalization = expectation(description: "Index construction started finalization")
        let gate = DispatchSemaphore(value: 0)
        let scan = Task {
            try await FullDiskIndex.scan(root: fixture.root) { progress in
                if progress.visitedEntries == 9 {
                    reachedFinalization.fulfill()
                    gate.wait()
                }
            }
        }
        await fulfillment(of: [reachedFinalization], timeout: 3)
        scan.cancel()
        gate.signal()
        do {
            _ = try await scan.value
            XCTFail("A cancelled index build returned a result")
        } catch is CancellationError {}
    }

    func testSealedMountBoundarySeparatesDataFirmlinksWithTheSameDevice() throws {
        let mounts = try LocalFilesystem.mounts()
        let dataPath = "/System/Volumes/Data"
        guard mounts.mountpoints.contains(LocalFilesystem.Mounts.pathKey(dataPath)) else {
            throw XCTSkip("This macOS layout has no separate startup Data volume")
        }

        func openDirectory(_ path: String) throws -> LocalFilesystem.Directory {
            try LocalFilesystem.openDirectory(URL(fileURLWithPath: path, isDirectory: true), mounts: mounts,
                                              includeResidentDirectories: true)
        }
        let system = try openDirectory("/")
        defer { close(system.fd) }
        let systemBin = try openDirectory("/bin")
        defer { close(systemBin.fd) }
        let users = try openDirectory("/Users")
        defer { close(users.fd) }
        let data = try openDirectory(dataPath)
        defer { close(data.fd) }
        let dataUsers = try openDirectory(dataPath + "/Users")
        defer { close(dataUsers.fd) }
        let selectedFolder = try openDirectory("/System")
        defer { close(selectedFolder.fd) }

        let systemBoundary = try FullWalk.MountBoundary(directory: system, mounts: mounts)
        let dataBoundary = try FullWalk.MountBoundary(directory: data, mounts: mounts)
        let folderBoundary = try FullWalk.MountBoundary(directory: selectedFolder, mounts: mounts)
        XCTAssertEqual(FileIdentity(users.metadata), FileIdentity(dataUsers.metadata))
        XCTAssertTrue(try systemBoundary.contains(systemBin.fd, at: systemBin.url))
        XCTAssertFalse(try systemBoundary.contains(users.fd, at: users.url))
        XCTAssertTrue(try dataBoundary.contains(dataUsers.fd, at: dataUsers.url))
        XCTAssertTrue(try dataBoundary.contains(users.fd, at: users.url))
        XCTAssertTrue(try folderBoundary.contains(users.fd, at: users.url))
    }

    private struct Fixture {
        let root: URL

        init() throws {
            root = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
                .appendingPathComponent("DiscoLumeIndexTests-" + UUID().uuidString, isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
                                                    attributes: [.posixPermissions: 0o700])
        }

        func url(_ relative: String) -> URL { root.appendingPathComponent(relative, isDirectory: false) }

        func file(_ relative: String, size: Int = 4096) throws -> URL {
            let target = url(relative)
            try FileManager.default.createDirectory(at: target.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)
            try Data(repeating: 42, count: size).write(to: target)
            return target
        }

        func allocation(of url: URL) throws -> Int64 {
            var metadata = stat()
            guard lstat(url.path, &metadata) == 0 else { throw ScanError.filesystem(url.path, errno) }
            return metadata.st_blocks * 512
        }

        func remove() { try? FileManager.default.removeItem(at: root) }
    }
}
