import Foundation
import XCTest
@testable import DiskCore

final class MacSecurityReviewTests: XCTestCase {
    private var root: URL!

    override func setUpWithError() throws {
        root = URL(fileURLWithPath: "/private/tmp", isDirectory: true).appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
    }

    override func tearDownWithError() throws {
        try FileManager.default.removeItem(at: root)
    }

    func testReviewsDeepApplicationPackagesAndFilesBeyondPreviousReadLimit() async throws {
        let first = try folder("First")
        let second = try folder("Second")
        let package = first.appendingPathComponent("Sample.app/Contents", isDirectory: true)
        let deep = (0..<72).reduce(package) { url, _ in url.appendingPathComponent("d", isDirectory: true) }
        try FileManager.default.createDirectory(at: deep, withIntermediateDirectories: true)
        let sample = Data("#!/bin/sh\nexit 1\n".utf8)
        try sample.write(to: deep.appendingPathComponent("disguised.pdf"))
        let provider = first.appendingPathComponent("Library/CloudStorage/local-resident", isDirectory: true)
        try FileManager.default.createDirectory(at: provider, withIntermediateDirectories: true)
        try Data("local".utf8).write(to: provider.appendingPathComponent("document.txt"))

        let large = second.appendingPathComponent("large.dat")
        try Data().write(to: large)
        let size = UInt64(64 << 20) + 1
        let handle = try FileHandle(forWritingTo: large)
        try handle.truncate(atOffset: size)
        try handle.close()
        try FileManager.default.createSymbolicLink(at: first.appendingPathComponent("outside"), withDestinationURL: large)

        let results = try await MacSecurityReview.run(volumes: [volume(first), volume(second)], hashes: nil)
        XCTAssertEqual(results.map(\.name), ["First", "Second"])
        let firstSweep = try XCTUnwrap(results[0].sweep)
        XCTAssertEqual(firstSweep.examined, 2)
        XCTAssertEqual(firstSweep.bytesRead, Int64(sample.count + 5))
        XCTAssertEqual(firstSweep.findingCount, 1)
        XCTAssertTrue(firstSweep.findings.first?.contains("disguised.pdf") == true)
        let secondSweep = try XCTUnwrap(results[1].sweep)
        XCTAssertEqual(secondSweep.examined, 1)
        XCTAssertEqual(secondSweep.bytesRead, Int64(size))
        XCTAssertFalse(secondSweep.isPartial)
    }

    func testReportsUnmountedOrInaccessibleVolumeAndStillReviewsNextVolume() async throws {
        let formerMount = try folder("Former mount point")
        let other = try folder("Other")
        try Data("outside scope".utf8).write(to: formerMount.appendingPathComponent("unrelated.txt"))
        try Data("eligible".utf8).write(to: other.appendingPathComponent("ordinary.txt"))
        let missing = root.appendingPathComponent("Missing", isDirectory: true)

        let results = try await MacSecurityReview.run(
            volumes: [volume(formerMount, identity: "wrong:filesystem"), volume(missing), volume(other)],
            hashes: nil
        )
        XCTAssertNil(results[0].sweep)
        XCTAssertTrue(results[0].issues.first?.contains("desconectado") == true)
        XCTAssertNil(results[1].sweep)
        XCTAssertFalse(results[1].issues.isEmpty)
        XCTAssertEqual(results[2].sweep?.examined, 1)
    }

    func testFindingSamplesAreBoundedWithoutStoppingReads() async throws {
        let input = try folder("Many findings")
        let sample = Data("#!/bin/sh\nexit 1\n".utf8)
        for index in 0..<405 {
            try sample.write(to: input.appendingPathComponent("example-\(index).jpg"))
        }

        let results = try await MacSecurityReview.run(volumes: [volume(input)], hashes: nil)
        let result = try XCTUnwrap(results.first)
        let sweep = try XCTUnwrap(result.sweep)
        XCTAssertEqual(sweep.examined, 405)
        XCTAssertEqual(sweep.findingCount, 405)
        XCTAssertEqual(sweep.findings.count, 400)
        XCTAssertTrue(result.issues.contains { $0.contains("5 arquivos") })
        XCTAssertFalse(sweep.isPartial)
    }

    func testCancellationPropagatesAsCancellation() async throws {
        let input = try folder("Cancellation")
        let target = volume(input)
        let task = Task {
            try await MacSecurityReview.run(volumes: [target], hashes: nil) { _, count in
                if count == 0 { withUnsafeCurrentTask { $0?.cancel() } }
            }
        }

        do {
            _ = try await task.value
            XCTFail("Expected cancellation")
        } catch is CancellationError {}
    }

    private func folder(_ name: String) throws -> URL {
        let url = root.appendingPathComponent(name, isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
        return url
    }

    private func volume(_ url: URL, identity: String? = nil) -> LocalVolume {
        LocalVolume(id: url.path, name: url.lastPathComponent, url: url,
                    isInternal: false, locationIsKnown: true, isStartup: false,
                    capacityBytes: nil, persistentID: nil, mountedIdentity: identity)
    }
}
