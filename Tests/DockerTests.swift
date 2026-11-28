import Darwin
import Foundation
import XCTest
@testable import DiskCore

final class DockerTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    func testOnlyRecognizedUnusedRepositoriesAreReviewable() throws {
        let report = try decode(images: [
            image("a", names: ["docker.io/library/alpine:3.22"], repository: "alpine"),
            image("b", names: ["alpine:3.22"], repository: "attacker/alpine"),
            image("c", names: ["busybox:latest", "custom/local:latest"], repository: "busybox"),
            image("d", names: ["private/local:1"]),
            image("e", dangling: true),
            image("f", names: ["busybox:latest"], repository: "busybox")
        ], containers: [["id": String(repeating: "0", count: 64), "imageID": digest("f")]])

        XCTAssertEqual(dispositions(report), [
            digest("a"): .reviewOnly, digest("b"): .unknown, digest("c"): .unknown,
            digest("d"): .unknown, digest("e"): .unknown, digest("f"): .inUse
        ])
        XCTAssertEqual(report.entries.filter(\.isDangling).map(\.id), [digest("e")])
    }

    func testProtectsNamedDatabasesUnnamedDatabasesAndDerivedImages() throws {
        let report = try decode(images: [
            image("a", names: ["local/postgres:16"], layers: ["1", "2"]),
            image("b", names: ["alpine:3.22"], repository: "alpine", layers: ["1", "2", "3"]),
            image("c", dangling: true, layers: ["4", "5"], databaseHint: true),
            image("d", names: ["busybox:latest"], repository: "busybox", layers: ["6"], parent: "c"),
            image("e", names: ["hello-world:latest"], repository: "hello-world", layers: ["1"]),
            image("f", dangling: true, layers: ["1", "2", "3", "7"]),
            image("8", names: ["busybox:latest"], repository: "busybox", layers: ["4", "5"])
        ])
        XCTAssertTrue(report.entries.allSatisfy { $0.disposition == .protected })
    }

    func testStaleFutureIncompleteAndInconsistentSnapshotsSuppressReview() throws {
        let images = [image("a", names: ["alpine:3.22"], repository: "alpine")]
        let stale = try decode(images: images, offset: -3_601)
        let future = try decode(images: images, offset: 61)
        let incomplete = try decode(images: images, complete: false)
        let danglingContainer = try decode(images: images, containers: [
            ["id": String(repeating: "0", count: 64), "imageID": digest("b")]
        ])

        XCTAssertTrue(stale.isStale)
        XCTAssertTrue(future.isStale)
        for report in [stale, future, incomplete, danglingContainer] {
            XCTAssertEqual(report.entries.map(\.disposition), [.unknown])
            XCTAssertEqual(report.warnings.count, 3)
        }
    }

    func testLoadsRegularInventoryAndRejectsSymbolicLink() throws {
        let manager = FileManager.default
        let parent = try XCTUnwrap(realpath(manager.temporaryDirectory.path, nil))
        defer { free(parent) }
        let directory = URL(fileURLWithPath: String(cString: parent), isDirectory: true)
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        try manager.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? manager.removeItem(at: directory) }

        let inventory = directory.appendingPathComponent("inventory.json")
        let alias = directory.appendingPathComponent("alias.json")
        let timestamp = Date().timeIntervalSince1970
        let payload = try JSONSerialization.data(withJSONObject: [
            "version": 1, "source": "Docker Desktop", "complete": true,
            "captureStarted": timestamp - 1, "capturedAt": timestamp, "images": [], "containers": []
        ])
        try payload.write(to: inventory)
        try manager.createSymbolicLink(at: alias, withDestinationURL: inventory)

        XCTAssertEqual(try DockerInventory.load(from: inventory).entries.count, 0)
        XCTAssertThrowsError(try DockerInventory.load(from: alias))
    }

    func testRejectsUnsupportedSchemaAndConflictingImageIdentities() throws {
        let images = [image("a")]
        XCTAssertThrowsError(try decode(images: images, version: 2))
        XCTAssertThrowsError(try decode(images: images + images))
        XCTAssertThrowsError(try decode(images: [image("a", names: ["alpine:3.22"], dangling: true)]))
    }

    private func digest(_ character: Character) -> String {
        "sha256:" + String(repeating: character, count: 64)
    }

    private func image(
        _ identity: Character,
        names: [String] = [],
        repository: String? = nil,
        dangling: Bool = false,
        layers: [Character]? = nil,
        parent: Character? = nil,
        databaseHint: Bool = false
    ) -> [String: Any] {
        [
            "id": digest(identity), "names": names, "repoDigests": repository.map { [$0 + "@" + digest("0")] } ?? [],
            "sizeBytes": 1024, "isDangling": dangling, "layers": (layers ?? [identity]).map(digest),
            "parentID": parent.map(digest) as Any? ?? NSNull(), "metadataComplete": true,
            "databaseHint": databaseHint
        ]
    }

    private func decode(
        images: [[String: Any]], containers: [[String: String]] = [],
        offset: TimeInterval = 0, complete: Bool = true, version: Int = 1
    ) throws -> DockerInventoryReport {
        let capturedAt = now.timeIntervalSince1970 + offset
        let data = try JSONSerialization.data(withJSONObject: [
            "version": version, "source": "Docker Desktop", "complete": complete,
            "captureStarted": capturedAt - 1, "capturedAt": capturedAt, "images": images, "containers": containers
        ])
        return try DockerInventory.decode(data, now: now)
    }

    private func dispositions(_ report: DockerInventoryReport) -> [String: DockerImageDisposition] {
        Dictionary(uniqueKeysWithValues: report.entries.map { ($0.id, $0.disposition) })
    }
}
