import Foundation
import XCTest
@testable import DiskCore

final class LocalReviewTests: XCTestCase {
    private var root: URL!
    override func setUpWithError() throws {
        root = URL(fileURLWithPath: "/private/tmp", isDirectory: true).appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
    }
    override func tearDownWithError() throws { try FileManager.default.removeItem(at: root) }
    func testKnownIndicatorAndNegativeControl() throws {
        let target = root.appendingPathComponent("local.txt")
        try Data("abc".utf8).write(to: target)
        let list = root.appendingPathComponent("hashes.txt")
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        try Data("# teste\n\(digest.uppercased())\n".utf8).write(to: list)
        let hashes = try ThreatHashes.load(from: list)
        XCTAssertEqual(hashes.count, 1)
        XCTAssertTrue(try LocalReview.inspect(target, hashes: hashes).contains { $0.hasPrefix("ALERTA") })
        try Data("abcd".utf8).write(to: target)
        XCTAssertFalse(try LocalReview.inspect(target, hashes: hashes).contains { $0.hasPrefix("ALERTA") })
    }

    func testDisguisedScriptRemainsUnexecutedAndSymlinksAreRejected() throws {
        let file = root.appendingPathComponent("photo.jpg")
        let sentinel = root.appendingPathComponent("unexpected")
        try Data("#!/bin/sh\ntouch \(sentinel.path)".utf8).write(to: file)
        XCTAssertTrue(try LocalReview.inspect(file).contains { $0.contains("cabeçalho") })
        XCTAssertFalse(FileManager.default.fileExists(atPath: sentinel.path))
        let link = root.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: file)
        XCTAssertThrowsError(try LocalReview.inspect(link))
        XCTAssertThrowsError(try DiskLocalFile.read(file, maximumBytes: 2))
        XCTAssertThrowsError(try ThreatHashes.load(from: file))
    }

    func testFolderSweepFindsHarmlessAntivirusTestAndReportsSkippedFiles() async throws {
        let example = Data(base64Encoded: "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=")!
        try example.write(to: root.appendingPathComponent("control.txt"))
        try Data("ordinary".utf8).write(to: root.appendingPathComponent("readme.txt"))
        let sparse = root.appendingPathComponent("large")
        try Data().write(to: sparse)
        let handle = try FileHandle(forWritingTo: sparse)
        try handle.truncate(atOffset: 70 << 20)
        try handle.close()
        let inventory = try await DiskScanner.scan(root: root)
        let result = try await LocalReview.sweep(inventory.root, hashes: nil)
        XCTAssertEqual(result.examined, 2)
        XCTAssertEqual(result.skipped, 1)
        XCTAssertTrue(result.isPartial)
        XCTAssertEqual(result.bytesRead, Int64(example.count + 8))
        XCTAssertEqual(result.findings.count, 1)
        XCTAssertTrue(result.findings.first?.contains("EICAR") == true)
    }
}
