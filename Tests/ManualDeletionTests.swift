import Darwin
import Foundation
import XCTest
@testable import DiskCore

final class ManualDeletionTests: XCTestCase {
    func testDeletesOnlySelectedFileInGroupWritableDirectory() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        let selected = try fixture.file("volumes/family-video.mov")
        let adjacent = try fixture.file("volumes/keep.mov")
        var udif = Data(repeating: 0, count: 512)
        udif.replaceSubrange(0..<4, with: "koly".utf8)
        let installer = try fixture.file("volumes/installer.dmg", data: udif)
        let photo = try fixture.file("volumes/photo.raw")
        XCTAssertEqual(chmod(selected.deletingLastPathComponent().path, 0o770), 0)

        let entries = try await fixture.entries()
        let candidate = try XCTUnwrap(entries.first { $0.url.path == selected.path })
        XCTAssertTrue(ManualDeletion.canDelete(candidate))
        try ManualDeletion.delete(candidate)
        XCTAssertFalse(FileManager.default.fileExists(atPath: selected.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: adjacent.path))
        for ordinary in [installer, photo] {
            let entry = try XCTUnwrap(entries.first { $0.url.path == ordinary.path })
            XCTAssertTrue(ManualDeletion.canDelete(entry))
            try ManualDeletion.delete(entry)
            XCTAssertFalse(FileManager.default.fileExists(atPath: ordinary.path))
        }
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: adjacent.deletingLastPathComponent().path),
                       ["keep.mov"])
    }

    func testRejectsStaleSnapshotAndDoesNotDeleteReplacementOrMutatedFile() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        let selected = try fixture.file("replace.txt")
        let mutable = try fixture.file("modify.txt")
        let entries = try await fixture.entries()
        let beforeReplacement = try XCTUnwrap(entries.first { $0.url.path == selected.path })
        let beforeMutation = try XCTUnwrap(entries.first { $0.url.path == mutable.path })

        let original = fixture.url("original.txt")
        try FileManager.default.moveItem(at: selected, to: original)
        _ = try fixture.file("replace.txt")
        try Data("Modified during confirmation".utf8).write(to: mutable)
        for entry in [beforeReplacement, beforeMutation] {
            XCTAssertThrowsError(try ManualDeletion.delete(entry)) {
                guard case CleanupError.changed = $0 else {
                    return XCTFail("Expected a changed snapshot, got \($0)")
                }
            }
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: selected.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: mutable.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: original.path))
    }

    func testProtectsPathsLinksAndContentIndependentOfFileNames() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        let ordinary = try fixture.file("ordinary")
        let mysql = try fixture.file("compose/mysql/data.frm")
        let colima = try fixture.file(".colima/default/base")
        let desktop = try fixture.file("Library/Containers/com.docker.docker/Data/worker")
        let image = try fixture.file("virtual-drive.qcow2")
        let dockerRaw = try fixture.file("export/Docker.raw")
        let db = try fixture.file("customer.sqlite3-wal")
        let backup = try fixture.file("legacy.db.zip")
        let disguisedDB = try fixture.file("presentation.bin", data: Data("SQLite format 3\0private".utf8))
        let disguisedImage = try fixture.file("archive.bin", data: Data([0x51, 0x46, 0x49, 0xfb]))
        let symlink = fixture.url("shortcut")
        try FileManager.default.createSymbolicLink(at: symlink, withDestinationURL: ordinary)
        let hardlink = fixture.url("hardlink")
        XCTAssertEqual(link(ordinary.path, hardlink.path), 0)

        let entries = try await fixture.entries()
        for url in [mysql, colima, desktop, image, dockerRaw, db, backup, symlink, hardlink, ordinary, fixture.url("compose")] {
            let entry = try XCTUnwrap(entries.first { $0.url.path == url.path })
            XCTAssertFalse(ManualDeletion.canDelete(entry), url.path)
            XCTAssertThrowsError(try ManualDeletion.delete(entry))
            XCTAssertTrue(FileManager.default.fileExists(atPath: url.path))
        }
        for url in [disguisedDB, disguisedImage] {
            let entry = try XCTUnwrap(entries.first { $0.url.path == url.path })
            XCTAssertTrue(ManualDeletion.canDelete(entry))
            let originalBytes = try Data(contentsOf: url)
            XCTAssertThrowsError(try ManualDeletion.delete(entry)) {
                guard case ManualDeletionError.protectedData = $0 else {
                    return XCTFail("Expected protected content, got \($0)")
                }
            }
            XCTAssertEqual(try Data(contentsOf: url), originalBytes)
        }
        let remaining = try FileManager.default.contentsOfDirectory(atPath: fixture.root.path)
        XCTAssertFalse(remaining.contains { $0.hasPrefix(".DiscoLume-") })
    }

    private struct Fixture {
        let root: URL

        init() throws {
            root = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
                .appendingPathComponent("DiscoLume-ManualDeletionTests-" + UUID().uuidString, isDirectory: true)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
                                                    attributes: [.posixPermissions: 0o700])
        }

        func url(_ relative: String) -> URL { root.appendingPathComponent(relative, isDirectory: false) }

        func file(_ relative: String, data: Data = Data("Disposable".utf8)) throws -> URL {
            let location = url(relative)
            try FileManager.default.createDirectory(at: location.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)
            try data.write(to: location)
            return location
        }

        func entries() async throws -> [DiskEntry] {
            let report = try await DiskScanner.scan(root: root)
            var pending = [report.root]
            var entries: [DiskEntry] = []
            while let next = pending.popLast() {
                entries.append(next)
                pending += next.children
            }
            return entries
        }

        func remove() { try? FileManager.default.removeItem(at: root) }
    }
}
