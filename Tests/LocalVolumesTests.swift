import Darwin
import Foundation
import XCTest
@testable import DiskCore

final class LocalVolumesTests: XCTestCase {
    private typealias Mount = LocalFilesystem.MountedFilesystem
    private typealias Metadata = LocalVolumes.Metadata
    private let uuidA = "42A94273-7360-4BEE-A99D-21709CC80FF2"
    private let uuidB = "6FFF5549-3BA4-47DA-8BC4-C714F6A09768"

    func testStartupDataReplacesSealedRootAndPrivateHelpers() throws {
        let mounts = [
            mount("/", source: "/dev/disk3s3s1", identity: "root", flags: [MNT_LOCAL, MNT_ROOTFS, MNT_RDONLY]),
            mount("/System/Volumes/Data", source: "/dev/disk3s1", identity: "data", flags: [MNT_LOCAL, MNT_DONTBROWSE]),
            mount("/System/Volumes/VM", source: "/dev/disk3s6", identity: "vm", flags: [MNT_LOCAL]),
            mount("/Volumes/Recovery", source: "/dev/disk3s5", identity: "recovery", flags: [MNT_LOCAL, MNT_DONTBROWSE]),
            mount("/Volumes/Other", source: "/dev/disk3s7", identity: "other", flags: [MNT_LOCAL])
        ]
        let volumes = LocalVolumes.select(from: mounts) { mount in
            if mount.path == "/" { return self.metadata(name: "Startup") }
            return self.metadata(isInternal: true)
        }

        XCTAssertEqual(volumes.map { $0.url.path }, ["/System/Volumes/Data", "/Volumes/Other"])
        XCTAssertEqual(volumes.first?.name, "Startup")
        XCTAssertEqual(volumes.first?.isStartup, true)
        XCTAssertEqual(volumes.first?.isInternal, true)
    }

    func testExternalPartitionsKeepIndependentIdentitiesAndReadOnlyMedia() throws {
        let first = mount("/Volumes/SSD 1", source: "/dev/disk9s1", identity: "9:1", flags: [MNT_LOCAL])
        let second = mount("/Volumes/SSD 2", source: "/dev/disk9s2", identity: "9:2", flags: [MNT_LOCAL, MNT_RDONLY])
        let volumes = LocalVolumes.select(from: [second, first]) {
            self.metadata(uuid: $0.identity == "9:1" ? self.uuidA : self.uuidB)
        }

        XCTAssertEqual(volumes.map { $0.url.path }, [first.path, second.path])
        XCTAssertEqual(volumes.map(\.persistentID), [uuidA.lowercased(), uuidB.lowercased()])
        XCTAssertEqual(Set(volumes.map(\.id)).count, 2)
        XCTAssertTrue(volumes.allSatisfy { !$0.isInternal && !$0.isStartup })
    }

    func testExcludesNetworkAutomountNestedMountsCloudPseudoAndDiskImages() throws {
        let mounts = [
            mount("/Volumes/network", source: "//host/share", identity: "net"),
            mount("/Volumes/autofs", source: "/dev/disk4s1", identity: "auto", flags: [MNT_LOCAL, MNT_AUTOMOUNTED]),
            mount("/Volumes/network/nested", source: "/dev/disk4s2", identity: "nested", flags: [MNT_LOCAL]),
            mount("/mount/Library/CloudStorage/provider", source: "/dev/disk4s3", identity: "cloud", flags: [MNT_LOCAL]),
            mount("/dev", source: "devfs", identity: "dev", flags: [MNT_LOCAL]),
            mount("/Volumes/Image", source: "/dev/disk4s4", identity: "image", flags: [MNT_LOCAL]),
            mount("/Volumes/Remote", source: "/dev/disk4s5", identity: "remote-da", flags: [MNT_LOCAL])
        ]
        var inspected: [String] = []
        let volumes = LocalVolumes.select(from: mounts) {
            inspected.append($0.identity)
            return self.metadata(isLocal: $0.identity != "remote-da", isVirtual: $0.identity == "image")
        }

        XCTAssertTrue(volumes.isEmpty)
        XCTAssertEqual(inspected, ["image", "remote-da"])
    }

    func testDuplicateOrMissingUUIDDoesNotAuthorizePersistence() throws {
        let mounts = [
            mount("/Volumes/A", source: "/dev/disk7s1", identity: "A", flags: [MNT_LOCAL]),
            mount("/Volumes/B", source: "/dev/disk7s2", identity: "B", flags: [MNT_LOCAL]),
            mount("/Volumes/C", source: "/dev/disk8s1", identity: "C", flags: [MNT_LOCAL])
        ]
        let discover = {
            LocalVolumes.select(from: mounts) { self.metadata(uuid: $0.identity == "C" ? nil : self.uuidA) }
        }
        let first = discover()
        let second = discover()

        XCTAssertEqual(first.count, 3)
        XCTAssertTrue(first.allSatisfy { $0.persistentID == nil })
        XCTAssertEqual(Set(first.map(\.id)).count, 3)
        XCTAssertEqual(first.map(\.id), second.map(\.id))
    }

    func testLiveStartupPointsToWritableCurrentUserDataVolumeWhenPresent() throws {
        let data = "/System/Volumes/Data"
        let mounts = try LocalFilesystem.mountTable()
        guard mounts.contains(where: { $0.path == data && $0.isLocal && !$0.isReadOnly }) else {
            throw XCTSkip("This Mac does not expose a separate writable startup Data mount.")
        }
        let volumes = try LocalVolumes.discover()
        let startup = try XCTUnwrap(volumes.first { $0.isStartup })
        XCTAssertEqual(volumes.filter(\.isStartup).count, 1)
        XCTAssertEqual(startup.url.path, data)
        XCTAssertFalse(volumes.contains { $0.url.path == "/" })
        var presentedUsers = stat()
        var writableUsers = stat()
        XCTAssertEqual(lstat("/Users", &presentedUsers), 0)
        XCTAssertEqual(lstat(startup.url.appendingPathComponent("Users").path, &writableUsers), 0)
        XCTAssertEqual(presentedUsers.st_dev, writableUsers.st_dev)
        XCTAssertEqual(presentedUsers.st_ino, writableUsers.st_ino)
    }

    private func mount(_ path: String, source: String, identity: String, flags: [Int32] = []) -> Mount {
        Mount(path: path, source: source, filesystem: "apfs", identity: identity,
              flags: flags.reduce(0) { $0 | UInt32($1) }, capacityBytes: 512)
    }

    private func metadata(name: String? = nil, isInternal: Bool = false, isLocal: Bool = true,
                          isVirtual: Bool = false, uuid: String? = nil) -> Metadata {
        Metadata(name: name, isInternal: isInternal, isLocal: isLocal,
                 isBrowsable: nil, isVirtual: isVirtual, uuid: uuid, capacity: nil)
    }
}
