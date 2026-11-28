import Darwin
import DiskArbitration
import Foundation

public struct LocalVolume: Identifiable, Sendable {
    /// Identifies the currently mounted volume in the disk list.
    public let id: String
    public let name: String
    public let url: URL
    public let isInternal: Bool
    public let locationIsKnown: Bool
    public let isStartup: Bool
    public let capacityBytes: Int64?
    /// An unambiguous filesystem UUID when macOS supplies one. A path is never a persistent identifier.
    public let persistentID: String?

    public let mountedIdentity: String?
}

public enum LocalVolumes {
    public static func analysisRoots(for volumes: [LocalVolume]) throws -> [LocalVolume] {
        guard let data = volumes.first(where: { $0.isStartup && $0.url.path == startupDataPath }) else { return volumes }
        var result = volumes
        var seen = Set(volumes.compactMap(\.mountedIdentity))
        for mount in try LocalFilesystem.mountTable() where isLocalDisk(mount) {
            guard mount.path == "/" || mount.path.hasPrefix("/System/Volumes/") || mount.path == "/Volumes/Recovery",
                  seen.insert(mount.identity).inserted else { continue }
            let url = URL(fileURLWithPath: mount.path, isDirectory: true)
            let name = mount.path == "/" ? "Sistema do macOS" : url.lastPathComponent
            result.append(LocalVolume(id: "system:" + mount.identity, name: data.name + " · " + name,
                                      url: url, isInternal: data.isInternal, locationIsKnown: data.locationIsKnown,
                                      isStartup: false, capacityBytes: mount.capacityBytes, persistentID: nil,
                                      mountedIdentity: mount.identity))
        }
        return result
    }
    private typealias Mount = LocalFilesystem.MountedFilesystem
    private static let startupDataPath = "/System/Volumes/Data"
    private static let resourceKeys: Set<URLResourceKey> = [
        .volumeNameKey, .volumeIsLocalKey, .volumeIsInternalKey,
        .volumeIsBrowsableKey, .volumeUUIDStringKey, .volumeTotalCapacityKey
    ]

    struct Metadata {
        let name: String?
        let isInternal: Bool?
        let isLocal: Bool?
        let isBrowsable: Bool?
        let isVirtual: Bool
        let uuid: String?
        let capacity: Int64?
    }

    public static func discover() throws -> [LocalVolume] {
        try LocalFilesystem.withoutMaterialization {
            let table = try LocalFilesystem.mountTable()
            let session = DASessionCreate(kCFAllocatorDefault)
            return select(from: table) { entry in
                metadata(for: entry, session: session)
            }
        }
    }

    static func select(from mounts: [LocalFilesystem.MountedFilesystem],
                       metadata: (LocalFilesystem.MountedFilesystem) -> Metadata) -> [LocalVolume] {
        let root = mounts.first { $0.path == "/" && isLocalDisk($0) }
        let startup: Mount?
        if let root, root.filesystem == "apfs" {
            startup = mounts.first {
                $0.path == startupDataPath && $0.identity != root.identity && $0.filesystem == "apfs"
                    && isLocalDisk($0) && !$0.isReadOnly
            } ?? (root.isReadOnly ? nil : root)
        } else {
            startup = root.flatMap { $0.isReadOnly ? nil : $0 }
        }
        let unsafeMounts = Set(mounts.filter { !$0.isLocal }.map { LocalFilesystem.Mounts.pathKey($0.path) })
        let pathCounts = Dictionary(grouping: mounts, by: \.path).mapValues(\.count)
        var drafts: [(Mount, Metadata, Bool)] = []
        for mount in mounts where isLocalDisk(mount) {
            guard pathCounts[mount.path] == 1 else { continue }
            let isStartup = mount.path == startup?.path && mount.identity == startup?.identity
            if !isStartup {
                guard mount.path != "/", mount.isBrowsable,
                      mount.path != "/System", !mount.path.hasPrefix("/System/"),
                      mount.path != "/private", !mount.path.hasPrefix("/private/"),
                      !LocalFilesystem.isManagedCloud(URL(fileURLWithPath: mount.path, isDirectory: true)) else { continue }
            }
            guard !hasUnsafeAncestor(mount.path, in: unsafeMounts) else { continue }
            let info = metadata(mount)
            guard info.isLocal != false, isStartup || !info.isVirtual,
                  isStartup || info.isBrowsable != false else { continue }
            drafts.append((mount, info, isStartup))
        }
        let uuidCounts = Dictionary(grouping: drafts.compactMap { canonicalUUID($0.1.uuid) }, by: { $0 })
            .mapValues(\.count)
        let rootName = drafts.contains { $0.2 && $0.0.path == startupDataPath }
            ? root.flatMap { metadata($0).name } : nil

        return drafts.map { mount, info, isStartup in
            let uuid = canonicalUUID(info.uuid).flatMap { uuidCounts[$0] == 1 ? $0 : nil }
            let url = URL(fileURLWithPath: mount.path, isDirectory: true)
            let name = (isStartup ? rootName : nil) ?? info.name
                ?? (mount.path == "/" ? "Disco de inicialização" : url.lastPathComponent)
            return LocalVolume(id: uuid.map { "volume:\($0):\(mount.identity)" } ?? "mount:\(mount.identity):\(mount.source):\(mount.path)",
                               name: name, url: url, isInternal: info.isInternal == true,
                               locationIsKnown: info.isInternal != nil, isStartup: isStartup,
                               capacityBytes: info.capacity ?? mount.capacityBytes, persistentID: uuid, mountedIdentity: mount.identity)
        }.sorted {
            if $0.isStartup != $1.isStartup { return $0.isStartup }
            if $0.isInternal != $1.isInternal { return $0.isInternal }
            let comparison = $0.name.localizedStandardCompare($1.name)
            return comparison == .orderedSame ? $0.url.path < $1.url.path : comparison == .orderedAscending
        }
    }

    private static func isLocalDisk(_ mount: Mount) -> Bool {
        // Local synthetic filesystems such as devfs and autofs are not BSD disks.
        mount.isLocal && mount.path.hasPrefix("/")
            && mount.source.wholeMatch(of: #/\/dev\/disk[0-9]+(s[0-9]+)*/#) != nil
    }

    private static func hasUnsafeAncestor(_ path: String, in unsafeMounts: Set<String>) -> Bool {
        var prefix = ""
        if unsafeMounts.contains("/") { return true }
        for component in path.split(separator: "/") {
            prefix += "/" + component
            if unsafeMounts.contains(LocalFilesystem.Mounts.pathKey(prefix)) { return true }
        }
        return false
    }

    private static func canonicalUUID(_ value: String?) -> String? {
        guard let value, let uuid = UUID(uuidString: value), uuid.uuidString != "00000000-0000-0000-0000-000000000000"
        else { return nil }
        return uuid.uuidString.lowercased()
    }

    private static func cfUUIDString(_ value: Any?) -> String? {
        guard let value else { return nil }
        let object = value as AnyObject
        guard CFGetTypeID(object) == CFUUIDGetTypeID() else { return nil }
        return CFUUIDCreateString(kCFAllocatorDefault, unsafeDowncast(object, to: CFUUID.self)) as String
    }

    private static func metadata(for mount: Mount, session: DASession?) -> Metadata {
        let url = URL(fileURLWithPath: mount.path, isDirectory: true)
        let resources = try? url.resourceValues(forKeys: resourceKeys)
        let description: NSDictionary? = session.flatMap { session in
            mount.source.withCString { DADiskCreateFromBSDName(kCFAllocatorDefault, session, $0) }
        }.flatMap(DADiskCopyDescription) as NSDictionary?
        let diskPath = description?[kDADiskDescriptionVolumePathKey] as? URL
        let disk = diskPath?.path == mount.path ? description : nil
        let device = [
            disk?[kDADiskDescriptionDeviceProtocolKey] as? String,
            disk?[kDADiskDescriptionDeviceModelKey] as? String
        ].compactMap { $0?.lowercased() }
        let isVirtual = device.contains { $0.contains("disk image") || $0.contains("virtual interface") }
        let diskUUID = cfUUIDString(disk?[kDADiskDescriptionVolumeUUIDKey])
        let resourceUUID = resources?.volumeUUIDString
        let uuids = Set([diskUUID, resourceUUID].compactMap(canonicalUUID))
        return Metadata(
            name: disk?[kDADiskDescriptionVolumeNameKey] as? String ?? resources?.volumeName,
            isInternal: disk?[kDADiskDescriptionDeviceInternalKey] as? Bool ?? resources?.volumeIsInternal,
            isLocal: (disk?[kDADiskDescriptionVolumeNetworkKey] as? Bool) == true ? false : resources?.volumeIsLocal,
            isBrowsable: resources?.volumeIsBrowsable,
            isVirtual: isVirtual,
            uuid: uuids.count == 1 ? uuids.first : nil,
            capacity: resources?.volumeTotalCapacity.map(Int64.init).flatMap { $0 > 0 ? $0 : nil }
        )
    }
}
