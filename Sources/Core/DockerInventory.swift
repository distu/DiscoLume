import Foundation

public enum DockerImageDisposition: String, Sendable {
    case reviewOnly
    case protected
    case unknown
    case inUse
}

public struct DockerImageReview: Identifiable, Sendable {
    public let id: String
    public let names: [String]
    public let sizeBytes: Int64
    public let isDangling: Bool
    public let disposition: DockerImageDisposition
    public let reason: String
}

public struct DockerInventoryReport: Sendable {
    public let capturedAt: Date
    public let source: String
    public let isStale: Bool
    public let entries: [DockerImageReview]
    public let warnings: [String]
}

public enum DockerInventoryError: LocalizedError {
    case sizeLimit, invalidInventory

    public var errorDescription: String? {
        switch self {
        case .sizeLimit: "O inventário excede o limite de 8 MiB."
        case .invalidInventory: "O formato ou a consistência do inventário Docker é inválida. Gere uma nova captura."
        }
    }
}

public enum DockerInventory {
    private static let maxBytes = 8 * 1024 * 1024
    private static let databasePattern = #/(?i)(postgres|postgis|mysql|mariadb|percona|mongo|redis|valkey|cassandra|couchbase|couchdb|cockroach|clickhouse|timescale|mssql|sqlserver|oracle|db2|neo4j|influxdb|etcd|dynamodb|scylla|sqlite|memcached|elasticsearch|opensearch|qdrant|milvus|weaviate|supabase|database)/#
    private static let reviewRepositories: Set<String> = ["alpine", "busybox", "hello-world"]

    public static func load(from url: URL) throws -> DockerInventoryReport {
        try decode(DiskLocalFile.read(url, maximumBytes: maxBytes), now: Date())
    }

    private struct Snapshot: Decodable {
        let version: Int
        let captureStarted: Double
        let capturedAt: Double
        let source: String
        let complete: Bool
        let images: [Image]
        let containers: [Container]
    }

    private struct Image: Decodable {
        let id: String
        let names: [String]
        let repoDigests: [String]
        let sizeBytes: Int64
        let isDangling: Bool
        let parentID: String?
        let layers: [String]
        let metadataComplete: Bool
        let databaseHint: Bool
    }

    private struct Container: Decodable {
        let id: String
        let imageID: String
    }

    private struct LayerStep: Hashable {
        let previous: Int
        let digest: String
    }

    private struct Ancestry {
        var parents: [String: Set<String>] = [:]
        var children: [String: Set<String>] = [:]

        mutating func link(parent: String, child: String) {
            guard parent != child else { return }
            parents[child, default: []].insert(parent)
            children[parent, default: []].insert(child)
        }
    }

    static func decode(_ data: Data, now: Date) throws -> DockerInventoryReport {
        guard data.count <= maxBytes else { throw DockerInventoryError.sizeLimit }
        guard let snapshot = try? JSONDecoder().decode(Snapshot.self, from: data),
              snapshot.version == 1,
              ["Docker Desktop", "Colima"].contains(snapshot.source),
              snapshot.captureStarted > 0,
              snapshot.capturedAt >= snapshot.captureStarted,
              snapshot.images.count <= 10_000, snapshot.containers.count <= 50_000,
              Set(snapshot.images.map(\.id)).count == snapshot.images.count,
              Set(snapshot.containers.map(\.id)).count == snapshot.containers.count,
              snapshot.images.allSatisfy(isValid),
              snapshot.containers.allSatisfy({ isHexID($0.id) && isDigest($0.imageID) })
        else { throw DockerInventoryError.invalidInventory }

        let captureDate = Date(timeIntervalSince1970: snapshot.capturedAt)
        let elapsed = now.timeIntervalSince(captureDate)
        let stale = elapsed > 3_600 || elapsed < -60
        let imageIDs = Set(snapshot.images.map(\.id))
        let referenced = Set(snapshot.containers.map(\.imageID))
        let complete = snapshot.complete
            && snapshot.capturedAt - snapshot.captureStarted <= 300
            && referenced.isSubset(of: imageIDs)
            && snapshot.images.allSatisfy(\.metadataComplete)

        var warnings = [
            "O tamanho informado pelo Docker pode incluir camadas compartilhadas e não estima o espaço recuperável.",
            "Antes de agir, confira o ID na mesma instância Docker e verifique contêineres parados, projetos Compose e imagens-base."
        ]
        if stale { warnings.append("Captura fora da janela de uma hora ou com data futura. Gere uma nova captura.") }
        if !complete { warnings.append("A captura não confirma a cobertura completa de imagens e contêineres. Gere uma nova captura.") }

        let ancestry = makeAncestry(snapshot.images)
        let databaseImages = snapshot.images.filter { image in
            image.databaseHint || (image.names + image.repoDigests).contains { $0.contains(databasePattern) }
        }
        var protected = Set(databaseImages.map(\.id))
        var pending = Array(protected)
        while let id = pending.popLast() {
            for child in ancestry.children[id, default: []] where protected.insert(child).inserted {
                pending.append(child)
            }
        }

        let entries = snapshot.images.map { image in
            let disposition: DockerImageDisposition
            let reason: String
            switch image.id {
            case let id where protected.contains(id):
                disposition = .protected
                reason = referenced.contains(id)
                    ? "Indício de banco de dados na imagem ou em sua linhagem e referência por contêiner."
                    : "Indício de banco de dados na imagem ou em sua linhagem."
            case let id where referenced.contains(id):
                disposition = .inUse
                reason = "O ID consta em pelo menos um contêiner, inclusive se estiver parado."
            case let id where ancestry.children[id] != nil:
                disposition = .protected
                reason = "A captura indica que outra imagem deriva desta ou usa a mesma pilha de camadas."
            case _ where stale || !complete:
                disposition = .unknown
                reason = "A data ou a cobertura do inventário impede sugerir uma revisão."
            case _ where image.isDangling || !hasKnownRepository(image):
                disposition = .unknown
                reason = image.isDangling || image.names.isEmpty
                    ? "Imagem sem referência nominal confirmada. Pode conter um banco ou uma base local."
                    : "A origem ou o conteúdo da imagem exige confirmação independente."
            case _ where image.parentID != nil || ancestry.parents[image.id] != nil:
                disposition = .unknown
                reason = "A linhagem observada exige revisão antes de classificar esta imagem."
            default:
                disposition = .reviewOnly
                reason = "Nenhum contêiner registrado neste ID. Confira a referência e o uso em projetos locais na mesma instância Docker antes de qualquer ação."
            }
            return DockerImageReview(
                id: image.id, names: image.names, sizeBytes: image.sizeBytes,
                isDangling: image.isDangling, disposition: disposition, reason: reason
            )
        }.sorted {
            if $0.sizeBytes != $1.sizeBytes { return $0.sizeBytes > $1.sizeBytes }
            return $0.id < $1.id
        }
        return DockerInventoryReport(capturedAt: captureDate, source: snapshot.source,
                                     isStale: stale, entries: entries, warnings: warnings)
    }

    private static func makeAncestry(_ images: [Image]) -> Ancestry {
        var ancestry = Ancestry()
        var nodes: [LayerStep: Int] = [:]
        var endpoints: [Int: [String]] = [:]
        var paths: [String: [Int]] = [:]
        for image in images {
            if let parent = image.parentID { ancestry.link(parent: parent, child: image.id) }
            var node = 0
            var path: [Int] = []
            for layer in image.layers {
                let step = LayerStep(previous: node, digest: layer)
                let next = nodes[step] ?? (nodes.count + 1)
                nodes[step] = next
                path.append(next)
                node = next
            }
            if node > 0 {
                endpoints[node, default: []].append(image.id)
                paths[image.id] = path
            }
        }
        // Link through one representative per stack. This bounds the graph even when many
        // tags or configs share layers and propagates database signals across those peers.
        for (node, ids) in endpoints {
            guard let representative = ids.first else { continue }
            for id in ids.dropFirst() {
                ancestry.link(parent: id, child: representative)
                ancestry.link(parent: representative, child: id)
            }
            guard let path = paths[representative] else { continue }
            assert(path.last == node)
            for step in path.dropLast().reversed() {
                if let parent = endpoints[step]?.first {
                    ancestry.link(parent: parent, child: representative)
                    break
                }
            }
        }
        return ancestry
    }

    private static func hasKnownRepository(_ image: Image) -> Bool {
        guard !image.names.isEmpty, !image.repoDigests.isEmpty, !image.layers.isEmpty else { return false }
        let tagRepositories = image.names.compactMap { repository($0, separator: ":") }
        let digestRepositories = image.repoDigests.compactMap { repository($0, separator: "@") }
        guard tagRepositories.count == image.names.count,
              digestRepositories.count == image.repoDigests.count,
              let repository = tagRepositories.first, reviewRepositories.contains(repository)
        else { return false }
        return tagRepositories.allSatisfy { $0 == repository } && digestRepositories.allSatisfy { $0 == repository }
    }

    private static func repository(_ reference: String, separator: Character) -> String? {
        let split = separator == ":" ? reference.lastIndex(of: separator) : reference.firstIndex(of: separator)
        guard let split else { return nil }
        let suffix = reference[reference.index(after: split)...]
        guard separator == "@" ? isDigest(String(suffix)) : suffix.wholeMatch(of: #/[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}/#) != nil else {
            return nil
        }
        let repository = String(reference[..<split])
        if repository.hasPrefix("docker.io/library/") { return String(repository.dropFirst("docker.io/library/".count)) }
        return repository
    }

    private static func isValid(_ image: Image) -> Bool {
        isDigest(image.id) && image.sizeBytes >= 0
            && (image.parentID.map { isDigest($0) && $0 != image.id } ?? true)
            && image.layers.count <= 512 && image.layers.allSatisfy(isDigest)
            && image.names.count <= 256 && image.names.allSatisfy(isSafeReference)
            && image.repoDigests.count <= 256 && image.repoDigests.allSatisfy(isSafeReference)
            && (!image.isDangling || image.names.isEmpty)
    }

    private static func isSafeReference(_ value: String) -> Bool {
        value.wholeMatch(of: #/[A-Za-z0-9_.:@\/-]{1,512}/#) != nil
    }

    private static func isHexID(_ value: String) -> Bool {
        value.wholeMatch(of: #/[0-9a-f]{64}/#) != nil
    }

    private static func isDigest(_ value: String) -> Bool {
        value.hasPrefix("sha256:") && isHexID(String(value.dropFirst(7)))
    }

}
