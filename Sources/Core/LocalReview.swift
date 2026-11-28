import CryptoKit
import Darwin
import Foundation

private struct ReviewError: LocalizedError {
    let errorDescription: String?
    init(_ message: String) { errorDescription = message }
}

/// File imports and explicit content inspection use this same bounded reader.
public enum DiskLocalFile {
    @discardableResult
    public static func preventCloudDownloads() -> Bool {
        setiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_PROCESS,
                       IOPOL_MATERIALIZE_DATALESS_FILES_OFF) == 0
    }

    private static func withFile<T>(_ url: URL, limit: Int64, knownMounts: LocalFilesystem.Mounts?,
                                    expectedIdentity: FileIdentity?, allowResidentCloud: Bool, _ body: (Int32, stat) throws -> T) throws -> T {
        guard preventCloudDownloads(), url.isFileURL, url.host.map({ $0.isEmpty || $0 == "localhost" }) ?? true,
              url.path.hasPrefix("/"), !url.path.utf8.contains(0),
              !url.pathComponents.contains(".."), allowResidentCloud || !LocalFilesystem.isManagedCloud(url) else {
            throw ReviewError("Escolha um arquivo local disponível neste Mac.")
        }
        let mounts = try knownMounts ?? LocalFilesystem.mounts()
        var ancestor = URL(fileURLWithPath: "/", isDirectory: true)
        for component in url.pathComponents.dropFirst() {
            ancestor.appendPathComponent(component)
            if mounts.remoteOrAutomounted.contains(LocalFilesystem.Mounts.pathKey(ancestor.path)) {
                throw ReviewError("Volumes remotos e montagens automáticas estão fora do escopo.")
            }
        }
        let path = url.path
        let metadata = open(path, O_EVTONLY | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard metadata >= 0 else { throw ReviewError("Arquivo indisponível, sem permissão ou caminho com link simbólico.") }
        defer { close(metadata) }
        try LocalFilesystem.checkLocal(metadata, url: url)
        var initial = stat()
        guard fstat(metadata, &initial) == 0, initial.st_mode & S_IFMT == S_IFREG,
              initial.st_flags & UInt32(SF_DATALESS) == 0 else {
            throw ReviewError("Somente arquivos regulares residentes em volume local podem ser lidos.")
        }
        if let expectedIdentity, FileIdentity(initial) != expectedIdentity {
            throw ReviewError("O arquivo foi substituído antes da leitura.")
        }
        guard initial.st_size >= 0, initial.st_size <= limit else {
            throw ReviewError("O arquivo excede o limite desta leitura (\(limit) bytes).")
        }
        let fd = open(path, O_RDONLY | O_NOFOLLOW_ANY | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { throw ReviewError("O macOS recusou a leitura.") }
        defer { close(fd) }
        func matches(_ current: stat) -> Bool {
            current.st_ino == initial.st_ino && current.st_dev == initial.st_dev &&
            current.st_size == initial.st_size && current.st_flags & UInt32(SF_DATALESS) == 0 &&
            current.st_mtimespec.tv_sec == initial.st_mtimespec.tv_sec &&
            current.st_mtimespec.tv_nsec == initial.st_mtimespec.tv_nsec &&
            current.st_ctimespec.tv_sec == initial.st_ctimespec.tv_sec &&
            current.st_ctimespec.tv_nsec == initial.st_ctimespec.tv_nsec
        }
        var current = stat()
        guard fstat(fd, &current) == 0, matches(current) else { throw ReviewError("O arquivo mudou. Repita a análise.") }
        let result = try body(fd, initial)
        guard fstat(fd, &current) == 0, matches(current) else { throw ReviewError("O arquivo mudou durante a leitura.") }
        return result
    }

    fileprivate static func stream(_ url: URL, limit: Int64, knownMounts: LocalFilesystem.Mounts? = nil,
                                   expectedIdentity: FileIdentity? = nil, allowResidentCloud: Bool = false,
                                   consume: (Data) throws -> Void) throws -> (stat, Bool) {
        try withFile(url, limit: limit, knownMounts: knownMounts, expectedIdentity: expectedIdentity,
                     allowResidentCloud: allowResidentCloud) { fd, metadata in
            var buffer = [UInt8](repeating: 0, count: 128 * 1024)
            var consumed: Int64 = 0
            while consumed < metadata.st_size {
                try Task.checkCancellation()
                let request = min(buffer.count, Int(clamping: metadata.st_size - consumed))
                let count = buffer.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, request) }
                if count < 0 && errno == EINTR { continue }
                guard count > 0 else { throw ReviewError("Falha de leitura. Verificação incompleta.") }
                consumed += Int64(count)
                guard consumed <= metadata.st_size else { throw ReviewError("Arquivo alterado durante a leitura.") }
                try consume(Data(buffer.prefix(count)))
            }
            guard consumed == metadata.st_size else { throw ReviewError("Leitura incompleta.") }
            let quarantined = fgetxattr(fd, "com.apple.quarantine", nil, 0, 0, 0) >= 0
            return (metadata, quarantined)
        }
    }

    public static func read(_ url: URL, maximumBytes: Int) throws -> Data {
        var data = Data()
        _ = try stream(url, limit: Int64(maximumBytes)) { data.append($0) }
        return data
    }
}

public struct ThreatHashes: Sendable {
    fileprivate let digests: Set<String>
    public var count: Int { digests.count }

    /// SHA-256, one hex digest per line. Blank lines and # comments are allowed.
    public static func load(from url: URL) throws -> Self {
        let data = try DiskLocalFile.read(url, maximumBytes: 8 * 1024 * 1024)
        guard let content = String(data: data, encoding: .utf8) else { throw ReviewError("A lista precisa usar texto UTF-8.") }
        var digests = Set<String>()
        for (index, line) in content.components(separatedBy: "\n").enumerated() {
            let value = line.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if value.isEmpty || value.hasPrefix("#") { continue }
            guard value.utf8.count == 64, value.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
                throw ReviewError("SHA-256 inválido na linha \(index + 1).")
            }
            digests.insert(value)
        }
        guard !digests.isEmpty else { throw ReviewError("A lista não contém hashes SHA-256.") }
        return Self(digests: digests)
    }
}

public struct ThreatSweep: Sendable {
    public internal(set) var examined = 0
    public internal(set) var skipped = 0
    public internal(set) var findings: [String] = []
    public internal(set) var findingCount = 0
    public internal(set) var bytesRead: Int64 = 0
    public internal(set) var isPartial = false
}

public enum LocalReview {
    private struct Inspection {
        let lines: [String]
        let alerts: [String]
    }

    public static func inspect(_ url: URL, hashes: ThreatHashes? = nil) throws -> [String] {
        try inspectFile(url, hashes: hashes, limit: 1 << 30, mounts: nil, account: { _ in }).lines
    }

    /// Reviews only regular files present in the selected metadata snapshot.
    public static func sweep(_ root: DiskEntry, hashes: ThreatHashes?,
                             progress: @escaping @Sendable (Int, Int) -> Void = { _, _ in }) async throws -> ThreatSweep {
        var files: [DiskEntry] = []
        func collect(_ entry: DiskEntry) {
            if entry.kind == .file { files.append(entry) }
            else { entry.children.forEach(collect) }
        }
        collect(root)
        var report = ThreatSweep()
        let mounts = try LocalFilesystem.mounts()
        let budget: Int64 = 2 << 30
        var attempts = 0
        progress(0, files.count)
        for (index, file) in files.enumerated() {
            try Task.checkCancellation()
            let limit = min(64 << 20, budget - report.bytesRead)
            guard limit > 0, attempts < 10_000 else {
                report.skipped += files.count - index
                break
            }
            guard file.logicalBytes <= limit else { report.skipped += 1; continue }
            attempts += 1
            do {
                try review(file, hashes: hashes, limit: limit, mounts: mounts, findingSampleLimit: .max, report: &report)
            } catch is CancellationError { throw CancellationError() }
            catch { report.skipped += 1 }
            if attempts % 32 == 0 { progress(index + 1, files.count) }
        }
        report.isPartial = report.skipped > 0 || !root.isComplete
        progress(files.count, files.count)
        return report
    }

    /// Accounts for every physical read, including bytes read before a file changed or an I/O error.
    static func review(_ file: DiskEntry, hashes: ThreatHashes?, limit: Int64 = .max,
                       mounts: LocalFilesystem.Mounts, findingSampleLimit: Int, allowResidentCloud: Bool = false,
                       report: inout ThreatSweep) throws {
        guard let identity = file.fingerprint?.identity else {
            throw ReviewError("Identidade do arquivo indisponível.")
        }
        let inspection = try inspectFile(file.url, hashes: hashes, limit: limit, mounts: mounts,
                                         expectedIdentity: identity, allowResidentCloud: allowResidentCloud) { count in
            let (total, overflow) = report.bytesRead.addingReportingOverflow(Int64(count))
            report.bytesRead = overflow ? .max : total
        }
        report.examined += 1
        if !inspection.alerts.isEmpty {
            report.findingCount += 1
            if report.findings.count < findingSampleLimit {
                report.findings.append("\(file.url.path) — " + inspection.alerts.joined(separator: " "))
            }
        }
    }

    private static func inspectFile(_ url: URL, hashes: ThreatHashes?, limit: Int64,
                                    mounts: LocalFilesystem.Mounts?, expectedIdentity: FileIdentity? = nil,
                                    allowResidentCloud: Bool = false, account: (Int) -> Void) throws -> Inspection {
        var hash = SHA256()
        var header = Data()
        let (metadata, quarantined) = try DiskLocalFile.stream(url, limit: limit, knownMounts: mounts, expectedIdentity: expectedIdentity,
                                                               allowResidentCloud: allowResidentCloud) { chunk in
            account(chunk.count)
            hash.update(data: chunk)
            if header.isEmpty { header = chunk.prefix(8) }
        }
        let digest = hash.finalize().map { String(format: "%02x", $0) }.joined()
        var results = [String]()
        var alerts = [String]()
        if digest == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f" {
            alerts.append("Detectado EICAR, arquivo inofensivo de teste de antivírus.")
        }
        if let hashes {
            if hashes.digests.contains(digest) {
                alerts.append("ALERTA • SHA-256 encontrado na sua lista de indicadores. Confirme a procedência e evite abrir.")
            } else {
                results.append("Sem correspondência entre os \(hashes.count) indicadores fornecidos.")
            }
        } else {
            results.append("Nenhuma lista de ameaças importada. A assinatura de teste EICAR está incluída.")
        }
        let magic = header.prefix(4).map { String(format: "%02x", $0) }.joined()
        let executable = ["feedface","cefaedfe","feedfacf","cffaedfe","cafebabe","bebafeca","cafebabf","bfbafeca","7f454c46"].contains(magic)
            || header.starts(with: [0x4d, 0x5a]) || header.starts(with: [0x23, 0x21])
        if executable && ["pdf","jpg","jpeg","png","gif","txt","rtf","docx","xlsx","mp3","mp4"].contains(url.pathExtension.lowercased()) {
            alerts.append("Atenção • O cabeçalho parece executável, mas a extensão indica documento ou mídia.")
        }
        if metadata.st_mode & 0o111 != 0 { results.append("O arquivo tem permissão de execução.") }
        if quarantined { results.append("O macOS registrou o atributo de quarentena neste arquivo.") }
        results.append("SHA-256: \(digest)")
        results.append("Estes sinais não certificam que um arquivo está livre de malware.")
        return Inspection(lines: alerts + results, alerts: alerts)
    }
}
