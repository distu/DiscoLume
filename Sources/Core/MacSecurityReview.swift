import Foundation

public struct VolumeSecurityResult: Identifiable, Sendable {
    public let id: String
    public let name: String
    public let sweep: ThreatSweep?
    public let issues: [String]
}

public enum MacSecurityReview {
    /// Streams eligible local volumes, including app packages. Each readable regular file is
    /// checked as it is encountered. The result retains counts and bounded samples of findings.
    public static func run(
        volumes: [LocalVolume],
        hashes: ThreatHashes?,
        progress: @escaping @Sendable (String, Int) -> Void = { _, _ in }
    ) async throws -> [VolumeSecurityResult] {
        try Task.checkCancellation()
        guard !volumes.isEmpty else { return [] }
        let mounts = try LocalFilesystem.mounts()
        let totalFindingSamples = 400
        let totalIssueSamples = 200
        var results: [VolumeSecurityResult] = []
        for (index, volume) in volumes.enumerated() {
            try Task.checkCancellation()
            progress(volume.name, 0)
            let findingSamples = share(totalFindingSamples, index: index, count: volumes.count)
            let issueSamples = share(totalIssueSamples, index: index, count: volumes.count)
            let result = try review(
                volume, hashes: hashes, mounts: mounts, findingSamples: findingSamples,
                issueSamples: issueSamples, progress: progress
            )
            results.append(result)
        }
        try Task.checkCancellation()
        return results
    }

    private static func share(_ total: Int, index: Int, count: Int) -> Int {
        total / count + (index < total % count ? 1 : 0)
    }

    private static func review(
        _ volume: LocalVolume,
        hashes: ThreatHashes?,
        mounts: LocalFilesystem.Mounts,
        findingSamples: Int,
        issueSamples: Int,
        progress: @escaping @Sendable (String, Int) -> Void
    ) throws -> VolumeSecurityResult {
        var report = ThreatSweep()
        var issues: [String] = []
        var visited = 0
        let clock = ContinuousClock()
        var lastProgress = clock.now

        do {
            let coverage = try FullWalk.run(root: volume.url, expectedMountIdentity: volume.mountedIdentity) { item in
                if item.kind == .directoryLeave { return }
                try Task.checkCancellation()
                visited += 1
                if visited.isMultiple(of: 128), clock.now - lastProgress >= .milliseconds(100) {
                    lastProgress = clock.now
                    progress(volume.name, visited)
                }
                guard item.kind == .file, let file = item.entry else { return }

                do {
                    try LocalReview.review(file, hashes: hashes, mounts: mounts,
                                           findingSampleLimit: findingSamples, allowResidentCloud: true, report: &report)
                } catch is CancellationError {
                    throw CancellationError()
                } catch {
                    report.skipped += 1
                    if issues.count < issueSamples {
                        issues.append("\(file.url.path) — \(error.localizedDescription)")
                    }
                }
            }
            let displayedReadErrors = issues.count
            let available = issueSamples - displayedReadErrors
            issues.append(contentsOf: coverage.issues.prefix(available).map { "\($0.url.path) — \($0.message)" })
            if coverage.issueCount > 0 {
                issues.append("\(coverage.issueCount) lacunas registradas no percurso.")
            }
            if report.skipped > displayedReadErrors {
                issues.append("\(report.skipped - displayedReadErrors) falhas de leitura adicionais fora da amostra.")
            }
            report.isPartial = report.skipped > 0 || coverage.issueCount > 0
            progress(volume.name, coverage.visited)
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            issues.append(error.localizedDescription)
            guard visited > 0 else {
                return VolumeSecurityResult(id: volume.id, name: volume.name, sweep: nil, issues: issues)
            }
            report.isPartial = true
            progress(volume.name, visited)
        }
        if report.findingCount > report.findings.count {
            issues.append("\(report.findingCount - report.findings.count) arquivos com alertas fora da amostra exibida.")
        }
        return VolumeSecurityResult(id: volume.id, name: volume.name, sweep: report, issues: issues)
    }
}
