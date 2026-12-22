import Foundation
import Testing
@testable import SweepCore

@Suite("Scan locations")
struct LocationsTests {

    private func large(_ f: Fixture, _ metadata: MetadataReader = Fixture.indexed) async -> CategoryResult {
        let result = await LargeFileScanner(minimumBytes: 1_000_000).scan(f.context(metadata: metadata))
        return RecommendationEngine().apply(to: [result])[0]
    }

    @Test("A dotted folder is walked; packages, libraries and disks are not")
    func dottedFolders() async {
        let f = Fixture()
        f.file("Documents/Project.v2/big.bin", age: 400 * days)
        for inside in ["Some.app/Contents/big", "Cut.fcpbundle/big", "Pics.photoslibrary/big", "Disk.sparsebundle/big"] {
            f.file("Documents/" + inside, age: 400 * days)
        }
        let result = await large(f)
        #expect(result.items.map(\.displayName) == ["big.bin"])
        #expect(result.items.allSatisfy { $0.category == .largeOldFiles && $0.risk == .review && !$0.autoSelected })
    }

    @Test("A recorded open date takes a file off the list; an unindexed file's invented one does not count")
    func openedDate() async {
        let f = Fixture()
        f.file("Documents/old.bin", age: 400 * days)
        let recent = Date().addingTimeInterval(-2 * days)
        let opened = MetadataReader(spotlight: { _ in
            ["kMDItemContentType": "public.data", "kMDItemLastUsedDate": recent] })
        #expect(await large(f, opened).items.isEmpty)
        let invented = MetadataReader(spotlight: { _ in ["kMDItemLastUsedDate": recent] })
        #expect(await large(f, invented).items.map(\.risk) == [.review])
    }

    @Test("A blocked folder is reported by both scanners")
    func blocked() async throws {
        let f = Fixture()
        let desktop = f.dir("Desktop")
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: desktop)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: desktop) }
        #expect(await large(f).unreadableRoots == [desktop])
        #expect(await ScreenCaptureScanner().scan(f.context()).unreadableRoots == [desktop])
    }
}
