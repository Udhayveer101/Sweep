import Foundation

/// A folder is only as safe to remove as what is inside it: taking the folder takes a protected
/// or user-listed child with it, even though the folder itself passes eligibility.
extension CleanupExecutor {
    private static let keepNames: Set<String> = SafetyEngine.protectedComponents
        .union([".ssh", ".gnupg", ".aws", ".kube"])
    private static let libraryExtensions: Set<String> = ["photoslibrary", "photolibrary", "aplibrary"]

    /// Matched by name while the re-check walks, so a nested key folder or photo library is found.
    static let keep = FS.Watch(
        isProtectedName: { name in
            keepNames.contains(name) || libraryExtensions.contains((name as NSString).pathExtension.lowercased())
        },
        isUserDataName: { _ in false })

    func holdsProtected(_ path: String, _ walk: FS.Aggregate) -> String? {
        let root = FS.normalize(path)
        for listed in safety.policy.userProtectedPaths.map(FS.normalize)
        where FS.isDescendant(listed, of: root) && FS.exists(listed) {
            return "It contains something on your protected list: \(listed)"
        }
        for relative in SafetyEngine.protectedRelativePaths {
            let fixed = safety.home + "/" + relative
            if FS.isDescendant(fixed, of: root) && FS.exists(fixed) {
                return "It contains a protected location: \(fixed)"
            }
        }
        return walk.protectedInside.map { "It contains something Sweep never removes: \($0)" }
    }
}
