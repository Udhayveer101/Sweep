import Foundation

/// A folder is only as safe to remove as what is inside it: taking the folder takes a protected
/// child with it. User-listed and fixed protected locations are refused by `pathRefusal`; this
/// is the part only a walk can find.
extension CleanupExecutor {
    /// The engine's watch, plus key folders that are only protected at home level there.
    var recheckWatch: FS.Watch {
        let engine = safety.contentsWatch
        return FS.Watch(
            isProtectedName: { engine.isProtectedName($0) || [".aws", ".kube"].contains($0.lowercased()) },
            isUserDataName: engine.isUserDataName)
    }
}
