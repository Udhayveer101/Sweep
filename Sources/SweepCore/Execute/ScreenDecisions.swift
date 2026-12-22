import Foundation

/// What pressing Put Back should do, from how far the record can be believed.
public enum PutBackStep: Equatable, Sendable {
    case now
    /// Ask first. On a yes, pass `confirmed` to `restore(_:confirmed:)`.
    case ask(String, confirmed: Bool)
    /// The record cannot say where it goes, so the user does.
    case chooseFolder(String)

    public var message: String {
        switch self {
        case .now: ""
        case .ask(let message, _), .chooseFolder(let message): message
        }
    }

    /// `partner` is the other half of a startup item and its program: they go back together, so
    /// the worse of the two records decides. A record with no known standing is not trusted.
    public static func decide(_ entry: QuarantineEntry, partner: QuarantineEntry?,
                              trust: [UUID: QuarantineTrust], stoppedMatching: Bool) -> PutBackStep {
        let pair = [entry, partner].compactMap { $0 }
        let standing = pair.map { trust[$0.id] ?? .unverified }
        // Something that no longer matches anything can go straight back, unless it starts by itself.
        let warning = entry.launchLabel != nil || entry.linked != nil
            ? "Sweep flagged this. Putting it back lets it start automatically again."
            : stoppedMatching ? nil : "Sweep flagged this. Putting it back lets it run again."
        if standing.contains(.tampered) {
            return .chooseFolder("Sweep's record of this item was changed outside Sweep, so it will not be put back where the record says. Choose a folder to put it in. It will not be able to run there."
                + (partner == nil ? "" : " Its other half stays in quarantine."))
        }
        if standing.contains(.unverified) {
            let places = pair.map(\.originalPath).joined(separator: " and ")
            let question = "Sweep cannot confirm its record of this item. It would be put back at \(places)."
            return .ask([question, warning].compactMap { $0 }.joined(separator: " "), confirmed: true)
        }
        return warning.map { .ask($0, confirmed: false) } ?? .now
    }
}

extension ProtectionVerdict {
    /// A clean headline must not sit over entries the user has yet to judge. They are not
    /// threats, so the result is not turned into a warning either.
    public func noting(review report: MalwareReport) -> ProtectionVerdict {
        let count = report.review?.count ?? 0
        guard count > 0, headline.hasPrefix("No known threats") else { return self }
        return ProtectionVerdict(level: .partial, headline: "\(count) item(s) worth a look",
                                 weaknesses: weaknesses, unchecked: unchecked)
    }
}

extension ProtectionVerdict {
    /// A standing limit, said beside the results. It does not change the verdict.
    public static let profilesLimit = "Sweep cannot list configuration profiles installed for the whole Mac, because that needs an administrator."
}
