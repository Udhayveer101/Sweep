import Foundation

/// What the screen says and does about the user's own trust rules.
public enum TrustControls {
    /// The rules a check may use: none while the settings still await confirmation.
    public static func active(_ rules: [TrustRule]?, needsReview: Bool) -> [TrustRule] {
        needsReview ? [] : rules ?? []
    }

    /// The list with `rule` in it once.
    public static func adding(_ rule: TrustRule, to rules: [TrustRule]?) -> [TrustRule] {
        let rules = rules ?? []
        let same = rules.contains {
            $0.path == rule.path && $0.teamID == rule.teamID && $0.signingID == rule.signingID
                && $0.cdhash == rule.cdhash && $0.digest == rule.digest
        }
        return same ? rules : rules + [rule]
    }

    /// Only a threat's row: nothing else consults trust, so a rule would do nothing for it.
    public static func offers(for finding: Finding, needsReview: Bool) -> Bool {
        finding.threat.isThreat && !needsReview
    }

    public struct Question: Sendable, Identifiable {
        public let rule: TrustRule
        public let title: String
        public let message: String
        public var id: String { rule.id }
    }

    public static func question(for rule: TrustRule) -> Question {
        let title: String
        let scope: String
        if rule.path == nil {
            title = "Trust this developer's \(rule.name)?"
            scope = "Sweep will stop listing this program from developer team \(rule.teamID ?? "")"
                + " wherever it is on this Mac. It does not cover their other programs."
        } else {
            title = "Trust \(rule.name)?"
            scope = rule.teamID != nil
                ? "Sweep will stop listing it while it is in this place and signed by the same developer, newer versions included."
                : "Sweep will stop listing this exact version in this place. If it changes, it is listed again."
        }
        return Question(rule: rule, title: title, message: scope
            + " Known malware, Apple's own rules and withdrawn or broken signatures are still reported."
            + " Nothing on this Mac changes: if it runs now or at startup, it still does. You can remove this in Settings.")
    }

    /// Where a rule applies, for the list in Settings.
    public static func scope(of rule: TrustRule) -> String {
        rule.path ?? "Developer team \(rule.teamID ?? ""), anywhere on this Mac"
    }
}
