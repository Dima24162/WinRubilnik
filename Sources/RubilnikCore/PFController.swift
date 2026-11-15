import Foundation

/// How the anchor ended up being evaluated by the kernel.
public enum PFAttachMode: String, Codable, Sendable {
    /// Picked up by the stock `anchor "com.apple/*"` wildcard; /etc/pf.conf and the main ruleset are untouched.
    case wildcard = "com.apple/*"
    /// The wildcard was not enough, so an explicit anchor line was added to the in-kernel main ruleset
    /// (the /etc/pf.conf file itself is still untouched).
    case mainRuleset = "main ruleset"
    case none = "none"
}

public final class PFController: @unchecked Sendable {
    public static let shared = PFController()

    /// The anchor lives under `com.apple/` on purpose: the stock main ruleset contains
    /// `anchor "com.apple/*"`, which is the only thing that makes pf evaluate an anchor
    /// without editing the main ruleset. An anchor loaded at top level is never evaluated.
    public static let anchorName = "com.apple/pleaseforbes_rubilnik"
    public static let tableName = "rubilnik_ai_targets"
    public static let endpointTableName = "rubilnik_vpn_endpoints"
    public static let tokenPath = "/var/run/rubilnik.pftoken"
    /// Interfaces that count as "inside the tunnel": utun (WireGuard, OpenVPN, sing-box, Clash, IKEv2 on
    /// recent macOS), plus ipsec/ppp/tun used by the built-in IKEv2/L2TP clients and older tools.
    /// Must agree with `NetworkGuard.isTunnelInterface`.
    public static let defaultTunnelInterfaces: [String] =
        (0..<32).map { "utun\($0)" } + ["ipsec", "ppp", "tun"].flatMap { name in (0..<4).map { "\(name)\($0)" } }

    public init() {}

    // MARK: Rule generation

    /// Rules for the anchor.
    /// - `targetIPs`: AI addresses and ranges that may only be reached through a tunnel interface.
    /// - `vpnEndpoints`: the VPN server's own addresses, which must stay reachable on the physical
    ///   interface or the tunnel could never come back up.
    public func generateRules(
        targetIPs: Set<String>,
        vpnEndpoints: Set<String> = [],
        utunInterfaces: [String] = PFController.defaultTunnelInterfaces
    ) -> String {
        var lines: [String] = []
        lines.append("# Rubilnik anti-leak rules (generated)")
        lines.append(tableLine(Self.endpointTableName, vpnEndpoints))
        lines.append(tableLine(Self.tableName, targetIPs))
        lines.append("")
        // The tunnel's own outer packets.
        lines.append("pass out quick to <\(Self.endpointTableName)> no state")
        // AI traffic is allowed on tunnel interfaces only. Stateless on purpose: a pf state is
        // not bound to an interface by default, so a state created on utun could otherwise let
        // packets of the same connection out through en0 after the tunnel drops.
        lines.append("pass out quick on { \(utunInterfaces.joined(separator: ", ")) } to <\(Self.tableName)> no state")
        // Everything else towards AI addresses (any interface, any protocol, IPv4 and IPv6) is refused.
        lines.append("block return out quick to <\(Self.tableName)>")
        lines.append("")
        return lines.joined(separator: "\n")
    }

    private func tableLine(_ name: String, _ entries: Set<String>) -> String {
        if entries.isEmpty { return "table <\(name)> persist" }
        return "table <\(name)> persist { \(entries.sorted().joined(separator: ", ")) }"
    }

    // MARK: pfctl plumbing

    @discardableResult
    private func pfctl(_ args: [String]) -> (status: Int32, out: String, err: String) {
        Shell.run("/sbin/pfctl", args) ?? (-1, "", "не удалось запустить pfctl")
    }

    private func fail(_ what: String, _ result: (status: Int32, out: String, err: String)) -> NSError {
        let detail = result.err.trimmingCharacters(in: .whitespacesAndNewlines)
        return NSError(domain: "PFController", code: Int(result.status), userInfo: [
            NSLocalizedDescriptionKey: "\(what): \(detail.isEmpty ? "pfctl exit \(result.status)" : detail)"
        ])
    }

    // MARK: Loading

    /// Loads the rules into the anchor and makes sure pf is enabled.
    public func loadAnchor(rules: String) throws {
        let tempFile = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("pleaseforbes_rubilnik_\(UUID().uuidString).rules")
        try rules.write(to: tempFile, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: tempFile) }

        let load = pfctl(["-a", Self.anchorName, "-f", tempFile.path])
        guard load.status == 0 else { throw fail("Не удалось загрузить правила", load) }
        try enablePF()
    }

    /// Parse-only check of a ruleset; does not need root and changes nothing.
    public func validate(rules: String) -> (ok: Bool, detail: String) {
        let tempFile = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("pleaseforbes_rubilnik_check_\(UUID().uuidString).rules")
        do { try rules.write(to: tempFile, atomically: true, encoding: .utf8) } catch { return (false, "\(error)") }
        defer { try? FileManager.default.removeItem(at: tempFile) }
        let r = pfctl(["-n", "-a", Self.anchorName, "-f", tempFile.path])
        return (r.status == 0, r.err)
    }

    /// Enables pf with a reference token (`-E`), so we never switch off a pf somebody else relies on.
    public func enablePF() throws {
        if readToken() != nil, isPFEnabled() { return }
        let r = pfctl(["-E"])
        let text = r.out + "\n" + r.err
        if let token = Self.parseToken(text) {
            try? token.write(toFile: Self.tokenPath, atomically: true, encoding: .utf8)
        }
        guard isPFEnabled() else { throw fail("Не удалось включить pf", r) }
    }

    /// Releases our enable reference; pf stays on if any other component still holds one.
    public func releasePF() {
        guard let token = readToken() else { return }
        pfctl(["-X", token])
        try? FileManager.default.removeItem(atPath: Self.tokenPath)
    }

    private func readToken() -> String? {
        guard let t = try? String(contentsOfFile: Self.tokenPath, encoding: .utf8) else { return nil }
        let trimmed = t.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    static func parseToken(_ text: String) -> String? {
        for line in text.components(separatedBy: "\n") where line.lowercased().contains("token") {
            let digits = line.components(separatedBy: ":").last?.trimmingCharacters(in: .whitespaces) ?? ""
            if !digits.isEmpty, digits.allSatisfy({ $0.isNumber }) { return digits }
        }
        return nil
    }

    public func isPFEnabled() -> Bool {
        pfctl(["-s", "info"]).out.contains("Status: Enabled")
    }

    /// Adds addresses to the live table without reloading the ruleset.
    public func addIPsToTable(_ ips: Set<String>) {
        guard !ips.isEmpty else { return }
        pfctl(["-a", Self.anchorName, "-t", Self.tableName, "-T", "add"] + ips.sorted())
    }

    // MARK: Attachment to the main ruleset

    /// Whether the in-kernel main ruleset has a rule that makes pf descend into our anchor.
    public func mainRulesetReferencesAnchor() -> Bool {
        let rules = pfctl(["-s", "rules"]).out
        return rules.contains("anchor \"com.apple/*\"") || rules.contains("anchor \"\(Self.anchorName)\"")
    }

    /// Fallback: reload the main ruleset from the untouched /etc/pf.conf plus one explicit anchor line.
    /// Nothing is written to /etc; `restoreMainRuleset()` undoes it.
    public func attachExplicitly() throws {
        let base = (try? String(contentsOfFile: "/etc/pf.conf", encoding: .utf8)) ?? """
        scrub-anchor "com.apple/*"
        nat-anchor "com.apple/*"
        rdr-anchor "com.apple/*"
        dummynet-anchor "com.apple/*"
        anchor "com.apple/*"
        load anchor "com.apple" from "/etc/pf.anchors/com.apple"
        """
        let combined = base + "\nanchor \"\(Self.anchorName)\"\n"
        let tempFile = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("pleaseforbes_rubilnik_main_\(UUID().uuidString).conf")
        try combined.write(to: tempFile, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: tempFile) }
        let r = pfctl(["-f", tempFile.path])
        guard r.status == 0 else { throw fail("Не удалось подключить якорь к основному набору правил", r) }
    }

    /// Puts the stock main ruleset back after `attachExplicitly()`.
    public func restoreMainRuleset() {
        pfctl(["-f", "/etc/pf.conf"])
    }

    // MARK: Teardown / inspection

    /// Flushes our anchor . Apple's own rules are not touched.
    public func flushAnchor() throws {
        let r = pfctl(["-a", Self.anchorName, "-F", "all"])
        guard r.status == 0 else { throw fail("Не удалось очистить якорь", r) }
    }

    /// Rules currently loaded in our anchor. Needs root; returns [] otherwise.
    public func checkAnchorRules() -> [String] {
        pfctl(["-a", Self.anchorName, "-s", "rules"]).out
            .components(separatedBy: "\n")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }
}
