import Foundation

/// One protectable AI ecosystem: its hostnames and the static address ranges it is served from.
public struct AIService: Sendable {
    public let key: String
    public let title: String
    public let hosts: [String]
    public let cidrs: [String]
    /// True when the service is fronted by Cloudflare, so its addresses rotate inside Cloudflare's ranges.
    public let usesCloudflare: Bool
}

public struct TargetDomains {
    /// Cloudflare's published edge ranges (https://www.cloudflare.com/ips/).
    public static let cloudflareCIDRs: [String] = [
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
        "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
        "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32"
    ]

    public static let services: [AIService] = [
        AIService(
            key: "Claude",
            title: "Claude (Desktop / CLI)",
            hosts: ["api.anthropic.com", "claude.ai", "cdn.anthropic.com", "statsig.anthropic.com", "console.anthropic.com"],
            cidrs: ["160.79.104.0/23", "2607:6bc0::/48"],
            usesCloudflare: true
        ),
        AIService(
            key: "Cursor",
            title: "Cursor IDE & Agent",
            hosts: ["cursor.com", "cursor.sh", "api2.cursor.sh", "repo42.cursor.sh", "auth.cursor.sh", "telemetry.cursor.sh"],
            cidrs: [],
            usesCloudflare: true
        ),
        AIService(
            key: "ChatGPT",
            title: "ChatGPT & Codex",
            hosts: ["api.openai.com", "chatgpt.com", "chat.openai.com", "auth.openai.com", "platform.openai.com", "cdn.oaistatic.com", "ab.chatgpt.com"],
            cidrs: [],
            usesCloudflare: true
        ),
        AIService(
            key: "Gemini",
            title: "Google Gemini & Antigravity",
            hosts: [
                "generativelanguage.googleapis.com", "gemini.google.com", "aistudio.google.com",
                "alkalimakersuite-pa.clients6.google.com",
                // Antigravity IDE / agy backend and sign-in
                "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "antigravity.google",
                "oauth2.googleapis.com", "accounts.google.com"
            ],
            // Google front-end ranges. 2001:4860::/32 matters: the Antigravity backend's AAAA records live
            // there, and without it that traffic could leave over IPv6 outside the tunnel.
            cidrs: [
                "142.250.0.0/15", "172.217.0.0/16", "216.58.192.0/19", "74.125.0.0/16", "64.233.160.0/19",
                "173.194.0.0/16", "108.177.0.0/17", "209.85.128.0/17", "172.253.0.0/16",
                "2607:f8b0::/32", "2a00:1450::/32", "2404:6800::/32", "2800:3f0::/32", "2001:4860::/32", "2c0f:fb50::/32"
            ],
            usesCloudflare: false
        ),
        AIService(
            key: "Copilot",
            title: "GitHub Copilot",
            hosts: ["api.githubcopilot.com", "copilot-proxy.githubusercontent.com", "default.exp-tas.com"],
            cidrs: [],
            usesCloudflare: false
        ),
        AIService(
            key: "Other",
            title: "Другие (Perplexity, OpenRouter…)",
            hosts: ["perplexity.ai", "api.perplexity.ai", "openrouter.ai", "api.groq.com", "api.deepseek.com", "chat.deepseek.com", "api.mistral.ai", "api.elevenlabs.io"],
            cidrs: [],
            usesCloudflare: true
        )
    ]

    public static var allServiceKeys: [String] { services.map { $0.key } }
    public static let defaultEnabledServices: [String] = ["Claude", "Cursor", "ChatGPT"]

    /// Flat host list, kept for callers that want everything.
    public static var defaultHosts: [String] { services.flatMap { $0.hosts } }

    private static func selected(_ keys: Set<String>) -> [AIService] {
        services.filter { keys.contains($0.key) }
    }

    public static func hosts(for keys: Set<String>) -> [String] {
        selected(keys).flatMap { $0.hosts }
    }

    /// Static ranges for the selected services. Cloudflare ranges are added only when a selected service needs them.
    public static func staticCIDRs(for keys: Set<String>) -> Set<String> {
        let chosen = selected(keys)
        var out = Set(chosen.flatMap { $0.cidrs })
        if chosen.contains(where: { $0.usesCloudflare }) {
            out.formUnion(cloudflareCIDRs)
        }
        return out
    }

    /// Resolves one hostname to its numeric IPv4/IPv6 addresses.
    public static func resolve(host: String) -> [String] {
        var hints = addrinfo(
            ai_flags: 0,
            ai_family: AF_UNSPEC,
            ai_socktype: SOCK_STREAM,
            ai_protocol: 0,
            ai_addrlen: 0,
            ai_canonname: nil,
            ai_addr: nil,
            ai_next: nil
        )
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, "443", &hints, &res) == 0, let first = res else { return [] }
        defer { freeaddrinfo(res) }

        var out: [String] = []
        var ptr: UnsafeMutablePointer<addrinfo>? = first
        while let current = ptr {
            var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(current.pointee.ai_addr, current.pointee.ai_addrlen, &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST) == 0 {
                let bytes = buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
                var ip = String(decoding: bytes, as: UTF8.self)
                if let pct = ip.firstIndex(of: "%") { ip = String(ip[..<pct]) }
                if !ip.hasPrefix("127.") && ip != "::1" && !ip.hasPrefix("fe80") && ip != "0.0.0.0" && !ip.isEmpty {
                    out.append(ip)
                }
            }
            ptr = current.pointee.ai_next
        }
        return out
    }

    private final class ResolveBox: @unchecked Sendable {
        private let lock = NSLock()
        private var ips = Set<String>()
        func add(_ new: [String]) {
            lock.lock()
            ips.formUnion(new)
            lock.unlock()
        }
        var snapshot: Set<String> {
            lock.lock()
            defer { lock.unlock() }
            return ips
        }
    }

    private static let resolverQueue = DispatchQueue(label: "com.pleaseforbes.rubilnik.resolver", attributes: .concurrent)

    /// Resolves several names at once and gives up on the slow ones after `timeout`.
    /// getaddrinfo has no timeout of its own: with DNS unreachable (typically right after the
    /// tunnel dropped) one name can hang for half a minute, and the names used to be looked up
    /// one after another while the firewall queue and the caller waited.
    public static func resolve(hosts names: [String], timeout: TimeInterval = 5) -> Set<String> {
        guard !names.isEmpty else { return [] }
        let box = ResolveBox()
        let group = DispatchGroup()
        for host in names {
            group.enter()
            resolverQueue.async {
                box.add(resolve(host: host))
                group.leave()
            }
        }
        _ = group.wait(timeout: .now() + timeout)
        return box.snapshot
    }

    // MARK: VPN endpoint parsing

    /// True for a literal IPv4 or IPv6 address (no ranges, no names).
    public static func isNumericIP(_ text: String) -> Bool {
        var v4 = in_addr()
        var v6 = in6_addr()
        return inet_pton(AF_INET, text, &v4) == 1 || inet_pton(AF_INET6, text, &v6) == 1
    }

    /// True for a literal address or a syntactically plain DNS name. Anything else must never
    /// reach the pf ruleset: the value is written into a rules file that root loads.
    public static func isAcceptableHost(_ text: String) -> Bool {
        if isNumericIP(text) { return true }
        guard text.utf8.count <= 253, text.contains(".") else { return false }
        let labels = text.split(separator: ".", omittingEmptySubsequences: false)
        return labels.allSatisfy { label in
            !label.isEmpty && label.utf8.count <= 63 && !label.hasPrefix("-") && !label.hasSuffix("-")
                && label.unicodeScalars.allSatisfy { $0.isASCII && (CharacterSet.alphanumerics.contains($0) || $0 == "-") }
        }
    }

    /// Pulls "host" out of "[scheme://][userinfo@]host[:port][/path][?query][#fragment]".
    private static func hostCandidate(_ input: String) -> String? {
        var str = input.trimmingCharacters(in: .whitespacesAndNewlines)
        let hasScheme = str.contains("://")
        if let scheme = str.range(of: "://") { str = String(str[scheme.upperBound...]) }
        if !hasScheme && str.contains("/") { return nil }
        for separator in ["#", "?", "/"] {
            if let index = str.firstIndex(of: Character(separator)) { str = String(str[..<index]) }
        }
        if let at = str.range(of: "@", options: .backwards) { str = String(str[at.upperBound...]) }
        if str.hasPrefix("[") {
            guard let close = str.firstIndex(of: "]") else { return nil }
            str = String(str[str.index(after: str.startIndex)..<close])
        } else if let colon = str.lastIndex(of: ":"), !str[..<colon].contains(":") {
            str = String(str[..<colon])
        }
        str = str.lowercased()
        guard str != "0.0.0.0" && str != "::" && str != "any" else { return nil }
        return isAcceptableHost(str) ? str : nil
    }

    private static func decodeBase64(_ text: String) -> String? {
        var body = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while body.utf8.count % 4 != 0 { body.append("=") }
        guard let data = Data(base64Encoded: body), let decoded = String(data: data, encoding: .utf8) else { return nil }
        return decoded
    }

    /// Extracts the server host from a VLESS / Trojan / Shadowsocks / VMess link, a URL or a bare host[:port].
    /// Returns nil when no plain host name or literal address can be found.
    public static func parseEndpointHost(from input: String) -> String? {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.utf8.count <= 4096, !trimmed.contains("\n") else { return nil }
        if let host = hostCandidate(trimmed) { return host }

        // Links whose whole body is base64: legacy ss://BASE64(method:pass@host:port) and vmess://BASE64(json).
        guard let scheme = trimmed.range(of: "://") else { return nil }
        var body = String(trimmed[scheme.upperBound...])
        for separator in ["#", "?"] {
            if let index = body.firstIndex(of: Character(separator)) { body = String(body[..<index]) }
        }
        guard let decoded = decodeBase64(body) else { return nil }
        if let json = try? JSONSerialization.jsonObject(with: Data(decoded.utf8)) as? [String: Any],
           let address = (json["add"] as? String)?.lowercased() {
            return isAcceptableHost(address) ? address : nil
        }
        return hostCandidate(decoded)
    }

    /// True when `host` is one of the protected AI names (or a subdomain of one). Such a host
    /// must never be allow-listed as a "VPN server": that would open the very hole the guard closes.
    public static func isProtectedAIHost(_ host: String) -> Bool {
        let lower = host.lowercased()
        return defaultHosts.contains { lower == $0 || lower.hasSuffix("." + $0) }
    }

    /// Resolves an endpoint input to its host and the literal addresses behind it.
    /// Only literal addresses are returned; an unresolvable name yields an empty set.
    public static func resolveEndpointIPs(input: String) -> (host: String, ips: Set<String>) {
        guard let host = parseEndpointHost(from: input) else { return ("", []) }
        if isNumericIP(host) { return (host, [host]) }
        return (host, resolve(hosts: [host]).filter(isNumericIP))
    }

    /// Only the addresses obtained from DNS for the selected services (no static ranges).
    public static func resolveHostIPs(services keys: Set<String>) -> Set<String> {
        resolve(hosts: hosts(for: keys))
    }

    /// The address the leak probe should aim at, out of already resolved ones: IPv4 and not a
    /// fake-IP (198.18.0.0/15) handed out by a VPN client's DNS.
    public static func probeIPv4(among ips: Set<String>, services keys: Set<String>) -> String? {
        ips.sorted().first { !$0.contains(":") && !$0.hasPrefix("198.18.") && !$0.hasPrefix("198.19.") }
            ?? (keys.contains("Claude") ? "160.79.104.10" : nil)
    }

    /// Static ranges plus freshly resolved addresses for the selected services.
    public static func resolveAllIPs(services keys: Set<String> = Set(allServiceKeys)) -> Set<String> {
        staticCIDRs(for: keys).union(resolveHostIPs(services: keys))
    }

    /// A concrete IPv4 address that the firewall must be blocking, used by the leak probe.
    public static func probeIPv4(services keys: Set<String>) -> String? {
        probeIPv4(among: resolveHostIPs(services: keys), services: keys)
    }
}
