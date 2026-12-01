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

    /// Copilot's addresses, from https://api.github.com/meta. Its names answer with a different address
    /// on almost every query, so resolving them is not enough. GitHub's shared networks (140.82.112.0/20
    /// and the like) are left out: blocking them would cut off github.com itself. Only the front ends
    /// the Copilot names resolve to are listed from there.
    public static let copilotCIDRs: [String] = [
        "20.207.73.89/32", "4.187.247.160/28", "4.186.157.192/28", "135.235.149.144/28", "20.85.130.105/32", "20.27.177.121/32",
        "20.27.163.208/28", "20.200.245.249/32", "20.87.245.9/32", "20.205.243.169/32", "20.247.166.64/28", "20.6.7.16/28",
        "57.155.223.240/28", "20.233.83.153/32", "4.237.22.41/32", "4.196.32.112/28", "4.195.217.80/28", "4.228.31.153/32",
        "4.172.7.153/32", "4.249.131.160/32", "48.202.248.32/32", "40.121.125.208/28", "40.121.125.32/28", "40.121.125.192/28",
        "40.121.125.176/28", "40.121.125.144/28", "40.121.125.160/28", "40.121.125.128/28", "48.204.201.0/32", "20.199.39.224/32",
        "20.217.135.9/32", "52.140.63.241/32", "52.175.140.176/32", "4.208.26.201/32", "4.207.215.240/28", "4.209.112.0/28",
        "4.209.111.112/28", "74.158.248.0/28", "4.225.11.192/32", "172.130.201.80/28", "4.225.187.240/28", "172.130.153.16/28",
        "172.130.45.112/28", "4.225.189.240/28", "172.130.18.192/28", "172.130.99.48/28", "20.250.119.64/32", "74.161.79.192/28",
        "4.163.8.144/28", "20.208.89.80/28", "20.26.156.217/32", "20.26.58.32/28", "20.26.68.64/28", "4.159.108.160/28",
        "4.234.31.32/28", "4.159.197.192/28", "4.234.31.128/28", "4.158.254.48/28", "4.234.47.112/28", "20.254.76.112/28",
        "138.91.182.224/32", "20.29.134.26/32", "4.149.173.80/28", "172.194.155.208/28", "48.200.82.112/28", "48.202.10.80/28",
        "172.194.218.192/28", "172.139.64.112/28", "48.202.91.176/28", "57.166.80.144/28", "20.64.190.224/28", "172.182.252.128/32",
        "4.236.95.112/28", "20.169.109.160/28", "20.172.24.160/28", "13.107.5.93/32", "140.82.112.21/32", "140.82.112.22/32",
        "140.82.113.21/32", "140.82.113.22/32", "140.82.114.21/32", "140.82.114.22/32", "140.82.121.21/32", "140.82.121.22/32",
        "13.107.13.93/32"
    ]

    public static let services: [AIService] = [
        AIService(
            key: "Claude",
            title: "Claude (Desktop / CLI)",
            hosts: ["api.anthropic.com", "claude.ai", "cdn.anthropic.com", "statsig.anthropic.com", "console.anthropic.com",
                    "claude.com", "platform.claude.com", "code.claude.com", "sso.claude.com", "downloads.claude.ai",
                    "mcp-proxy.anthropic.com", "assets-proxy.anthropic.com", "s-cdn.anthropic.com", "a-cdn.anthropic.com",
                    "bridge.claudeusercontent.com"],
            cidrs: ["160.79.104.0/23", "2607:6bc0::/48"],
            usesCloudflare: true
        ),
        AIService(
            key: "Cursor",
            title: "Cursor IDE & Agent",
            hosts: ["cursor.com", "cursor.sh", "api2.cursor.sh", "repo42.cursor.sh", "auth.cursor.sh", "telemetry.cursor.sh",
                    // Served from AWS, outside the Cloudflare ranges: every name has to be listed.
                    "api3.cursor.sh", "api4.cursor.sh", "api5.cursor.sh",
                    "agent.api5.cursor.sh", "agent.global.api5.cursor.sh", "agent.us.api5.cursor.sh",
                    "agentn.api5.cursor.sh", "agentn.global.api5.cursor.sh", "agentn.us.api5.cursor.sh",
                    "us-asia.gcpp.cursor.sh", "us-eu.gcpp.cursor.sh", "us-only.gcpp.cursor.sh",
                    "authenticate.cursor.sh", "authenticator.cursor.sh", "authentication.cursor.sh",
                    "prod.authentication.cursor.sh", "marketplace.cursorapi.com"],
            cidrs: [],
            usesCloudflare: true
        ),
        AIService(
            key: "ChatGPT",
            title: "ChatGPT & Codex",
            hosts: ["api.openai.com", "chatgpt.com", "chat.openai.com", "auth.openai.com", "platform.openai.com", "cdn.oaistatic.com", "ab.chatgpt.com",
                    "persistent.oaistatic.com", "updates.oaistatic.com", "auth-cdn.oaistatic.com",
                    "ws.chatgpt.com", "realtime.chatgpt.com", "codex-cloud-backend.chatgpt.com",
                    "codex-portals.api.openai.com", "web-sandbox.oaiusercontent.com", "files.oaiusercontent.com",
                    // Outside the Cloudflare ranges
                    "cdn.openai.com", "learn.chatgpt.com", "developers.openai.com"],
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
            hosts: ["api.githubcopilot.com", "copilot-proxy.githubusercontent.com", "default.exp-tas.com",
                    "api.individual.githubcopilot.com", "api.business.githubcopilot.com", "api.enterprise.githubcopilot.com",
                    "proxy.individual.githubcopilot.com", "proxy.business.githubcopilot.com", "proxy.enterprise.githubcopilot.com",
                    "telemetry.individual.githubcopilot.com", "copilot-telemetry.githubusercontent.com"],
            cidrs: copilotCIDRs,
            usesCloudflare: false
        ),
        AIService(
            key: "VSCode",
            title: "Visual Studio Code",
            hosts: ["marketplace.visualstudio.com", "update.code.visualstudio.com", "code.visualstudio.com",
                    "vscode.dev", "main.vscode-cdn.net", "default.exp-tas.com",
                    // AI built into the editor
                    "api.githubcopilot.com", "api.individual.githubcopilot.com", "api.business.githubcopilot.com",
                    "proxy.individual.githubcopilot.com", "proxy.business.githubcopilot.com", "copilot-proxy.githubusercontent.com"],
            cidrs: copilotCIDRs,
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

    /// Resolves several names at once and gives up on the slow ones after `timeout`.
    /// getaddrinfo has no timeout of its own: with DNS unreachable (typically right after the
    /// tunnel dropped) one name can hang for half a minute, and the names used to be looked up
    /// one after another while the firewall queue and the caller waited.
    public static func resolve(hosts names: [String], timeout: TimeInterval = 5) -> Set<String> {
        guard !names.isEmpty else { return [] }
        let box = ResolveBox()
        let group = DispatchGroup()
        // Addresses need no lookup. Every name gets a thread of its own: a dispatch queue runs only
        // about as many blocked lookups as there are cores, and hung ones would starve the rest.
        box.add(names.filter(isNumericIP))
        for host in names where !isNumericIP(host) {
            group.enter()
            let thread = Thread {
                box.add(resolve(host: host))
                group.leave()
            }
            thread.stackSize = 512 * 1024
            thread.start()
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
