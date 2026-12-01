import Foundation
import Darwin

public enum TunnelMode: String, Codable, Sendable {
    case tun = "TUN"
    case systemProxy = "System Proxy"
    case none = "None"
}

public struct RouteStatus: Codable, Sendable {
    public let targetHost: String
    public let interface: String
    public let isVPN: Bool
    public let tunnelMode: TunnelMode
    public let gateway: String?
    public let timestamp: Date

    public init(targetHost: String, interface: String, isVPN: Bool, tunnelMode: TunnelMode = .tun, gateway: String?, timestamp: Date = Date()) {
        self.targetHost = targetHost
        self.interface = interface
        self.isVPN = isVPN
        self.tunnelMode = tunnelMode
        self.gateway = gateway
        self.timestamp = timestamp
    }
}

public struct GeoIPInfo: Codable, Sendable {
    public let ip: String
    public let countryCode: String?
    public let countryName: String?
    public let flagEmoji: String

    public init(ip: String, countryCode: String?, countryName: String?, flagEmoji: String) {
        self.ip = ip
        self.countryCode = countryCode
        self.countryName = countryName
        self.flagEmoji = flagEmoji
    }
}

public final class NetworkGuard: @unchecked Sendable {
    public static let shared = NetworkGuard()

    /// Route lookups use a literal address (Anthropic's range) so that polling never triggers DNS.
    public static let routeProbeAddress = "160.79.104.10"

    public init() {}

    private func run(_ path: String, _ args: [String]) -> String? {
        Shell.run(path, args)?.out
    }

    public static func isTunnelInterface(_ name: String) -> Bool {
        let lower = name.lowercased()
        return lower.hasPrefix("utun") || lower.hasPrefix("tun") || lower.hasPrefix("ppp") || lower.hasPrefix("ipsec")
    }

    /// Asks the routing table which interface traffic to the target would leave through.
    public func checkRoute(target: String = NetworkGuard.routeProbeAddress) -> RouteStatus {
        guard let output = run("/sbin/route", ["-n", "get", target]) else {
            return RouteStatus(targetHost: target, interface: "unknown", isVPN: false, tunnelMode: .none, gateway: nil)
        }

        var iface = "unknown"
        var gw: String?
        for line in output.components(separatedBy: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("interface:") {
                iface = String(trimmed.dropFirst("interface:".count)).trimmingCharacters(in: .whitespaces)
            } else if trimmed.hasPrefix("gateway:") {
                gw = String(trimmed.dropFirst("gateway:".count)).trimmingCharacters(in: .whitespaces)
            }
        }

        let hasTun = Self.isTunnelInterface(iface)
        var mode: TunnelMode = hasTun ? .tun : .none
        if !hasTun, checkSystemProxyActive() { mode = .systemProxy }

        return RouteStatus(targetHost: target, interface: iface, isVPN: hasTun, tunnelMode: mode, gateway: gw)
    }

    /// True when a system-wide HTTP/HTTPS/SOCKS proxy or a PAC file is configured.
    public func checkSystemProxyActive() -> Bool {
        guard let output = run("/usr/sbin/scutil", ["--proxy"]) else { return false }
        return ["HTTPEnable : 1", "HTTPSEnable : 1", "SOCKSEnable : 1", "ProxyAutoConfigEnable : 1"].contains { output.contains($0) }
    }

    // MARK: Leak probe

    /// Physical (non-tunnel) interfaces that are up and have a routable IPv4 address.
    public func physicalInterfaces() -> [String] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(head) }

        var names: [String] = []
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let current = ptr {
            defer { ptr = current.pointee.ifa_next }
            let flags = Int32(current.pointee.ifa_flags)
            guard flags & IFF_UP != 0, flags & IFF_RUNNING != 0, flags & IFF_LOOPBACK == 0,
                  let addr = current.pointee.ifa_addr, addr.pointee.sa_family == sa_family_t(AF_INET) else { continue }
            let name = String(cString: current.pointee.ifa_name)
            guard name.hasPrefix("en") || name.hasPrefix("bridge") else { continue }
            let v4 = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
            if v4 >> 16 == 0xA9FE { continue } // 169.254/16 self-assigned
            if !names.contains(name) { names.append(name) }
        }
        return names
    }

    public enum ProbeResult: Sendable {
        /// The handshake completed: traffic can leave outside the tunnel.
        case connected
        /// The connection was refused or reset.
        case blocked
        /// The probe proves nothing: it could not be carried out (no socket, interface gone…) or
        /// nobody answered in time. The firewall refuses at once, so silence means the packet was
        /// not stopped by it and simply got lost further on.
        case unavailable
    }

    /// Tries a TCP handshake to `ip` forced out through `interface`, bypassing the routing table.
    public func probeDirect(ip: String, port: UInt16 = 443, interface: String, timeout: TimeInterval = 1.5) -> ProbeResult {
        var index = if_nametoindex(interface)
        guard index != 0 else { return .unavailable }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return .unavailable }
        defer { close(fd) }

        guard setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &index, socklen_t(MemoryLayout<UInt32>.size)) == 0 else { return .unavailable }
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK)

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        guard inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else { return .unavailable }

        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        if rc == 0 { return .connected }
        guard errno == EINPROGRESS else { return .blocked }

        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        guard poll(&pfd, 1, Int32(timeout * 1000)) > 0 else { return .unavailable }
        var soError: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &len) == 0 else { return .unavailable }
        return soError == 0 ? .connected : .blocked
    }

    public func canConnectDirectly(ip: String, port: UInt16 = 443, interface: String, timeout: TimeInterval = 1.5) -> Bool {
        probeDirect(ip: ip, port: port, interface: interface, timeout: timeout) == .connected
    }

    /// End-to-end check that AI traffic cannot leave through a physical interface.
    /// `leaking`: a direct connection succeeded. `blocked`: it was refused. `untested`: the probe could not run.
    public func leakProbe(probeIP: String) -> (leaking: [String], blocked: [String], untested: [String]) {
        var result: (leaking: [String], blocked: [String], untested: [String]) = ([], [], [])
        for name in physicalInterfaces() {
            switch probeDirect(ip: probeIP, interface: name) {
            case .connected: result.leaking.append(name)
            case .blocked: result.blocked.append(name)
            case .unavailable: result.untested.append(name)
            }
        }
        return result
    }

    // MARK: Reachability

    /// HTTP status of a request sent the ordinary way (through the tunnel), or nil without an answer.
    /// Any status proves that the service can be reached.
    public func httpStatus(_ url: String) -> Int? {
        guard let r = run("/usr/bin/curl", ["-q", "-s", "-m", "8", "--noproxy", "*", "-o", "/dev/null", "-w", "%{http_code}", url]),
              let code = Int(r), code > 0 else { return nil }
        return code
    }

    // MARK: VPN endpoint discovery

    /// Public host routes pinned to a physical interface. VPN clients install exactly such a route
    /// for their server so the tunnel's own packets do not loop back into the tunnel.
    public func vpnEndpointHostRoutes() -> Set<String> {
        guard let output = run("/usr/sbin/netstat", ["-rn", "-f", "inet"]) else { return [] }
        var out = Set<String>()
        for line in output.components(separatedBy: "\n") {
            let cols = line.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
            guard cols.count >= 4 else { continue }
            let dest = cols[0], flags = cols[2], netif = cols[3]
            guard flags.contains("H"), flags.contains("G"), flags.contains("S"), !flags.contains("W"),
                  !Self.isTunnelInterface(netif), !netif.hasPrefix("lo") else { continue }
            let octets = dest.split(separator: ".").compactMap { UInt8($0) }
            guard octets.count == 4, dest.split(separator: ".").count == 4 else { continue }
            if Self.isPrivateIPv4(octets) { continue }
            out.insert(dest)
        }
        return out
    }

    static func isPrivateIPv4(_ o: [UInt8]) -> Bool {
        if o[0] == 10 || o[0] == 127 || o[0] == 0 || o[0] >= 224 { return true }
        if o[0] == 172 && (16...31).contains(o[1]) { return true }
        if o[0] == 192 && o[1] == 168 { return true }
        if o[0] == 169 && o[1] == 254 { return true }
        if o[0] == 100 && (64...127).contains(o[1]) { return true }
        if o[0] == 198 && (18...19).contains(o[1]) { return true }
        return false
    }

    // MARK: Public IP

    /// Fetches the current external IP and country.
    public func fetchPublicIP() async -> GeoIPInfo? {
        guard let url = URL(string: "https://ipapi.co/json/") else { return nil }
        var request = URLRequest(url: url)
        request.timeoutInterval = 3.5
        request.cachePolicy = .reloadIgnoringLocalCacheData
        request.setValue("curl/8.4.0", forHTTPHeaderField: "User-Agent")

        do {
            let (data, response) = try await URLSession.shared.data(for: request)
            if let http = response as? HTTPURLResponse, http.statusCode == 200,
               let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let ip = json["ip"] as? String {
                let code = json["country_code"] as? String
                return GeoIPInfo(ip: ip, countryCode: code, countryName: json["country_name"] as? String, flagEmoji: Self.flagEmoji(for: code ?? ""))
            }
        } catch {}
        return await fetchSimpleIP()
    }

    private func fetchSimpleIP() async -> GeoIPInfo? {
        guard let url = URL(string: "https://api.ipify.org") else { return nil }
        var request = URLRequest(url: url)
        request.timeoutInterval = 2.5
        request.cachePolicy = .reloadIgnoringLocalCacheData
        guard let (data, _) = try? await URLSession.shared.data(for: request) else { return nil }
        let ip = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !ip.isEmpty, ip.count < 46 else { return nil }
        return GeoIPInfo(ip: ip, countryCode: nil, countryName: nil, flagEmoji: "🌐")
    }

    public static func flagEmoji(for countryCode: String) -> String {
        let scalars = countryCode.uppercased().unicodeScalars
        guard scalars.count == 2, scalars.allSatisfy({ $0.value >= 65 && $0.value <= 90 }) else { return "🌐" }
        var s = ""
        for v in scalars {
            if let flag = UnicodeScalar(127397 + v.value) { s.unicodeScalars.append(flag) }
        }
        return s
    }
}
