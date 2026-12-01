import Foundation

/// Decides when a lost tunnel counts as a drop. VPN clients often rewrite their routes and bring them
/// back within a second or two; the firewall blocks direct traffic all that time, so freezing apps
/// for such a blink protects nothing and only disturbs them.
public struct TunnelWatch: Sendable {
    public enum Event: Sendable, Equatable { case none, dropped, restored }
    public static let grace: TimeInterval = 4

    private var wasUp = false
    private var downSince: TimeInterval?

    public init() {}

    /// Forget the past: a tunnel seen before the guard was switched on must not count as a drop now.
    public mutating func reset() { self = TunnelWatch() }

    /// - `now`: monotonic seconds.
    public mutating func update(isVPN: Bool, live: Bool, breached: Bool, now: TimeInterval) -> Event {
        if isVPN {
            wasUp = true
            downSince = nil
            return breached ? .restored : .none
        }
        guard live, wasUp, !breached else {
            wasUp = false
            downSince = nil
            return .none
        }
        guard let since = downSince else {
            downSince = now
            return .none
        }
        guard now - since >= Self.grace else { return .none }
        wasUp = false
        downSince = nil
        return .dropped
    }
}
