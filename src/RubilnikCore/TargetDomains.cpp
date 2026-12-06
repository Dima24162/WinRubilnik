#include "TargetDomains.hpp"
#include "Json.hpp"
#include "StringUtil.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <thread>

namespace rubilnik {

namespace {

void ensureWinsock() {
    static std::once_flag once;
    std::call_once(once, []() {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
    });
}

std::optional<std::string> hostCandidate(const std::string& input) {
    std::string str = trim(input);
    bool hasScheme = str.find("://") != std::string::npos;
    if (auto pos = str.find("://"); pos != std::string::npos) {
        str = str.substr(pos + 3);
    }
    if (!hasScheme && str.find('/') != std::string::npos) return std::nullopt;
    for (char sep : {'#', '?', '/'}) {
        if (auto pos = str.find(sep); pos != std::string::npos) {
            str = str.substr(0, pos);
        }
    }
    if (auto at = str.rfind('@'); at != std::string::npos) {
        str = str.substr(at + 1);
    }
    if (!str.empty() && str.front() == '[') {
        auto close = str.find(']');
        if (close == std::string::npos) return std::nullopt;
        str = str.substr(1, close - 1);
    } else if (auto colon = str.rfind(':'); colon != std::string::npos) {
        if (str.substr(0, colon).find(':') == std::string::npos) {
            str = str.substr(0, colon);
        }
    }
    str = toLower(str);
    if (str == "0.0.0.0" || str == "::" || str == "any") return std::nullopt;
    if (!TargetDomains::isAcceptableHost(str)) return std::nullopt;
    return str;
}

}  // namespace

const std::vector<std::string>& TargetDomains::cloudflareCIDRs() {
    static const std::vector<std::string> kList = {
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
        "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
        "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32"
    };
    return kList;
}

const std::vector<std::string>& TargetDomains::copilotCIDRs() {
    static const std::vector<std::string> kList = {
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
    };
    return kList;
}

const std::vector<AIService>& TargetDomains::services() {
    static const std::vector<AIService> kServices = {
        AIService{
            "Claude",
            "Claude (Desktop / CLI)",
            {"api.anthropic.com", "claude.ai", "cdn.anthropic.com", "statsig.anthropic.com", "console.anthropic.com",
             "claude.com", "platform.claude.com", "code.claude.com", "sso.claude.com", "downloads.claude.ai",
             "mcp-proxy.anthropic.com", "assets-proxy.anthropic.com", "s-cdn.anthropic.com", "a-cdn.anthropic.com",
             "bridge.claudeusercontent.com"},
            {"160.79.104.0/23", "2607:6bc0::/48"},
            true
        },
        AIService{
            "Cursor",
            "Cursor IDE & Agent",
            {"cursor.com", "cursor.sh", "api2.cursor.sh", "repo42.cursor.sh", "auth.cursor.sh", "telemetry.cursor.sh",
             "api3.cursor.sh", "api4.cursor.sh", "api5.cursor.sh",
             "agent.api5.cursor.sh", "agent.global.api5.cursor.sh", "agent.us.api5.cursor.sh",
             "agentn.api5.cursor.sh", "agentn.global.api5.cursor.sh", "agentn.us.api5.cursor.sh",
             "us-asia.gcpp.cursor.sh", "us-eu.gcpp.cursor.sh", "us-only.gcpp.cursor.sh",
             "authenticate.cursor.sh", "authenticator.cursor.sh", "authentication.cursor.sh",
             "prod.authentication.cursor.sh", "marketplace.cursorapi.com"},
            {},
            true
        },
        AIService{
            "ChatGPT",
            "ChatGPT & Codex",
            {"api.openai.com", "chatgpt.com", "chat.openai.com", "auth.openai.com", "platform.openai.com", "cdn.oaistatic.com", "ab.chatgpt.com",
             "persistent.oaistatic.com", "updates.oaistatic.com", "auth-cdn.oaistatic.com",
             "ws.chatgpt.com", "realtime.chatgpt.com", "codex-cloud-backend.chatgpt.com",
             "codex-portals.api.openai.com", "web-sandbox.oaiusercontent.com", "files.oaiusercontent.com",
             "cdn.openai.com", "learn.chatgpt.com", "developers.openai.com"},
            {},
            true
        },
        AIService{
            "Gemini",
            "Google Gemini & Antigravity",
            {"generativelanguage.googleapis.com", "gemini.google.com", "aistudio.google.com",
             "alkalimakersuite-pa.clients6.google.com",
             "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "antigravity.google",
             "oauth2.googleapis.com", "accounts.google.com"},
            {"142.250.0.0/15", "172.217.0.0/16", "216.58.192.0/19", "74.125.0.0/16", "64.233.160.0/19",
             "173.194.0.0/16", "108.177.0.0/17", "209.85.128.0/17", "172.253.0.0/16",
             "2607:f8b0::/32", "2a00:1450::/32", "2404:6800::/32", "2800:3f0::/32", "2001:4860::/32", "2c0f:fb50::/32"},
            false
        },
        AIService{
            "Copilot",
            "GitHub Copilot",
            {"api.githubcopilot.com", "copilot-proxy.githubusercontent.com", "default.exp-tas.com",
             "api.individual.githubcopilot.com", "api.business.githubcopilot.com", "api.enterprise.githubcopilot.com",
             "proxy.individual.githubcopilot.com", "proxy.business.githubcopilot.com", "proxy.enterprise.githubcopilot.com",
             "telemetry.individual.githubcopilot.com", "copilot-telemetry.githubusercontent.com"},
            copilotCIDRs(),
            false
        },
        AIService{
            "VSCode",
            "Visual Studio Code",
            {"marketplace.visualstudio.com", "update.code.visualstudio.com", "code.visualstudio.com",
             "vscode.dev", "main.vscode-cdn.net", "default.exp-tas.com",
             "api.githubcopilot.com", "api.individual.githubcopilot.com", "api.business.githubcopilot.com",
             "proxy.individual.githubcopilot.com", "proxy.business.githubcopilot.com", "copilot-proxy.githubusercontent.com"},
            copilotCIDRs(),
            false
        },
        AIService{
            "Other",
            "Другие (Perplexity, OpenRouter…)",
            {"perplexity.ai", "api.perplexity.ai", "openrouter.ai", "api.groq.com", "api.deepseek.com", "chat.deepseek.com", "api.mistral.ai", "api.elevenlabs.io"},
            {},
            true
        }
    };
    return kServices;
}

const std::vector<std::string>& TargetDomains::allServiceKeys() {
    static const std::vector<std::string> kKeys = []() {
        std::vector<std::string> out;
        for (const auto& s : services()) out.push_back(s.key);
        return out;
    }();
    return kKeys;
}

const std::vector<std::string>& TargetDomains::defaultEnabledServices() {
    static const std::vector<std::string> kDefaults = {"Claude", "Cursor", "ChatGPT"};
    return kDefaults;
}

std::vector<std::string> TargetDomains::defaultHosts() {
    std::vector<std::string> out;
    for (const auto& s : services()) {
        out.insert(out.end(), s.hosts.begin(), s.hosts.end());
    }
    return out;
}

std::vector<std::string> TargetDomains::hostsFor(const std::set<std::string>& keys) {
    std::vector<std::string> out;
    for (const auto& s : services()) {
        if (keys.count(s.key)) {
            out.insert(out.end(), s.hosts.begin(), s.hosts.end());
        }
    }
    return out;
}

std::set<std::string> TargetDomains::staticCIDRs(const std::set<std::string>& keys) {
    std::set<std::string> out;
    bool needCF = false;
    for (const auto& s : services()) {
        if (!keys.count(s.key)) continue;
        out.insert(s.cidrs.begin(), s.cidrs.end());
        if (s.usesCloudflare) needCF = true;
    }
    if (needCF) {
        const auto& cf = cloudflareCIDRs();
        out.insert(cf.begin(), cf.end());
    }
    return out;
}

std::vector<std::string> TargetDomains::resolveHost(const std::string& host) {
    ensureWinsock();
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), "443", &hints, &res) != 0 || !res) return {};

    std::vector<std::string> out;
    for (addrinfo* cur = res; cur != nullptr; cur = cur->ai_next) {
        char buf[NI_MAXHOST] = {};
        if (getnameinfo(cur->ai_addr, static_cast<socklen_t>(cur->ai_addrlen), buf, sizeof(buf), nullptr, 0, NI_NUMERICHOST) == 0) {
            std::string ip(buf);
            if (auto pct = ip.find('%'); pct != std::string::npos) {
                ip = ip.substr(0, pct);
            }
            if (!startsWith(ip, "127.") && ip != "::1" && !startsWith(ip, "fe80") && ip != "0.0.0.0" && !ip.empty()) {
                out.push_back(std::move(ip));
            }
        }
    }
    freeaddrinfo(res);
    return out;
}

std::set<std::string> TargetDomains::resolveHosts(const std::vector<std::string>& names, double timeoutSeconds) {
    if (names.empty()) return {};

    struct SharedState {
        std::mutex mtx;
        std::condition_variable cv;
        std::set<std::string> ips;
        size_t remaining = 0;
    };
    auto shared = std::make_shared<SharedState>();
    std::vector<std::string> toLookup;
    for (const auto& name : names) {
        if (isNumericIP(name)) {
            shared->ips.insert(name);
        } else {
            toLookup.push_back(name);
        }
    }
    if (toLookup.empty()) return shared->ips;

    shared->remaining = toLookup.size();
    for (const auto& host : toLookup) {
        std::thread([shared, host]() {
            auto resolved = resolveHost(host);
            std::lock_guard<std::mutex> lock(shared->mtx);
            shared->ips.insert(resolved.begin(), resolved.end());
            if (--shared->remaining == 0) {
                shared->cv.notify_all();
            }
        }).detach();
    }

    auto deadline = std::chrono::steady_clock::now() + std::chrono::duration<double>(timeoutSeconds);
    std::unique_lock<std::mutex> lock(shared->mtx);
    shared->cv.wait_until(lock, deadline, [&]() { return shared->remaining == 0; });
    return shared->ips;
}

bool TargetDomains::isNumericIP(const std::string& text) {
    ensureWinsock();
    in_addr v4{};
    in6_addr v6{};
    return inet_pton(AF_INET, text.c_str(), &v4) == 1 || inet_pton(AF_INET6, text.c_str(), &v6) == 1;
}

bool TargetDomains::isAcceptableHost(const std::string& text) {
    if (isNumericIP(text)) return true;
    if (text.size() > 253 || text.find('.') == std::string::npos) return false;
    auto labels = split(text, '.', false);
    for (const auto& label : labels) {
        if (label.empty() || label.size() > 63) return false;
        if (label.front() == '-' || label.back() == '-') return false;
        for (unsigned char c : label) {
            if (!(std::isalnum(c) || c == '-')) return false;
        }
    }
    return true;
}

std::optional<std::string> TargetDomains::parseEndpointHost(const std::string& input) {
    std::string trimmed = trim(input);
    if (trimmed.empty() || trimmed.size() > 4096 || trimmed.find('\n') != std::string::npos || trimmed.find('\r') != std::string::npos) {
        return std::nullopt;
    }
    if (auto host = hostCandidate(trimmed)) return host;

    auto schemePos = trimmed.find("://");
    if (schemePos == std::string::npos) return std::nullopt;
    std::string body = trimmed.substr(schemePos + 3);
    for (char sep : {'#', '?'}) {
        if (auto pos = body.find(sep); pos != std::string::npos) {
            body = body.substr(0, pos);
        }
    }
    auto decoded = decodeBase64(body);
    if (!decoded) return std::nullopt;
    if (auto parsed = json::parse(*decoded); parsed && parsed->isObject()) {
        if (const auto* add = parsed->get("add"); add && add->isString()) {
            std::string address = toLower(add->asString());
            return isAcceptableHost(address) ? std::optional<std::string>(address) : std::nullopt;
        }
    }
    return hostCandidate(*decoded);
}

bool TargetDomains::isProtectedAIHost(const std::string& host) {
    std::string lower = toLower(host);
    for (const auto& h : defaultHosts()) {
        if (lower == h || endsWith(lower, "." + h)) return true;
    }
    return false;
}

std::pair<std::string, std::set<std::string>> TargetDomains::resolveEndpointIPs(const std::string& input) {
    auto host = parseEndpointHost(input);
    if (!host) return {"", {}};
    if (isNumericIP(*host)) return {*host, {*host}};
    auto ips = resolveHosts({*host});
    std::set<std::string> clean;
    for (const auto& ip : ips) {
        if (isNumericIP(ip)) clean.insert(ip);
    }
    return {*host, std::move(clean)};
}

std::set<std::string> TargetDomains::resolveHostIPs(const std::set<std::string>& keys) {
    return resolveHosts(hostsFor(keys));
}

std::optional<std::string> TargetDomains::probeIPv4(const std::set<std::string>& ips, const std::set<std::string>& keys) {
    for (const auto& ip : ips) {
        if (ip.find(':') == std::string::npos && !startsWith(ip, "198.18.") && !startsWith(ip, "198.19.")) {
            return ip;
        }
    }
    if (keys.count("Claude")) return std::string("160.79.104.10");
    return std::nullopt;
}

std::optional<std::string> TargetDomains::probeIPv4(const std::set<std::string>& keys) {
    return probeIPv4(resolveHostIPs(keys), keys);
}

std::set<std::string> TargetDomains::resolveAllIPs(const std::set<std::string>& keys) {
    auto out = staticCIDRs(keys);
    auto hostIPs = resolveHostIPs(keys);
    out.insert(hostIPs.begin(), hostIPs.end());
    return out;
}

std::set<std::string> TargetDomains::resolveAllIPs() {
    const auto& keys = allServiceKeys();
    return resolveAllIPs(std::set<std::string>(keys.begin(), keys.end()));
}

}  // namespace rubilnik
