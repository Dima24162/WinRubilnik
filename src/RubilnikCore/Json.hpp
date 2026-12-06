#pragma once

#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace rubilnik::json {

struct Value;
using Array = std::vector<Value>;
using Object = std::map<std::string, Value>;

struct Value {
    using Variant = std::variant<std::nullptr_t, bool, int64_t, double, std::string, Array, Object>;
    Variant data;

    Value() : data(nullptr) {}
    Value(std::nullptr_t) : data(nullptr) {}
    Value(bool b) : data(b) {}
    Value(int i) : data(static_cast<int64_t>(i)) {}
    Value(int64_t i) : data(i) {}
    Value(double d) : data(d) {}
    Value(const char* s) : data(std::string(s ? s : "")) {}
    Value(std::string s) : data(std::move(s)) {}
    Value(Array a) : data(std::move(a)) {}
    Value(Object o) : data(std::move(o)) {}

    bool isNull() const { return std::holds_alternative<std::nullptr_t>(data); }
    bool isBool() const { return std::holds_alternative<bool>(data); }
    bool isInt() const { return std::holds_alternative<int64_t>(data); }
    bool isDouble() const { return std::holds_alternative<double>(data); }
    bool isNumber() const { return isInt() || isDouble(); }
    bool isString() const { return std::holds_alternative<std::string>(data); }
    bool isArray() const { return std::holds_alternative<Array>(data); }
    bool isObject() const { return std::holds_alternative<Object>(data); }

    bool asBool(bool def = false) const {
        if (auto* p = std::get_if<bool>(&data)) return *p;
        return def;
    }
    int64_t asInt(int64_t def = 0) const {
        if (auto* p = std::get_if<int64_t>(&data)) return *p;
        if (auto* p = std::get_if<double>(&data)) return static_cast<int64_t>(*p);
        return def;
    }
    double asDouble(double def = 0.0) const {
        if (auto* p = std::get_if<double>(&data)) return *p;
        if (auto* p = std::get_if<int64_t>(&data)) return static_cast<double>(*p);
        return def;
    }
    std::string asString(const std::string& def = "") const {
        if (auto* p = std::get_if<std::string>(&data)) return *p;
        return def;
    }
    const Array& asArray() const {
        static const Array empty;
        if (auto* p = std::get_if<Array>(&data)) return *p;
        return empty;
    }
    const Object& asObject() const {
        static const Object empty;
        if (auto* p = std::get_if<Object>(&data)) return *p;
        return empty;
    }

    const Value* get(const std::string& key) const {
        if (auto* obj = std::get_if<Object>(&data)) {
            auto it = obj->find(key);
            if (it != obj->end()) return &it->second;
        }
        return nullptr;
    }
};

inline void escapeString(const std::string& s, std::string& out) {
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
}

inline void dumpImpl(const Value& v, std::string& out) {
    if (v.isNull()) {
        out += "null";
    } else if (v.isBool()) {
        out += v.asBool() ? "true" : "false";
    } else if (v.isInt()) {
        out += std::to_string(v.asInt());
    } else if (v.isDouble()) {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "%.15g", v.asDouble());
        out += buf;
    } else if (v.isString()) {
        escapeString(v.asString(), out);
    } else if (v.isArray()) {
        out.push_back('[');
        const auto& arr = v.asArray();
        for (size_t i = 0; i < arr.size(); ++i) {
            if (i > 0) out.push_back(',');
            dumpImpl(arr[i], out);
        }
        out.push_back(']');
    } else if (v.isObject()) {
        out.push_back('{');
        const auto& obj = v.asObject();
        bool first = true;
        for (const auto& kv : obj) {
            if (!first) out.push_back(',');
            first = false;
            escapeString(kv.first, out);
            out.push_back(':');
            dumpImpl(kv.second, out);
        }
        out.push_back('}');
    }
}

inline std::string dump(const Value& v) {
    std::string out;
    dumpImpl(v, out);
    return out;
}

class Parser {
public:
    explicit Parser(const std::string& src) : s_(src) {}

    std::optional<Value> parse() {
        skipWs();
        auto val = parseValue();
        if (!val) return std::nullopt;
        skipWs();
        if (pos_ != s_.size()) return std::nullopt;
        return val;
    }

private:
    const std::string& s_;
    size_t pos_ = 0;

    void skipWs() {
        while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\n' || s_[pos_] == '\r')) {
            ++pos_;
        }
    }

    bool match(const char* lit) {
        size_t len = std::char_traits<char>::length(lit);
        if (pos_ + len <= s_.size() && s_.compare(pos_, len, lit) == 0) {
            pos_ += len;
            return true;
        }
        return false;
    }

    std::optional<Value> parseValue() {
        skipWs();
        if (pos_ >= s_.size()) return std::nullopt;
        char c = s_[pos_];
        if (c == 'n') return match("null") ? std::optional<Value>(Value(nullptr)) : std::nullopt;
        if (c == 't') return match("true") ? std::optional<Value>(Value(true)) : std::nullopt;
        if (c == 'f') return match("false") ? std::optional<Value>(Value(false)) : std::nullopt;
        if (c == '"') {
            auto str = parseString();
            return str ? std::optional<Value>(Value(*str)) : std::nullopt;
        }
        if (c == '[') return parseArray();
        if (c == '{') return parseObject();
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) return parseNumber();
        return std::nullopt;
    }

    static void appendUtf8(uint32_t cp, std::string& out) {
        if (cp <= 0x7F) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    std::optional<uint32_t> parseHex4() {
        if (pos_ + 4 > s_.size()) return std::nullopt;
        uint32_t val = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s_[pos_++];
            val <<= 4;
            if (c >= '0' && c <= '9') val |= (c - '0');
            else if (c >= 'a' && c <= 'f') val |= (10 + c - 'a');
            else if (c >= 'A' && c <= 'F') val |= (10 + c - 'A');
            else return std::nullopt;
        }
        return val;
    }

    std::optional<std::string> parseString() {
        if (pos_ >= s_.size() || s_[pos_] != '"') return std::nullopt;
        ++pos_;
        std::string out;
        while (pos_ < s_.size()) {
            char c = s_[pos_++];
            if (c == '"') return out;
            if (static_cast<unsigned char>(c) < 0x20) return std::nullopt;
            if (c == '\\') {
                if (pos_ >= s_.size()) return std::nullopt;
                char esc = s_[pos_++];
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        auto u = parseHex4();
                        if (!u) return std::nullopt;
                        uint32_t cp = *u;
                        if (cp >= 0xD800 && cp <= 0xDBFF && pos_ + 2 <= s_.size() && s_[pos_] == '\\' && s_[pos_ + 1] == 'u') {
                            size_t saved = pos_;
                            pos_ += 2;
                            auto low = parseHex4();
                            if (low && *low >= 0xDC00 && *low <= 0xDFFF) {
                                cp = 0x10000 + (((cp - 0xD800) << 10) | (*low - 0xDC00));
                            } else {
                                pos_ = saved;
                            }
                        }
                        appendUtf8(cp, out);
                        break;
                    }
                    default: return std::nullopt;
                }
            } else {
                out.push_back(c);
            }
        }
        return std::nullopt;
    }

    std::optional<Value> parseNumber() {
        size_t start = pos_;
        if (s_[pos_] == '-') ++pos_;
        if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) return std::nullopt;
        if (s_[pos_] == '0') {
            ++pos_;
        } else {
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        }
        bool isFloat = false;
        if (pos_ < s_.size() && s_[pos_] == '.') {
            isFloat = true;
            ++pos_;
            if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) return std::nullopt;
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        }
        if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
            isFloat = true;
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
            if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) return std::nullopt;
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        }
        std::string numStr = s_.substr(start, pos_ - start);
        if (!isFloat) {
            char* end = nullptr;
            long long val = std::strtoll(numStr.c_str(), &end, 10);
            if (end == numStr.c_str() + numStr.size() && errno != ERANGE) {
                return Value(static_cast<int64_t>(val));
            }
        }
        char* end = nullptr;
        double d = std::strtod(numStr.c_str(), &end);
        if (end != numStr.c_str() + numStr.size()) return std::nullopt;
        return Value(d);
    }

    std::optional<Value> parseArray() {
        ++pos_;
        Array arr;
        skipWs();
        if (pos_ < s_.size() && s_[pos_] == ']') {
            ++pos_;
            return Value(std::move(arr));
        }
        while (true) {
            auto item = parseValue();
            if (!item) return std::nullopt;
            arr.push_back(std::move(*item));
            skipWs();
            if (pos_ >= s_.size()) return std::nullopt;
            if (s_[pos_] == ']') {
                ++pos_;
                return Value(std::move(arr));
            }
            if (s_[pos_] != ',') return std::nullopt;
            ++pos_;
        }
    }

    std::optional<Value> parseObject() {
        ++pos_;
        Object obj;
        skipWs();
        if (pos_ < s_.size() && s_[pos_] == '}') {
            ++pos_;
            return Value(std::move(obj));
        }
        while (true) {
            skipWs();
            auto key = parseString();
            if (!key) return std::nullopt;
            skipWs();
            if (pos_ >= s_.size() || s_[pos_] != ':') return std::nullopt;
            ++pos_;
            auto val = parseValue();
            if (!val) return std::nullopt;
            obj[std::move(*key)] = std::move(*val);
            skipWs();
            if (pos_ >= s_.size()) return std::nullopt;
            if (s_[pos_] == '}') {
                ++pos_;
                return Value(std::move(obj));
            }
            if (s_[pos_] != ',') return std::nullopt;
            ++pos_;
        }
    }
};

inline std::optional<Value> parse(const std::string& src) {
    return Parser(src).parse();
}

}  // namespace rubilnik::json
