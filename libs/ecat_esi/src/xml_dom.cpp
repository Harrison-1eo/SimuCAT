#include "simucat/esi/xml_dom.hpp"

#include <cctype>
#include <cstdint>
#include <fstream>
#include <sstream>

namespace simucat::esi {

namespace {

std::string trim_ws(std::string_view sv) {
    std::size_t start = 0;
    while (start < sv.size() && std::isspace(static_cast<unsigned char>(sv[start]))) {
        ++start;
    }
    std::size_t end = sv.size();
    while (end > start && std::isspace(static_cast<unsigned char>(sv[end - 1]))) {
        --end;
    }
    return std::string(sv.substr(start, end - start));
}

bool append_utf8(std::string& out, uint32_t cp) {
    if (cp <= 0x7FU) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFU) {
        out.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0xFFFFU) {
        out.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else {
        out.push_back(static_cast<char>(0xF0U | (cp >> 18U)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    }
    return true;
}

bool is_xml_char(uint32_t cp) noexcept {
    return cp == 0x09U || cp == 0x0AU || cp == 0x0DU ||
           (cp >= 0x20U && cp <= 0xD7FFU) ||
           (cp >= 0xE000U && cp <= 0xFFFDU) ||
           (cp >= 0x10000U && cp <= 0x10FFFFU);
}

std::optional<std::string> unescape_xml(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    for (std::size_t i = 0; i < input.size(); ++i) {
        if (input[i] != '&') {
            out.push_back(input[i]);
            continue;
        }
        const std::size_t semi = input.find(';', i + 1);
        if (semi == std::string_view::npos) {
            return std::nullopt;
        }
        const std::string_view ent = input.substr(i + 1, semi - i - 1);
        if (ent == "amp") {
            out.push_back('&');
        } else if (ent == "lt") {
            out.push_back('<');
        } else if (ent == "gt") {
            out.push_back('>');
        } else if (ent == "quot") {
            out.push_back('"');
        } else if (ent == "apos") {
            out.push_back('\'');
        } else if (ent.size() >= 2U && ent[0] == '#') {
            uint32_t base = 10U;
            std::size_t k = 1U;
            if (ent[1] == 'x' || ent[1] == 'X') {
                base = 16U;
                k = 2U;
            }
            if (k >= ent.size()) {
                return std::nullopt;
            }
            uint32_t cp = 0U;
            for (; k < ent.size(); ++k) {
                const char c = ent[k];
                uint32_t digit = 0U;
                if (c >= '0' && c <= '9') digit = static_cast<uint32_t>(c - '0');
                else if (base == 16U && c >= 'a' && c <= 'f') digit = static_cast<uint32_t>(c - 'a' + 10);
                else if (base == 16U && c >= 'A' && c <= 'F') digit = static_cast<uint32_t>(c - 'A' + 10);
                else return std::nullopt;
                if (cp > (0x10FFFFU - digit) / base) {
                    return std::nullopt;
                }
                cp = cp * base + digit;
            }
            if (!is_xml_char(cp)) {
                return std::nullopt;
            }
            append_utf8(out, cp);
        } else {
            return std::nullopt;
        }
        i = semi;
    }
    return out;
}

class ParserState {
public:
    explicit ParserState(std::string_view src) : src_(src) {}

    bool parse_root(XmlNode& root, std::string& error) {
        // Skip UTF-8 BOM if present
        if (src_.size() >= 3 &&
            static_cast<unsigned char>(src_[0]) == 0xEFU &&
            static_cast<unsigned char>(src_[1]) == 0xBBU &&
            static_cast<unsigned char>(src_[2]) == 0xBFU) {
            pos_ = 3;
        }
        skip_misc();
        if (eof()) {
            error = "Empty XML document";
            return false;
        }
        if (!parse_element(root, error, 0)) {
            return false;
        }
        skip_misc();
        if (!eof()) {
            error = "Unexpected trailing data after the XML root element";
            return false;
        }
        return true;
    }

private:
    static constexpr int kMaxXmlDepth = 256;
    static constexpr std::size_t kMaxXmlNodes = 200000U;
    [[nodiscard]] bool eof() const noexcept { return pos_ >= src_.size(); }
    [[nodiscard]] char peek(std::size_t offset = 0) const noexcept {
        return (pos_ + offset < src_.size()) ? src_[pos_ + offset] : '\0';
    }
    [[nodiscard]] bool starts_with(std::string_view prefix) const noexcept {
        return src_.substr(pos_).starts_with(prefix);
    }

    bool skip_ws() noexcept {
        const std::size_t start = pos_;
        while (!eof() && std::isspace(static_cast<unsigned char>(src_[pos_]))) {
            ++pos_;
        }
        return pos_ != start;
    }

    bool skip_comment() noexcept {
        if (!starts_with("<!--")) return false;
        const std::size_t end = src_.find("-->", pos_ + 4);
        if (end == std::string_view::npos) return false;
        pos_ = end + 3;
        return true;
    }

    bool skip_pi() noexcept {
        if (!starts_with("<?")) return false;
        const std::size_t end = src_.find("?>", pos_ + 2);
        if (end == std::string_view::npos) return false;
        pos_ = end + 2;
        return true;
    }

    bool skip_doctype() noexcept {
        if (!starts_with("<!DOCTYPE")) return false;
        const std::size_t start = pos_;
        int depth = 0;
        bool closed = false;
        while (!eof()) {
            if (src_[pos_] == '<') ++depth;
            else if (src_[pos_] == '>') {
                --depth;
                ++pos_;
                if (depth <= 0) { closed = true; break; }
                continue;
            }
            ++pos_;
        }
        if (!closed) {
            pos_ = start;
            return false;
        }
        return true;
    }

    void skip_misc() noexcept {
        while (!eof()) {
            skip_ws();
            if (skip_comment() || skip_pi() || skip_doctype()) {
                continue;
            }
            break;
        }
    }

    static bool is_name_char(char c) noexcept {
        const unsigned char uc = static_cast<unsigned char>(c);
        return std::isalnum(uc) || c == '_' || c == '-' || c == ':' || c == '.';
    }

    static bool is_name_start_char(char c) noexcept {
        const unsigned char uc = static_cast<unsigned char>(c);
        return std::isalpha(uc) || c == '_' || c == ':' || uc >= 0x80U;
    }

    std::string read_name() {
        const std::size_t start = pos_;
        while (!eof() && is_name_char(src_[pos_])) {
            ++pos_;
        }
        return std::string(src_.substr(start, pos_ - start));
    }

    bool parse_element(XmlNode& node, std::string& error, int depth) {
        if (depth > kMaxXmlDepth) {
            error = "Maximum XML nesting depth exceeded";
            return false;
        }
        if (peek() != '<') {
            error = "Expected '<' at offset " + std::to_string(pos_);
            return false;
        }
        ++pos_;  // consume '<'
        if (++node_count_ > kMaxXmlNodes) {
            error = "Maximum XML node count exceeded";
            return false;
        }
        node.name = read_name();
        if (node.name.empty() || !is_name_start_char(node.name[0])) {
            error = "Invalid XML tag name at offset " + std::to_string(pos_);
            return false;
        }

        // Parse attributes
        while (!eof()) {
            const bool had_ws = skip_ws();
            if (starts_with("/>")) {
                pos_ += 2;
                return true;
            }
            if (peek() == '>') {
                ++pos_;
                break;
            }
            if (!had_ws) {
                error = "Expected whitespace before attribute in <" + node.name + ">";
                return false;
            }
            std::string attr_name = read_name();
            if (attr_name.empty() || !is_name_start_char(attr_name[0])) {
                error = "Invalid attribute name in <" + node.name + "> at offset " + std::to_string(pos_);
                return false;
            }
            if (node.attributes.find(attr_name) != node.attributes.end()) {
                error = "Duplicate attribute '" + attr_name + "' in <" + node.name + ">";
                return false;
            }
            skip_ws();
            if (peek() != '=') {
                error = "Expected '=' after attribute '" + attr_name + "' in <" + node.name + ">";
                return false;
            }
            ++pos_;
            skip_ws();
            const char quote = peek();
            if (quote != '"' && quote != '\'') {
                error = "Expected quote for attribute '" + attr_name + "' in <" + node.name + ">";
                return false;
            }
            ++pos_;
            const std::size_t val_start = pos_;
            while (!eof() && src_[pos_] != quote) {
                if (src_[pos_] == '<') {
                    error = "Raw '<' in attribute value for '" + attr_name + "'";
                    return false;
                }
                ++pos_;
            }
            if (eof()) {
                error = "Unterminated attribute value for '" + attr_name + "'";
                return false;
            }
            auto decoded = unescape_xml(src_.substr(val_start, pos_ - val_start));
            if (!decoded.has_value()) {
                error = "Invalid entity or character reference in attribute '" + attr_name + "'";
                return false;
            }
            node.attributes[attr_name] = std::move(*decoded);
            ++pos_;  // consume closing quote
        }

        // Parse element body until matching </name>
        while (!eof()) {
            if (starts_with("</")) {
                pos_ += 2;
                std::string close_name = read_name();
                skip_ws();
                if (peek() != '>') {
                    error = "Expected '>' in closing tag </" + close_name + ">";
                    return false;
                }
                ++pos_;
                if (close_name != node.name) {
                    error = "Mismatched closing tag: expected </" + node.name + ">, got </" + close_name + ">";
                    return false;
                }
                return true;
            }
            if (starts_with("<!--")) {
                if (!skip_comment()) {
                    error = "Unterminated XML comment";
                    return false;
                }
                continue;
            }
            if (starts_with("<![CDATA[")) {
                pos_ += 9;
                const std::size_t end = src_.find("]]>", pos_);
                if (end == std::string_view::npos) {
                    error = "Unterminated CDATA section";
                    return false;
                }
                node.text.append(src_.substr(pos_, end - pos_));
                pos_ = end + 3;
                continue;
            }
            if (starts_with("<?")) {
                if (!skip_pi()) {
                    error = "Unterminated XML processing instruction";
                    return false;
                }
                continue;
            }
            if (peek() == '<') {
                XmlNode child;
                if (!parse_element(child, error, depth + 1)) {
                    return false;
                }
                node.children.push_back(std::move(child));
                continue;
            }
            // Text content
            const std::size_t txt_start = pos_;
            while (!eof() && src_[pos_] != '<') {
                ++pos_;
            }
            auto decoded = unescape_xml(src_.substr(txt_start, pos_ - txt_start));
            if (!decoded.has_value()) {
                error = "Invalid entity or character reference in text";
                return false;
            }
            node.text.append(*decoded);
        }

        error = "Unexpected EOF while reading element <" + node.name + ">";
        return false;
    }

    std::string_view src_;
    std::size_t pos_ = 0;
    std::size_t node_count_ = 0;
};

}  // namespace

const XmlNode* XmlNode::child(std::string_view tag) const noexcept {
    for (const auto& c : children) {
        if (c.name == tag) {
            return &c;
        }
    }
    return nullptr;
}

std::vector<const XmlNode*> XmlNode::children_named(std::string_view tag) const {
    std::vector<const XmlNode*> out;
    for (const auto& c : children) {
        if (c.name == tag) {
            out.push_back(&c);
        }
    }
    return out;
}

std::optional<std::string_view> XmlNode::attr(std::string_view key) const noexcept {
    auto it = attributes.find(key);
    if (it == attributes.end()) {
        return std::nullopt;
    }
    return it->second;
}

std::string XmlNode::trimmed_text() const {
    return trim_ws(text);
}

XmlParseResult XmlParser::parse_string(std::string_view xml) {
    static constexpr std::size_t kMaxXmlBytes = 8U * 1024U * 1024U;
    XmlParseResult res;
    if (xml.size() > kMaxXmlBytes) {
        res.error = "XML input exceeds the 8 MiB limit";
        return res;
    }
    for (char c : xml) {
        const unsigned char uc = static_cast<unsigned char>(c);
        if (uc < 0x20U && c != '\t' && c != '\n' && c != '\r') {
            res.error = "XML input contains an illegal control character";
            return res;
        }
    }
    ParserState state(xml);
    res.ok = state.parse_root(res.root, res.error);
    return res;
}

XmlParseResult XmlParser::parse_file(const std::string& filepath) {
    std::ifstream ifs(filepath);
    if (!ifs.is_open()) {
        XmlParseResult res;
        res.ok = false;
        res.error = "Failed to open XML file: " + filepath;
        return res;
    }
    ifs.seekg(0, std::ios::end);
    const std::streamoff input_size = ifs.tellg();
    if (input_size < 0 || input_size > static_cast<std::streamoff>(8U * 1024U * 1024U)) {
        XmlParseResult res;
        res.error = "XML file exceeds the 8 MiB limit or cannot be sized";
        return res;
    }
    ifs.seekg(0, std::ios::beg);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    if (ifs.bad()) {
        XmlParseResult res;
        res.error = "Failed while reading the XML file";
        return res;
    }
    return parse_string(oss.str());
}

}  // namespace simucat::esi
