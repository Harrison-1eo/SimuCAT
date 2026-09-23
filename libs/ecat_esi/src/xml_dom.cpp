#include "simucat/esi/xml_dom.hpp"

#include <cctype>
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

std::string unescape_xml(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    for (std::size_t i = 0; i < input.size(); ++i) {
        if (input[i] != '&') {
            out.push_back(input[i]);
            continue;
        }
        const std::size_t semi = input.find(';', i + 1);
        if (semi == std::string_view::npos) {
            out.push_back(input[i]);
            continue;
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
        } else if (ent.size() >= 2 && ent[0] == '#') {
            uint32_t cp = 0;
            bool valid = true;
            if (ent[1] == 'x' || ent[1] == 'X') {
                for (std::size_t k = 2; k < ent.size(); ++k) {
                    const char c = ent[k];
                    cp <<= 4U;
                    if (c >= '0' && c <= '9') cp |= static_cast<uint32_t>(c - '0');
                    else if (c >= 'a' && c <= 'f') cp |= static_cast<uint32_t>(c - 'a' + 10);
                    else if (c >= 'A' && c <= 'F') cp |= static_cast<uint32_t>(c - 'A' + 10);
                    else { valid = false; break; }
                }
            } else {
                for (std::size_t k = 1; k < ent.size(); ++k) {
                    if (!std::isdigit(static_cast<unsigned char>(ent[k]))) { valid = false; break; }
                    cp = cp * 10U + static_cast<uint32_t>(ent[k] - '0');
                }
            }
            if (valid && cp <= 0x7FU) {
                out.push_back(static_cast<char>(cp));
            } else {
                out.append(input.substr(i, semi - i + 1));
            }
        } else {
            out.append(input.substr(i, semi - i + 1));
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
        return true;
    }

private:
    static constexpr int kMaxXmlDepth = 256;
    [[nodiscard]] bool eof() const noexcept { return pos_ >= src_.size(); }
    [[nodiscard]] char peek(std::size_t offset = 0) const noexcept {
        return (pos_ + offset < src_.size()) ? src_[pos_ + offset] : '\0';
    }
    [[nodiscard]] bool starts_with(std::string_view prefix) const noexcept {
        return src_.substr(pos_).starts_with(prefix);
    }

    void skip_ws() noexcept {
        while (!eof() && std::isspace(static_cast<unsigned char>(src_[pos_]))) {
            ++pos_;
        }
    }

    bool skip_comment() noexcept {
        if (!starts_with("<!--")) return false;
        const std::size_t end = src_.find("-->", pos_ + 4);
        if (end == std::string_view::npos) {
            pos_ = src_.size();
            return true;
        }
        pos_ = end + 3;
        return true;
    }

    bool skip_pi() noexcept {
        if (!starts_with("<?")) return false;
        const std::size_t end = src_.find("?>", pos_ + 2);
        if (end == std::string_view::npos) {
            pos_ = src_.size();
            return true;
        }
        pos_ = end + 2;
        return true;
    }

    bool skip_doctype() noexcept {
        if (!starts_with("<!DOCTYPE")) return false;
        int depth = 0;
        while (!eof()) {
            if (src_[pos_] == '<') ++depth;
            else if (src_[pos_] == '>') {
                --depth;
                ++pos_;
                if (depth <= 0) break;
                continue;
            }
            ++pos_;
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
        node.name = read_name();
        if (node.name.empty()) {
            error = "Empty XML tag name at offset " + std::to_string(pos_);
            return false;
        }

        // Parse attributes
        while (!eof()) {
            skip_ws();
            if (starts_with("/>")) {
                pos_ += 2;
                return true;
            }
            if (peek() == '>') {
                ++pos_;
                break;
            }
            std::string attr_name = read_name();
            if (attr_name.empty()) {
                error = "Invalid attribute name in <" + node.name + "> at offset " + std::to_string(pos_);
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
                ++pos_;
            }
            if (eof()) {
                error = "Unterminated attribute value for '" + attr_name + "'";
                return false;
            }
            node.attributes[attr_name] = unescape_xml(src_.substr(val_start, pos_ - val_start));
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
                skip_comment();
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
                skip_pi();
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
            node.text.append(unescape_xml(src_.substr(txt_start, pos_ - txt_start)));
        }

        error = "Unexpected EOF while reading element <" + node.name + ">";
        return false;
    }

    std::string_view src_;
    std::size_t pos_ = 0;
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
    XmlParseResult res;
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
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return parse_string(oss.str());
}

}  // namespace simucat::esi
