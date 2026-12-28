#include "simucat/esi/xml_dom.hpp"

#include <array>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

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

// XML processors must reject malformed UTF-8 instead of interpreting each
// high byte as an opaque identifier character. This covers overlong forms,
// surrogate encodings, out-of-range scalars and truncated sequences.
bool validate_utf8_xml(std::string_view input, std::string& error) {
    std::size_t i = 0U;
    while (i < input.size()) {
        const unsigned char lead = static_cast<unsigned char>(input[i]);
        uint32_t cp = 0U;
        std::size_t continuation = 0U;
        uint32_t minimum = 0U;
        if (lead < 0x80U) {
            cp = lead;
        } else if (lead >= 0xC2U && lead <= 0xDFU) {
            cp = lead & 0x1FU;
            continuation = 1U;
            minimum = 0x80U;
        } else if (lead >= 0xE0U && lead <= 0xEFU) {
            cp = lead & 0x0FU;
            continuation = 2U;
            minimum = 0x800U;
        } else if (lead >= 0xF0U && lead <= 0xF4U) {
            cp = lead & 0x07U;
            continuation = 3U;
            minimum = 0x10000U;
        } else {
            error = "XML input contains an invalid UTF-8 lead byte";
            return false;
        }
        if (i + continuation >= input.size()) {
            error = "XML input contains a truncated UTF-8 sequence";
            return false;
        }
        for (std::size_t k = 1U; k <= continuation; ++k) {
            const unsigned char next = static_cast<unsigned char>(input[i + k]);
            if ((next & 0xC0U) != 0x80U) {
                error = "XML input contains an invalid UTF-8 continuation byte";
                return false;
            }
            cp = (cp << 6U) | (next & 0x3FU);
        }
        if (cp < minimum || cp > 0x10FFFFU || (cp >= 0xD800U && cp <= 0xDFFFU)) {
            error = "XML input contains an overlong or invalid UTF-8 sequence";
            return false;
        }
        if (!is_xml_char(cp)) {
            error = "XML input contains an illegal XML character";
            return false;
        }
        i += continuation + 1U;
    }
    return true;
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
        // An XML declaration is only legal immediately after the optional BOM.
        // Consume a leading PI in declaration position; all later skip_pi()
        // calls reject a target named "xml".
        if (starts_with("<?")) {
            if (!skip_pi(&error, true)) return false;
        }
        if (!skip_misc_before_root(error)) {
            return false;
        }
        if (eof()) {
            error = "Empty XML document";
            return false;
        }
        if (!parse_element(root, error, 0)) {
            return false;
        }
        if (!skip_misc_after_root(error)) {
            return false;
        }
        if (!eof()) {
            error = "Unexpected trailing data after the XML root element";
            return false;
        }
        return true;
    }

private:
    static constexpr int kMaxXmlDepth = 256;
    static constexpr std::size_t kMaxXmlNodes = 200000U;
    static constexpr std::size_t kMaxXmlAttributes = 200000U;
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

    bool skip_comment(std::string* error = nullptr) {
        if (!starts_with("<!--")) return false;
        const std::size_t end = src_.find("-->", pos_ + 4U);
        if (end == std::string_view::npos) {
            if (error != nullptr) *error = "Unterminated XML comment";
            return false;
        }
        const std::string_view body = src_.substr(pos_ + 4U, end - (pos_ + 4U));
        if (body.find("--") != std::string_view::npos ||
            (!body.empty() && body.back() == '-')) {
            if (error != nullptr) *error = "XML comment contains an illegal '--' sequence";
            return false;
        }
        pos_ = end + 3U;
        return true;
    }

    bool pi_target_is_xml() const noexcept {
        std::size_t i = pos_ + 2U;
        const std::size_t start = i;
        while (i < src_.size() && is_name_char(src_[i])) ++i;
        const std::string_view target = src_.substr(start, i - start);
        if (target.size() != 3U) return false;
        return std::tolower(static_cast<unsigned char>(target[0])) == 'x' &&
               std::tolower(static_cast<unsigned char>(target[1])) == 'm' &&
               std::tolower(static_cast<unsigned char>(target[2])) == 'l';
    }

    bool skip_pi(std::string* error = nullptr, bool allow_xml_declaration = false) {
        if (!starts_with("<?")) return false;
        if (pi_target_is_xml() && !allow_xml_declaration) {
            if (error != nullptr) {
                *error = "XML declaration is only allowed at the start of the document";
            }
            return false;
        }
        const std::size_t end = src_.find("?>", pos_ + 2U);
        if (end == std::string_view::npos) {
            if (error != nullptr) *error = "Unterminated XML processing instruction";
            return false;
        }
        pos_ = end + 2U;
        return true;
    }

    bool skip_doctype(std::string* error = nullptr) {
        if (!starts_with("<!DOCTYPE")) return false;
        if (seen_doctype_) {
            if (error != nullptr) *error = "Duplicate DOCTYPE declaration";
            return false;
        }
        std::size_t i = pos_ + 9U;
        const auto is_doc_whitespace = [](char c) {
            return c == ' ' || c == '\t' || c == '\r' || c == '\n';
        };
        if (i >= src_.size() || !is_doc_whitespace(src_[i])) {
            if (error != nullptr) *error = "DOCTYPE declaration is missing a root name";
            return false;
        }
        while (i < src_.size() && is_doc_whitespace(src_[i])) ++i;
        if (i >= src_.size() || !is_name_start_char(src_[i])) {
            if (error != nullptr) *error = "DOCTYPE declaration is missing a root name";
            return false;
        }
        while (i < src_.size() && is_name_char(src_[i])) ++i;
        if (i < src_.size() && !is_doc_whitespace(src_[i]) &&
            src_[i] != '[' && src_[i] != '>') {
            if (error != nullptr) *error = "Invalid DOCTYPE declaration name";
            return false;
        }
        bool in_quote = false;
        char quote = '\0';
        int bracket_depth = 0;
        for (; i < src_.size(); ++i) {
            const char c = src_[i];
            if (in_quote) {
                if (c == quote) in_quote = false;
                continue;
            }
            if (c == '"' || c == '\'') {
                in_quote = true;
                quote = c;
            } else if (c == '[') {
                ++bracket_depth;
            } else if (c == ']' && bracket_depth > 0) {
                --bracket_depth;
            } else if (c == '>' && bracket_depth == 0) {
                pos_ = i + 1U;
                seen_doctype_ = true;
                return true;
            }
        }
        if (error != nullptr) *error = "Unterminated DOCTYPE declaration";
        return false;
    }

    bool skip_misc_before_root(std::string& error) {
        while (!eof()) {
            skip_ws();
            if (starts_with("<!--")) {
                if (!skip_comment(&error)) return false;
                continue;
            }
            if (starts_with("<?")) {
                if (!skip_pi(&error)) return false;
                continue;
            }
            if (starts_with("<!DOCTYPE")) {
                if (!skip_doctype(&error)) return false;
                continue;
            }
            break;
        }
        return true;
    }

    bool skip_misc_after_root(std::string& error) {
        while (!eof()) {
            skip_ws();
            if (starts_with("<!--")) {
                if (!skip_comment(&error)) return false;
                continue;
            }
            if (starts_with("<?")) {
                if (!skip_pi(&error)) return false;
                continue;
            }
            if (starts_with("<!DOCTYPE")) {
                error = "DOCTYPE declaration is only allowed before the root element";
                return false;
            }
            break;
        }
        return true;
    }

    bool prefix_declared(std::string_view prefix) const noexcept {
        if (prefix == "xml") return true;
        for (std::size_t i = namespaces_.size(); i > 0U; --i) {
            if (namespaces_[i - 1U].first == prefix) return true;
        }
        return false;
    }

    bool check_qname(std::string_view qname, std::string& error, bool is_element) const {
        const std::size_t colon = qname.find(':');
        if (colon == std::string_view::npos) return true;
        if (colon == 0U || colon + 1U == qname.size() ||
            qname.find(':', colon + 1U) != std::string_view::npos) {
            error = "Invalid namespace-qualified name '" + std::string(qname) + "'";
            return false;
        }
        const std::string_view prefix = qname.substr(0, colon);
        if (!prefix_declared(prefix)) {
            error = "Undeclared namespace prefix '" + std::string(prefix) + "' on " +
                    (is_element ? "element <" : "attribute '") + std::string(qname) +
                    (is_element ? ">" : "'");
            return false;
        }
        return true;
    }

    bool apply_element_namespaces(const XmlNode& node, std::string& error) {
        for (const auto& [name, value] : node.attributes) {
            if (!name.starts_with("xmlns:")) continue;
            const std::string_view prefix(name.data() + 6U, name.size() - 6U);
            if (prefix.empty() || prefix == "xmlns" || prefix.find(':') != std::string_view::npos) {
                error = "Invalid namespace declaration '" + name + "'";
                return false;
            }
            namespaces_.emplace_back(std::string(prefix), value);
        }
        if (!check_qname(node.name, error, true)) return false;
        for (const auto& [name, value] : node.attributes) {
            static_cast<void>(value);
            if (name == "xmlns" || name.starts_with("xmlns:")) continue;
            if (!check_qname(name, error, false)) return false;
        }
        return true;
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
        const std::size_t namespace_mark = namespaces_.size();
        bool self_closing = false;

        // Parse attributes
        while (!eof()) {
            const bool had_ws = skip_ws();
            if (starts_with("/>")) {
                pos_ += 2;
                self_closing = true;
                break;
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
            if (node.attributes.size() >= 256U) {
                error = "Maximum XML attribute count per element exceeded";
                return false;
            }
            if (++attribute_count_ > kMaxXmlAttributes) {
                error = "Maximum XML attribute count exceeded";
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

        if (!apply_element_namespaces(node, error)) {
            return false;
        }
        if (self_closing) {
            namespaces_.resize(namespace_mark);
            return true;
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
                namespaces_.resize(namespace_mark);
                return true;
            }
            if (starts_with("<!--")) {
                std::string comment_error;
                if (!skip_comment(&comment_error)) {
                    error = comment_error;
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
                if (!skip_pi(&error)) {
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
            const std::string_view raw_text = src_.substr(txt_start, pos_ - txt_start);
            if (raw_text.find("]]>") != std::string_view::npos) {
                error = "']]>' is not allowed in XML character data";
                return false;
            }
            auto decoded = unescape_xml(raw_text);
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
    std::size_t attribute_count_ = 0;
    bool seen_doctype_ = false;
    std::vector<std::pair<std::string, std::string>> namespaces_;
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
    if (std::string utf8_error; !validate_utf8_xml(xml, utf8_error)) {
        res.error = utf8_error;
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
    // Validate the opened inode rather than the pathname to close the
    // is-regular-file -> open race (FIFO blocking, symlink swap, unbounded
    // read).
    const int fd = ::open(filepath.c_str(), O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        XmlParseResult res;
        res.ok = false;
        res.error = "Failed to open XML file: " + filepath;
        return res;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        XmlParseResult res;
        res.ok = false;
        res.error = "XML path is not a regular file: " + filepath;
        return res;
    }
    if (st.st_size < 0 || static_cast<uint64_t>(st.st_size) > 8ULL * 1024ULL * 1024ULL) {
        ::close(fd);
        XmlParseResult res;
        res.error = "XML file exceeds the 8 MiB limit";
        return res;
    }
    std::string content;
    std::array<char, 65536U> buf{};
    for (;;) {
        const ssize_t n = ::read(fd, buf.data(), buf.size());
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            XmlParseResult res;
            res.error = "Failed while reading the XML file";
            return res;
        }
        if (n == 0) break;
        if (content.size() + static_cast<std::size_t>(n) > 8ULL * 1024ULL * 1024ULL) {
            ::close(fd);
            XmlParseResult res;
            res.error = "XML file exceeds the 8 MiB limit";
            return res;
        }
        content.append(buf.data(), static_cast<std::size_t>(n));
    }
    ::close(fd);
    return parse_string(content);
}

}  // namespace simucat::esi
