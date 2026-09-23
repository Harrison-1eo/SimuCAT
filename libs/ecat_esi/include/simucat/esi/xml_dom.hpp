#pragma once

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace simucat::esi {

struct XmlNode {
    std::string name;
    std::map<std::string, std::string, std::less<>> attributes;
    std::string text;
    std::vector<XmlNode> children;

    [[nodiscard]] const XmlNode* child(std::string_view tag) const noexcept;
    [[nodiscard]] std::vector<const XmlNode*> children_named(std::string_view tag) const;
    [[nodiscard]] std::optional<std::string_view> attr(std::string_view key) const noexcept;
    [[nodiscard]] std::string trimmed_text() const;
};

struct XmlParseResult {
    bool ok = false;
    XmlNode root;
    std::string error;
};

class XmlParser {
public:
    [[nodiscard]] static XmlParseResult parse_string(std::string_view xml);
    [[nodiscard]] static XmlParseResult parse_file(const std::string& filepath);
};

}  // namespace simucat::esi
