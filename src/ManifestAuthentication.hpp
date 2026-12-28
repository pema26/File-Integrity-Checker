#pragma once

#include <array>
#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>

namespace manifest_auth {

constexpr std::string_view header = "file-integrity-checker-manifest-v2";
constexpr std::size_t maximumSize = 64 * 1024 * 1024;

class Key {
public:
    Key(const std::filesystem::path& root, const std::filesystem::path& keyFile);
    ~Key();
    Key(const Key&) = delete;
    Key& operator=(const Key&) = delete;

    static void generate(const std::filesystem::path& keyFile);
    void appendTag(std::string& contents) const;
    std::string_view authenticatedRecords(std::string_view contents) const;

private:
    using Bytes = std::array<unsigned char, 32>;
    Key() = default;
    Bytes tag(std::string_view contents) const;
    Bytes bytes{};
};

} // namespace manifest_auth
