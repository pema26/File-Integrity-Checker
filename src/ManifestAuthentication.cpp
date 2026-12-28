#include "ManifestAuthentication.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <stdexcept>

namespace manifest_auth {
namespace {

constexpr std::string_view label = "hmac-sha256\t";
constexpr std::string_view hex = "0123456789abcdef";
constexpr std::size_t tagLength = 64;
constexpr std::size_t trailerLength = label.size() + tagLength + 1;

} // namespace

Key::Bytes Key::tag(std::string_view contents) const
{
    Bytes result{};
    std::size_t size = 0;
    const auto* data = reinterpret_cast<const unsigned char*>(contents.data());
    if (!EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, bytes.data(), bytes.size(),
                   data, contents.size(), result.data(), result.size(), &size) || size != result.size()) {
        throw std::runtime_error("could not calculate manifest authentication tag");
    }
    return result;
}

void Key::appendTag(std::string& contents) const
{
    if (contents.size() > maximumSize - trailerLength) {
        throw std::runtime_error("authenticated manifest exceeds 64 MiB");
    }
    contents += label;
    const auto mac = tag(contents);
    for (const auto byte : mac) {
        contents += hex[byte >> 4];
        contents += hex[byte & 0x0f];
    }
    contents += '\n';
}

std::string_view Key::authenticatedRecords(std::string_view contents) const
{
    const auto recordsStart = header.size() + 1;
    if (contents.size() < recordsStart || contents.substr(0, header.size()) != header ||
        contents[header.size()] != '\n') {
        throw std::runtime_error("authenticated verification requires a v2 manifest");
    }
    if (contents.size() < recordsStart + trailerLength || contents.back() != '\n') {
        throw std::runtime_error("missing or malformed manifest authentication trailer");
    }
    const auto trailer = contents.size() - trailerLength;
    if (contents[trailer - 1] != '\n' || contents.substr(trailer, label.size()) != label) {
        throw std::runtime_error("missing or malformed manifest authentication trailer");
    }

    const auto tagStart = trailer + label.size();
    const auto encoded = contents.substr(tagStart, tagLength);
    Bytes supplied{};
    for (std::size_t index = 0; index < supplied.size(); ++index) {
        const auto high = hex.find(encoded[2 * index]);
        const auto low = hex.find(encoded[2 * index + 1]);
        if (high == hex.npos || low == hex.npos) {
            throw std::runtime_error("malformed manifest authentication tag");
        }
        supplied[index] = static_cast<unsigned char>((high << 4) | low);
    }
    const auto expected = tag(contents.substr(0, tagStart));
    if (CRYPTO_memcmp(expected.data(), supplied.data(), expected.size()) != 0) {
        throw std::runtime_error("manifest authentication failed");
    }
    return contents.substr(recordsStart, trailer - recordsStart);
}

} // namespace manifest_auth
