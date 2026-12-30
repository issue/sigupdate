// SPDX-FileCopyrightText: 2026 Baris Altuncay
// SPDX-License-Identifier: MIT
#include "feed.h"

#include <algorithm>
#include <map>

namespace {

constexpr std::string_view Digits = "0123456789";
constexpr std::string_view Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

bool only(std::string_view text, std::string_view allowed)
{
    return !text.empty() && text.find_first_not_of(allowed) == text.npos;
}

std::string_view trimmed(std::string_view text)
{
    const auto first = text.find_first_not_of(" \t\r\n");
    return first == text.npos ? std::string_view() : text.substr(first, text.find_last_not_of(" \t\r\n") - first + 1);
}

bool installerName(std::string_view name)
{
    if (!validName(name) || name.size() < 5)
        return false;
    std::string end(name.substr(name.size() - 4));
    std::transform(end.begin(), end.end(), end.begin(), [](char c) { return c >= 'A' && c <= 'Z' ? char(c + 32) : c; });
    return end == ".exe" || end == ".msi";
}

std::vector<unsigned long> parts(std::string_view version)
{
    std::vector<unsigned long> result;
    while (true) {
        const auto dot = version.find('.');
        result.push_back(std::stoul(std::string(version.substr(0, dot))));
        if (dot == version.npos)
            return result;
        version.remove_prefix(dot + 1);
    }
}

}

bool validName(std::string_view name)
{
    return name.size() <= 128 && name.find_first_not_of('.') == 0
        && only(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-");
}

bool validVersion(std::string_view version)
{
    if (version.size() > 64)
        return false;
    while (true) {
        const auto dot = version.find('.');
        const auto part = version.substr(0, dot);
        if (part.size() > 9 || !only(part, Digits))
            return false;
        if (dot == version.npos)
            return true;
        version.remove_prefix(dot + 1);
    }
}

int compareVersions(std::string_view a, std::string_view b)
{
    auto x = parts(a), y = parts(b);
    x.resize(std::max(x.size(), y.size()));
    y.resize(x.size());
    return x < y ? -1 : x > y ? 1 : 0;
}

std::optional<Feed> parseFeed(std::string_view text)
{
    std::map<std::string, std::string, std::less<>> values;
    bool first = true;
    while (!text.empty()) {
        const auto end = text.find('\n');
        auto line = text.substr(0, end);
        text.remove_prefix(end == text.npos ? text.size() : end + 1);
        if (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);
        if (first) {
            if (line != "sigupdate 1")
                return {};
            first = false;
            continue;
        }
        if (line.empty())
            continue;
        const auto space = line.find(' ');
        if (space == line.npos || !values.emplace(line.substr(0, space), line.substr(space + 1)).second)
            return {};
    }
    Feed feed{values["app"], values["version"], values["file"], 0, values["sha512"]};
    const std::string &size = values["size"];
    if (!validName(feed.app) || !validVersion(feed.version) || !installerName(feed.file) || size.size() > 12
        || !only(size, Digits) || feed.sha512.size() != 128 || !only(feed.sha512, "0123456789abcdef"))
        return {};
    feed.size = std::stoull(size);
    if (feed.size == 0)
        return {};
    return feed;
}

std::string writeFeed(const Feed &feed)
{
    return "sigupdate 1\napp " + feed.app + "\nversion " + feed.version + "\nfile " + feed.file + "\nsize "
        + std::to_string(feed.size) + "\nsha512 " + feed.sha512 + "\n";
}

std::string toBase64(const std::vector<std::uint8_t> &data)
{
    std::string out;
    for (std::size_t i = 0; i < data.size(); i += 3) {
        const std::size_t left = std::min<std::size_t>(3, data.size() - i);
        std::uint32_t bits = 0;
        for (std::size_t j = 0; j < 3; ++j)
            bits = bits << 8 | (j < left ? data[i + j] : 0u);
        for (std::size_t j = 0; j < 4; ++j)
            out += j <= left ? Alphabet[bits >> (18 - 6 * j) & 63] : '=';
    }
    return out;
}

std::optional<std::vector<std::uint8_t>> fromBase64(std::string_view text)
{
    text = trimmed(text);
    if (text.empty() || text.size() % 4 != 0)
        return {};
    const std::size_t padding = text.back() != '=' ? 0 : text[text.size() - 2] == '=' ? 2 : 1;
    text.remove_suffix(padding);
    std::vector<std::uint8_t> out;
    std::uint32_t bits = 0;
    int count = 0;
    for (const char c : text) {
        const auto value = Alphabet.find(c);
        if (value == Alphabet.npos)
            return {};
        bits = (bits << 6 | std::uint32_t(value)) & 0xffffff;
        count += 6;
        if (count >= 8) {
            count -= 8;
            out.push_back(std::uint8_t(bits >> count));
        }
    }
    return out;
}

bool verify(std::string_view data, std::string_view signature, std::string_view publicKey)
{
    const auto sig = fromBase64(signature);
    const auto key = fromBase64(publicKey);
    return sig && key && sig->size() == 64 && key->size() == 32
        && crypto_ed25519_check(sig->data(), key->data(), reinterpret_cast<const std::uint8_t *>(data.data()), data.size()) == 0;
}

std::string Sha512::hex()
{
    std::uint8_t hash[64];
    crypto_sha512_final(&m_ctx, hash);
    std::string out;
    for (const std::uint8_t byte : hash) {
        out += "0123456789abcdef"[byte >> 4];
        out += "0123456789abcdef"[byte & 15];
    }
    return out;
}
