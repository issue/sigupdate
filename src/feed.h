// SPDX-FileCopyrightText: 2026 Baris Altuncay
// SPDX-License-Identifier: MIT
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <monocypher-ed25519.h>

// The signed text that names the newest version:
//   sigupdate 1
//   app example
//   version 1.2.0
//   file example-1.2.0.exe
//   size 123456
//   sha512 <128 hex digits>
struct Feed
{
    std::string app;
    std::string version;
    std::string file;
    std::uint64_t size = 0;
    std::string sha512;
};

std::optional<Feed> parseFeed(std::string_view text);
std::string writeFeed(const Feed &feed);

bool validName(std::string_view name);
bool validVersion(std::string_view version);
// < 0, 0 or > 0. Both have to be valid.
int compareVersions(std::string_view a, std::string_view b);

std::string toBase64(const std::vector<std::uint8_t> &data);
std::optional<std::vector<std::uint8_t>> fromBase64(std::string_view text);

bool verify(std::string_view data, std::string_view signature, std::string_view publicKey);

class Sha512
{
public:
    Sha512() { crypto_sha512_init(&m_ctx); }
    void add(const void *data, std::size_t size) { crypto_sha512_update(&m_ctx, static_cast<const std::uint8_t *>(data), size); }
    std::string hex();

private:
    crypto_sha512_ctx m_ctx;
};
