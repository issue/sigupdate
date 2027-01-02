// SPDX-FileCopyrightText: 2026 Baris Altuncay
// SPDX-License-Identifier: MIT
#include "client.h"

#include "sigupdate.h"

#include <chrono>
#include <fstream>
#include <random>

namespace {

constexpr std::size_t MaxText = 64 * 1024;

bool startsWith(const std::string &text, std::string_view start)
{
    return text.compare(0, start.size(), start) == 0;
}

// http only on this computer, for tests.
bool validUrl(const std::string &url)
{
    if (url.find_first_of("?#@\\ ") != url.npos || url.back() == '/')
        return false;
    for (const std::string_view start : {"https://", "http://127.0.0.1:", "http://localhost:"}) {
        if (startsWith(url, start))
            return url.find('/', start.size()) != url.npos;
    }
    return false;
}

}

Client::Client(std::string feedUrl, std::string publicKey, std::string app, std::string version,
               const std::filesystem::path &folder, Fetch fetch)
    : m_feedUrl(std::move(feedUrl)), m_publicKey(std::move(publicKey)), m_app(std::move(app)), m_version(std::move(version)),
      m_parent(folder), m_fetch(std::move(fetch))
{
}

bool Client::valid() const
{
    const auto key = fromBase64(m_publicKey);
    return !m_feedUrl.empty() && validUrl(m_feedUrl) && key && key->size() == 32 && validName(m_app) && validVersion(m_version);
}

// What earlier runs left. Newer ones may belong to another running copy.
void Client::removeOldFolders() const
{
    // Compared as the system has them: not every name on Windows converts to UTF-8.
    const auto start = std::filesystem::path("sigupdate-" + m_app + "-").native();
    const auto digits = std::filesystem::path("0123456789abcdef").native();
    const auto limit = std::filesystem::file_time_type::clock::now() - std::chrono::hours(24);
    std::error_code error;
    std::filesystem::directory_iterator it(m_parent, error);
    for (; !error && it != std::filesystem::directory_iterator(); it.increment(error)) {
        const auto name = it->path().filename().native();
        std::error_code ignored;
        const auto time = it->last_write_time(ignored);
        if (name.compare(0, start.size(), start) == 0 && name.size() == start.size() + 16
            && name.find_first_not_of(digits, start.size()) == name.npos && !ignored && time < limit)
            std::filesystem::remove_all(it->path(), ignored);
    }
}

bool Client::makeFolder()
{
    std::random_device random;
    std::string name = "sigupdate-" + m_app + "-";
    for (int i = 0; i < 16; ++i)
        name += "0123456789abcdef"[random() & 15];
    std::error_code error;
    std::filesystem::create_directories(m_parent, error);
    // False if it is already there, so nobody can prepare it.
    if (!std::filesystem::create_directory(m_parent / name, error))
        return false;
    m_folder = m_parent / name;
    return true;
}

void Client::discard()
{
    m_downloaded = false;
    std::error_code ignored;
    if (!m_folder.empty())
        std::filesystem::remove_all(m_folder, ignored);
    m_folder.clear();
}

int Client::fetchText(const std::string &url, std::string &text)
{
    const bool ok = !m_cancelled && m_fetch(url, [&](const char *data, std::size_t size) {
        if (m_cancelled || text.size() + size > MaxText)
            return false;
        text.append(data, size);
        return true;
    }, m_cancelled);
    return m_cancelled ? SIGUPDATE_CANCELLED : ok ? SIGUPDATE_OK : SIGUPDATE_ERROR_NETWORK;
}

int Client::check()
{
    discard();
    m_feed = {};
    removeOldFolders();

    std::string text, signature;
    if (const int result = fetchText(m_feedUrl, text))
        return result;
    if (const int result = fetchText(m_feedUrl + ".sig", signature))
        return result;
    if (!verify(text, signature, m_publicKey))
        return SIGUPDATE_ERROR_SIGNATURE;
    const auto feed = parseFeed(text);
    if (!feed || feed->app != m_app)
        return SIGUPDATE_ERROR_FEED;
    if (compareVersions(feed->version, m_version) <= 0)
        return SIGUPDATE_NO_UPDATE;
    m_feed = *feed;
    return SIGUPDATE_OK;
}

int Client::download(const std::function<void(int)> &progress)
{
    if (m_feed.file.empty())
        return SIGUPDATE_ERROR_USAGE;
    if (m_cancelled)
        return SIGUPDATE_CANCELLED;
    if (m_downloaded)
        return SIGUPDATE_OK;
    if (!makeFolder())
        return SIGUPDATE_ERROR_FILE;
    const auto path = m_folder / m_feed.file;
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) {
        discard();
        return SIGUPDATE_ERROR_FILE;
    }

    Sha512 hash;
    std::uint64_t received = 0;
    int percent = -1;
    bool tooLong = false;
    const bool fetched = m_fetch(m_feedUrl.substr(0, m_feedUrl.rfind('/') + 1) + m_feed.file, [&](const char *data, std::size_t size) {
        tooLong = size > m_feed.size - received;
        if (m_cancelled || tooLong)
            return false;
        hash.add(data, size);
        received += size;
        file.write(data, std::streamsize(size));
        if (const int now = int(received * 100 / m_feed.size); progress && now != percent)
            progress(percent = now);
        return bool(file);
    }, m_cancelled);
    file.flush();
    const bool written = bool(file);
    file.close();

    const int result = m_cancelled ? SIGUPDATE_CANCELLED
        : !written                 ? SIGUPDATE_ERROR_FILE
        : tooLong                  ? SIGUPDATE_ERROR_SIGNATURE
        : !fetched                 ? SIGUPDATE_ERROR_NETWORK
        : received != m_feed.size || hash.hex() != m_feed.sha512 ? SIGUPDATE_ERROR_SIGNATURE
                                                                  : SIGUPDATE_OK;
    m_downloaded = result == SIGUPDATE_OK;
    if (!m_downloaded)
        discard();
    return result;
}
