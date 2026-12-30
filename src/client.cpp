// SPDX-FileCopyrightText: 2026 Baris Altuncay
// SPDX-License-Identifier: MIT
#include "client.h"

#include "sigupdate.h"

#include <fstream>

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
      m_folder(folder / ("sigupdate-" + m_app)), m_fetch(std::move(fetch))
{
}

bool Client::valid() const
{
    const auto key = fromBase64(m_publicKey);
    return !m_feedUrl.empty() && validUrl(m_feedUrl) && key && key->size() == 32 && validName(m_app) && validVersion(m_version);
}

int Client::fetchText(const std::string &url, std::string &text)
{
    const bool ok = m_fetch(url, [&](const char *data, std::size_t size) {
        if (m_cancelled || text.size() + size > MaxText)
            return false;
        text.append(data, size);
        return true;
    });
    return m_cancelled ? SIGUPDATE_CANCELLED : ok ? SIGUPDATE_OK : SIGUPDATE_ERROR_NETWORK;
}

int Client::check()
{
    m_cancelled = false;
    m_downloaded = false;
    m_feed = {};
    std::error_code ignored;
    std::filesystem::remove_all(m_folder, ignored);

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
    if (m_downloaded)
        return SIGUPDATE_OK;
    std::error_code error;
    std::filesystem::create_directories(m_folder, error);
    const auto path = m_folder / m_feed.file;
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file)
        return SIGUPDATE_ERROR_FILE;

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
    });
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
        std::filesystem::remove(path, error);
    return result;
}
