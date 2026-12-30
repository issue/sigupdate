// SPDX-FileCopyrightText: 2026 Baris Altuncay
// SPDX-License-Identifier: MIT
#pragma once

#include "feed.h"

#include <atomic>
#include <filesystem>
#include <functional>

// Gives the body of a url to sink in pieces, which returns false to stop.
// False if anything went wrong or cancelled was set.
using Sink = std::function<bool(const char *data, std::size_t size)>;
using Fetch = std::function<bool(const std::string &url, const Sink &sink, const std::atomic<bool> &cancelled)>;

class Client
{
public:
    Client(std::string feedUrl, std::string publicKey, std::string app, std::string version,
           const std::filesystem::path &folder, Fetch fetch);

    bool valid() const;
    int check();
    int download(const std::function<void(int)> &progress);
    // The installer that download() checked, else empty.
    std::filesystem::path installer() const { return m_downloaded ? m_folder / m_feed.file : std::filesystem::path(); }
    const Feed &feed() const { return m_feed; }
    // Deletes the installer, so download() gets it again.
    void discard();
    void cancel() { m_cancelled = true; }

private:
    int fetchText(const std::string &url, std::string &text);
    void removeOldFolders() const;
    bool makeFolder();

    std::string m_feedUrl;
    std::string m_publicKey;
    std::string m_app;
    std::string m_version;
    std::filesystem::path m_parent;
    std::filesystem::path m_folder;
    Fetch m_fetch;
    Feed m_feed;
    bool m_downloaded = false;
    std::atomic<bool> m_cancelled{false};
};
