// SPDX-FileCopyrightText: 2026 Baris Altuncay
// SPDX-License-Identifier: MIT
#include "client.h"
#include "sigupdate.h"

#include <chrono>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <map>

namespace {

int failures = 0;

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            std::printf("%s:%d: %s\n", __FILE__, __LINE__, #condition); \
            ++failures; \
        } \
    } while (false)

struct Key
{
    std::vector<std::uint8_t> secret = std::vector<std::uint8_t>(64);
    std::string publicKey;

    explicit Key(std::uint8_t start)
    {
        std::vector<std::uint8_t> seed(32, start), key(32);
        crypto_ed25519_key_pair(secret.data(), key.data(), seed.data());
        publicKey = toBase64(key);
    }
    std::string sign(const std::string &text) const
    {
        std::vector<std::uint8_t> signature(64);
        crypto_ed25519_sign(signature.data(), secret.data(), reinterpret_cast<const std::uint8_t *>(text.data()), text.size());
        return toBase64(signature) + "\n";
    }
};

std::string sha512(const std::string &data)
{
    Sha512 hash;
    hash.add(data.data(), data.size());
    return hash.hex();
}

// A server with files, and a client of version 1.9.0.
struct Setup
{
    Key key{1};
    std::string installer = std::string(100000, 'i');
    Feed feed{"example", "1.10.0", "example-1.10.0.exe", installer.size(), sha512(installer)};
    std::map<std::string, std::string> files;
    int installerRequests = 0;
    std::filesystem::path folder = std::filesystem::temp_directory_path() / "sigupdate-test";
    Client client{"https://example.org/updates/feed", key.publicKey, "example", "1.9.0", folder,
                  [this](const std::string &url, const Sink &sink, const std::atomic<bool> &) { return fetch(url, sink); }};

    Setup()
    {
        files["example-1.10.0.exe"] = installer;
        serve(writeFeed(feed));
    }
    ~Setup() { std::filesystem::remove_all(folder); }

    void serve(const std::string &text)
    {
        files["feed"] = text;
        files["feed.sig"] = key.sign(text);
    }
    bool fetch(const std::string &url, const Sink &sink)
    {
        const std::string start = "https://example.org/updates/";
        CHECK(url.compare(0, start.size(), start) == 0);
        const auto file = files.find(url.substr(start.size()));
        installerRequests += url.find(".exe") != url.npos;
        if (file == files.end())
            return false;
        for (std::size_t i = 0; i < file->second.size(); i += 1000) {
            if (!sink(file->second.data() + i, std::min<std::size_t>(1000, file->second.size() - i)))
                return false;
        }
        return true;
    }
    bool folderEmpty() const { return !std::filesystem::exists(folder) || std::filesystem::is_empty(folder); }
};

void downloads()
{
    Setup s;
    CHECK(s.client.valid());
    CHECK(s.client.download({}) == SIGUPDATE_ERROR_USAGE);
    CHECK(s.client.check() == SIGUPDATE_OK);
    CHECK(s.client.feed().version == "1.10.0");
    CHECK(s.installerRequests == 0);
    int last = -1;
    CHECK(s.client.download([&](int percent) {
        CHECK(percent > last);
        last = percent;
    }) == SIGUPDATE_OK);
    CHECK(last == 100);
    std::ifstream file(s.client.installer(), std::ios::binary);
    CHECK(std::string(std::istreambuf_iterator<char>(file), {}) == s.installer);
    file.close();
    CHECK(s.client.download({}) == SIGUPDATE_OK);
    CHECK(s.installerRequests == 1);
    CHECK(s.client.check() == SIGUPDATE_OK);
    CHECK(s.client.installer().empty() && s.folderEmpty());
}

void wrongSignatures()
{
    Setup s;
    const std::string good = s.files["feed.sig"];
    for (const std::string &signature : {Key(2).sign(s.files["feed"]), s.key.sign("something else"), std::string(), std::string("<html>"),
                                         toBase64(std::vector<std::uint8_t>(64)), good.substr(0, 80)}) {
        s.files["feed.sig"] = signature;
        CHECK(s.client.check() == SIGUPDATE_ERROR_SIGNATURE);
        CHECK(s.client.download({}) == SIGUPDATE_ERROR_USAGE);
    }
    s.files["feed.sig"] = good;
    s.files["feed"].replace(s.files["feed"].find("1.10.0"), 6, "1.11.0");
    CHECK(s.client.check() == SIGUPDATE_ERROR_SIGNATURE);
    CHECK(s.client.feed().version.empty());
}

void changedInstaller()
{
    for (const std::string &data : {std::string(100000, 'x'), std::string(99999, 'i'), std::string(100001, 'i'), std::string()}) {
        Setup s;
        s.files["example-1.10.0.exe"] = data;
        CHECK(s.client.check() == SIGUPDATE_OK);
        CHECK(s.client.download({}) == SIGUPDATE_ERROR_SIGNATURE);
        CHECK(s.client.installer().empty() && s.folderEmpty());
    }
}

void otherVersions()
{
    Setup s;
    for (const char *version : {"1.9.0", "1.9", "1.8.99", "0.10"}) {
        s.feed.version = version;
        s.serve(writeFeed(s.feed));
        CHECK(s.client.check() == SIGUPDATE_NO_UPDATE);
        CHECK(s.client.download({}) == SIGUPDATE_ERROR_USAGE);
    }
    s.feed.version = "1.9.0.1";
    s.serve(writeFeed(s.feed));
    CHECK(s.client.check() == SIGUPDATE_OK);
    CHECK(compareVersions("1.2", "1.2.0") == 0);
    CHECK(compareVersions("2", "10") < 0);
    for (const char *version : {"", "1.", ".1", "1..2", "v1", "1.2-beta", "-1", "9999999999"})
        CHECK(!validVersion(version));
}

void badFeeds()
{
    Setup s;
    const std::string good = writeFeed(s.feed);
    const auto changed = [&](const std::string &from, const std::string &to) {
        std::string text = good;
        return text.replace(text.find(from), from.size(), to);
    };
    for (const std::string &text : {
             std::string(), changed("sigupdate 1", "sigupdate 2"), changed("app example\n", ""), changed("app example", "app other"),
             changed("example-1.10.0.exe", "../example.exe"), changed("example-1.10.0.exe", "a/b.exe"),
             changed("example-1.10.0.exe", "a\\b.exe"), changed("example-1.10.0.exe", "example.bat"), changed("example-1.10.0.exe", "example.msi"),
             changed("example-1.10.0.exe", ".exe"), changed("size 100000", "size 0"), changed("size 100000", "size -1"),
             changed("size 100000", "size 9999999999999"), changed("sha512 ", "sha512 a"), changed("version 1.10.0", "version new"),
             good + "version 3.0\n", good + "word\n", good.substr(0, good.size() - 10)}) {
        s.serve(text);
        CHECK(s.client.check() == SIGUPDATE_ERROR_FEED);
    }
    s.serve(good + "notes for later versions\n");
    CHECK(s.client.check() == SIGUPDATE_OK);
    s.serve(good + std::string(70000, '\n'));
    CHECK(s.client.check() == SIGUPDATE_ERROR_NETWORK);
}

void network()
{
    Setup s;
    s.files.erase("example-1.10.0.exe");
    CHECK(s.client.check() == SIGUPDATE_OK);
    CHECK(s.client.download({}) == SIGUPDATE_ERROR_NETWORK);
    CHECK(s.folderEmpty());
    s.files["example-1.10.0.exe"] = s.installer;
    CHECK(s.client.download({}) == SIGUPDATE_OK);
    s.files.erase("feed.sig");
    CHECK(s.client.check() == SIGUPDATE_ERROR_NETWORK);
}

void cancel()
{
    Setup s;
    CHECK(s.client.check() == SIGUPDATE_OK);
    CHECK(s.client.download([&](int percent) {
        if (percent == 50)
            s.client.cancel();
    }) == SIGUPDATE_CANCELLED);
    CHECK(s.client.installer().empty() && s.folderEmpty());
    CHECK(s.client.download({}) == SIGUPDATE_CANCELLED);
    CHECK(s.client.check() == SIGUPDATE_CANCELLED);

    Setup before;
    before.client.cancel();
    CHECK(before.client.check() == SIGUPDATE_CANCELLED);
}

void folders()
{
    Setup s;
    const auto old = s.folder / "sigupdate-example-0123456789abcdef";
    const auto recent = s.folder / "sigupdate-example-0123456789abcdee";
    const auto other = s.folder / "sigupdate-example-app-0123456789abcdef";
    for (const auto &path : {old, recent, other})
        std::filesystem::create_directories(path);
    for (const auto &path : {old, other})
        std::filesystem::last_write_time(path, std::filesystem::file_time_type::clock::now() - std::chrono::hours(48));
#ifdef _WIN32
    // Half a surrogate pair, which has no UTF-8 form.
    const auto odd = s.folder / L"\xD800.txt";
    std::ofstream(odd).put('x');
    CHECK(std::filesystem::exists(odd));
#endif
    CHECK(s.client.check() == SIGUPDATE_OK);
    CHECK(!std::filesystem::exists(old) && std::filesystem::exists(recent) && std::filesystem::exists(other));

    // Two copies of the app don't get in each other's way.
    Client second("https://example.org/updates/feed", s.key.publicKey, "example", "1.9.0", s.folder,
                  [&](const std::string &url, const Sink &sink, const std::atomic<bool> &) { return s.fetch(url, sink); });
    CHECK(s.client.download({}) == SIGUPDATE_OK);
    CHECK(second.check() == SIGUPDATE_OK && second.download({}) == SIGUPDATE_OK);
    CHECK(s.client.installer() != second.installer());
    CHECK(std::filesystem::exists(s.client.installer()) && std::filesystem::exists(second.installer()));

    s.client.discard();
    CHECK(s.client.installer().empty());
    CHECK(s.client.download({}) == SIGUPDATE_OK);
    CHECK(std::filesystem::exists(s.client.installer()));
}

void arguments()
{
    const std::string key = Key(1).publicKey;
    const auto valid = [&](const char *url, const std::string &publicKey = {}, const char *app = "example", const char *version = "1.0") {
        return Client(url, publicKey.empty() ? key : publicKey, app, version, ".", {}).valid();
    };
    CHECK(valid("https://example.org/feed"));
    CHECK(valid("http://127.0.0.1:8000/feed"));
    for (const char *url : {"", "http://example.org/feed", "http://127.0.0.1.example.org/feed", "http://localhost:80@example.org/feed", "https://example.org",
                            "https://example.org/", "https://example.org/feed?a=b", "ftp://example.org/feed", "feed"})
        CHECK(!valid(url));
    CHECK(!valid("https://example.org/feed", "abcd"));
    CHECK(!valid("https://example.org/feed", {}, "../x"));
    CHECK(!valid("https://example.org/feed", {}, "..", "1.0"));
    CHECK(!valid("https://example.org/feed", {}, "example", "beta"));
}

void knownValues()
{
    // RFC 8032, 7.1, test 1.
    const std::vector<std::uint8_t> key{0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
                                        0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a};
    const std::vector<std::uint8_t> signature{
        0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a, 0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5,
        0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55, 0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70,
        0x1c, 0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b};
    CHECK(verify("", toBase64(signature), toBase64(key)));
    CHECK(!verify("x", toBase64(signature), toBase64(key)));
    CHECK(sha512("abc").substr(0, 16) == "ddaf35a193617aba");
    CHECK(toBase64({'a'}) == "YQ==" && toBase64({'a', 'b'}) == "YWI=" && toBase64({'a', 'b', 'c'}) == "YWJj");
    CHECK(fromBase64("YWI=\n") == std::vector<std::uint8_t>({'a', 'b'}));
    for (const char *text : {"", "=", "====", "Y===", "YQ=a", "Y Q=", "YQ"})
        CHECK(!fromBase64(text));
}

}

int main()
{
    downloads();
    wrongSignatures();
    changedInstaller();
    otherVersions();
    badFeeds();
    network();
    cancel();
    folders();
    arguments();
    knownValues();
    std::printf(failures ? "%d checks failed\n" : "All checks passed\n", failures);
    return failures ? 1 : 0;
}
