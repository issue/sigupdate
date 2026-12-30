// SPDX-FileCopyrightText: 2026 Baris Altuncay
// SPDX-License-Identifier: MIT
#include "feed.h"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>

#ifdef _WIN32
#include <windows.h>

#include <bcrypt.h>
#include <sddl.h>
#else
#include <sys/stat.h>
#endif

namespace {

const char *Usage = R"(sigupdate-tool keygen KEYFILE
    Makes a key, writes the private one to KEYFILE and prints the public one.
sigupdate-tool feed APP VERSION INSTALLER FEED
    Writes the feed for an installer.
sigupdate-tool sign KEYFILE FEED
    Writes the signature to FEED.sig.
sigupdate-tool verify PUBLICKEY FEED
    Checks FEED, FEED.sig and the installer next to them.
)";

int fail(const std::string &text)
{
    std::cerr << text << '\n';
    return 1;
}

std::optional<std::string> readFile(const std::string &path)
{
    std::ifstream file(path, std::ios::binary);
    if (!file)
        return {};
    return std::string(std::istreambuf_iterator<char>(file), {});
}

bool writeFile(const std::string &path, const std::string &text)
{
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    file << text;
    return bool(file.flush());
}

// A new file that only this user can read.
bool writeKey(const std::string &path, const std::string &text)
{
#ifdef _WIN32
    SECURITY_ATTRIBUTES attributes = {sizeof(attributes), nullptr, FALSE};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA("D:P(A;;FA;;;OW)", SDDL_REVISION_1, &attributes.lpSecurityDescriptor, nullptr))
        return false;
    const HANDLE file = CreateFileA(path.c_str(), GENERIC_WRITE, 0, &attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    LocalFree(attributes.lpSecurityDescriptor);
    if (file == INVALID_HANDLE_VALUE)
        return false;
    DWORD written = 0;
    const bool ok = WriteFile(file, text.data(), DWORD(text.size()), &written, nullptr) && written == text.size();
    CloseHandle(file);
    return ok;
#else
    umask(077);
    return writeFile(path, text);
#endif
}

bool randomBytes(std::vector<std::uint8_t> &out)
{
#ifdef _WIN32
    return BCryptGenRandom(nullptr, out.data(), ULONG(out.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#else
    std::ifstream random("/dev/urandom", std::ios::binary);
    return bool(random.read(reinterpret_cast<char *>(out.data()), std::streamsize(out.size())));
#endif
}

bool hashFile(const std::filesystem::path &path, Feed &feed)
{
    std::ifstream file(path, std::ios::binary);
    if (!file)
        return false;
    Sha512 hash;
    feed.size = 0;
    std::string buffer(1024 * 1024, '\0');
    while (file.read(buffer.data(), std::streamsize(buffer.size())), file.gcount() > 0) {
        hash.add(buffer.data(), std::size_t(file.gcount()));
        feed.size += std::uint64_t(file.gcount());
    }
    feed.sha512 = hash.hex();
    return file.eof();
}

int keygen(const std::string &path)
{
    if (std::filesystem::exists(path))
        return fail(path + " is already there");
    std::vector<std::uint8_t> seed(32), secret(64), key(32);
    if (!randomBytes(seed))
        return fail("No random numbers");
    const std::string text = toBase64(seed) + '\n';
    if (!writeKey(path, text))
        return fail("Can't write " + path);
    crypto_ed25519_key_pair(secret.data(), key.data(), seed.data());
    std::cout << toBase64(key) << '\n';
    return 0;
}

int makeFeed(const std::string &app, const std::string &version, const std::string &installer, const std::string &out)
{
    Feed feed{app, version, std::filesystem::path(installer).filename().string(), 0, {}};
    if (!hashFile(installer, feed))
        return fail("Can't read " + installer);
    const std::string text = writeFeed(feed);
    if (!parseFeed(text))
        return fail("The app, the version or the name of the installer is not allowed");
    if (const auto old = readFile(out); old && !parseFeed(*old))
        return fail(out + " is already there and is not a feed");
    return writeFile(out, text) ? 0 : fail("Can't write " + out);
}

int sign(const std::string &keyFile, const std::string &path)
{
    const auto text = readFile(path);
    if (!text || !parseFeed(*text))
        return fail(path + " is not a feed");
    auto seed = fromBase64(readFile(keyFile).value_or(""));
    if (!seed || seed->size() != 32)
        return fail(keyFile + " is not a key");
    std::vector<std::uint8_t> secret(64), key(32), signature(64);
    crypto_ed25519_key_pair(secret.data(), key.data(), seed->data());
    crypto_ed25519_sign(signature.data(), secret.data(), reinterpret_cast<const std::uint8_t *>(text->data()), text->size());
    return writeFile(path + ".sig", toBase64(signature) + '\n') ? 0 : fail("Can't write " + path + ".sig");
}

int check(const std::string &key, const std::string &path)
{
    const auto text = readFile(path);
    const auto signature = readFile(path + ".sig");
    if (!text || !signature || !verify(*text, *signature, key))
        return fail("The signature is wrong");
    const auto feed = parseFeed(*text);
    if (!feed)
        return fail(path + " is not a feed");
    Feed found;
    if (!hashFile(std::filesystem::path(path).replace_filename(feed->file), found) || found.size != feed->size
        || found.sha512 != feed->sha512)
        return fail(feed->file + " is missing or was changed");
    std::cout << feed->app << ' ' << feed->version << " is fine\n";
    return 0;
}

}

int main(int argc, char **argv)
{
    const std::vector<std::string> a(argv + 1, argv + argc);
    if (a.size() == 2 && a[0] == "keygen")
        return keygen(a[1]);
    if (a.size() == 5 && a[0] == "feed")
        return makeFeed(a[1], a[2], a[3], a[4]);
    if (a.size() == 3 && a[0] == "sign")
        return sign(a[1], a[2]);
    if (a.size() == 3 && a[0] == "verify")
        return check(a[1], a[2]);
    std::cerr << Usage;
    return 2;
}
