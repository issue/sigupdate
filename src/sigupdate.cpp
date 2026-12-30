// SPDX-FileCopyrightText: 2026 Baris Altuncay
// SPDX-License-Identifier: MIT
#include "sigupdate.h"

#include "platform.h"

#include <memory>

struct sigupdate
{
    Client client;
};

namespace {

// No exception may leave the DLL.
template<typename Function>
int guarded(Function function)
{
    try {
        return function();
    } catch (...) {
        return SIGUPDATE_ERROR_FILE;
    }
}

}

sigupdate *SIGUPDATE_CALL sigupdate_new(const char *feed_url, const char *public_key, const char *app, const char *version,
                                        const char *folder)
{
    if (!feed_url || !public_key || !app || !version)
        return nullptr;
    try {
        const auto parent = folder ? std::filesystem::u8path(folder) : std::filesystem::temp_directory_path();
        std::unique_ptr<sigupdate> u(new sigupdate{{feed_url, public_key, app, version, parent, fetchUrl}});
        return u->client.valid() ? u.release() : nullptr;
    } catch (...) {
        return nullptr;
    }
}

void SIGUPDATE_CALL sigupdate_free(sigupdate *u)
{
    delete u;
}

int SIGUPDATE_CALL sigupdate_check(sigupdate *u)
{
    return u ? guarded([&] { return u->client.check(); }) : SIGUPDATE_ERROR_USAGE;
}

const char *SIGUPDATE_CALL sigupdate_version(const sigupdate *u)
{
    return u ? u->client.feed().version.c_str() : "";
}

int SIGUPDATE_CALL sigupdate_download(sigupdate *u, sigupdate_progress progress, void *user)
{
    if (!u)
        return SIGUPDATE_ERROR_USAGE;
    return guarded([&] {
        return u->client.download([&](int percent) {
            if (progress)
                progress(user, percent);
        });
    });
}

int SIGUPDATE_CALL sigupdate_install(sigupdate *u, const char *arguments)
{
    if (!u || u->client.installer().empty())
        return SIGUPDATE_ERROR_USAGE;
    return guarded([&] {
        const int result = startInstaller(u->client.installer(), u->client.feed().sha512, arguments ? arguments : "");
        if (result == SIGUPDATE_ERROR_FILE || result == SIGUPDATE_ERROR_SIGNATURE)
            u->client.discard();
        return result;
    });
}

void SIGUPDATE_CALL sigupdate_cancel(sigupdate *u)
{
    if (u)
        u->client.cancel();
}
