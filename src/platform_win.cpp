// SPDX-FileCopyrightText: 2026 Baris Altuncay
// SPDX-License-Identifier: MIT
#include "platform.h"

#include "sigupdate.h"

#include <memory>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <objbase.h>
#include <shellapi.h>
#include <winhttp.h>

namespace {

struct CloseInternet
{
    void operator()(void *handle) const { WinHttpCloseHandle(handle); }
};
using Internet = std::unique_ptr<void, CloseInternet>;

struct CloseFile
{
    void operator()(void *handle) const { CloseHandle(handle); }
};

std::wstring wide(const std::string &text)
{
    const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(), int(text.size()), nullptr, 0);
    std::wstring out(std::size_t(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), int(text.size()), out.data(), size);
    return out;
}

}

bool fetchUrl(const std::string &url, const Sink &sink)
{
    const std::wstring address = wide(url);
    wchar_t host[256];
    URL_COMPONENTS parts = {};
    parts.dwStructSize = sizeof(parts);
    parts.lpszHostName = host;
    parts.dwHostNameLength = 256;
    parts.dwUrlPathLength = DWORD(-1);
    if (!WinHttpCrackUrl(address.c_str(), 0, 0, &parts))
        return false;

    const Internet session(WinHttpOpen(L"sigupdate", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME,
                                       WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session || !WinHttpSetTimeouts(session.get(), 15000, 15000, 15000, 15000))
        return false;
    const Internet connection(WinHttpConnect(session.get(), host, parts.nPort, 0));
    if (!connection)
        return false;
    const Internet request(WinHttpOpenRequest(connection.get(), L"GET", parts.lpszUrlPath, nullptr, WINHTTP_NO_REFERER,
                                              WINHTTP_DEFAULT_ACCEPT_TYPES,
                                              WINHTTP_FLAG_REFRESH
                                                  | (parts.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0)));
    if (!request || !WinHttpSendRequest(request.get(), WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0)
        || !WinHttpReceiveResponse(request.get(), nullptr))
        return false;
    DWORD status = 0;
    DWORD size = sizeof(status);
    if (!WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                             &status, &size, WINHTTP_NO_HEADER_INDEX)
        || status != 200)
        return false;
    std::string buffer(64 * 1024, '\0');
    while (true) {
        DWORD read = 0;
        if (!WinHttpReadData(request.get(), buffer.data(), DWORD(buffer.size()), &read))
            return false;
        if (read == 0)
            return true;
        if (!sink(buffer.data(), read))
            return false;
    }
}

int startInstaller(const std::filesystem::path &path, const std::string &sha512, const std::string &arguments)
{
    // Open until it has started, so nobody can change it after the check.
    const HANDLE handle = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (handle == INVALID_HANDLE_VALUE)
        return SIGUPDATE_ERROR_FILE;
    const std::unique_ptr<void, CloseFile> file(handle);
    Sha512 hash;
    std::string buffer(64 * 1024, '\0');
    DWORD read = 0;
    do {
        if (!ReadFile(handle, buffer.data(), DWORD(buffer.size()), &read, nullptr))
            return SIGUPDATE_ERROR_FILE;
        hash.add(buffer.data(), read);
    } while (read > 0);
    if (hash.hex() != sha512)
        return SIGUPDATE_ERROR_SIGNATURE;

    const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    const std::wstring wideArguments = wide(arguments);
    SHELLEXECUTEINFOW info = {};
    info.cbSize = sizeof(info);
    info.fMask = SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC;
    info.lpFile = path.c_str();
    info.lpParameters = wideArguments.c_str();
    info.nShow = SW_SHOWNORMAL;
    const bool started = ShellExecuteExW(&info);
    if (SUCCEEDED(com))
        CoUninitialize();
    return started ? SIGUPDATE_OK : SIGUPDATE_ERROR_START;
}
