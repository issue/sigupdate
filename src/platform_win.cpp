// SPDX-FileCopyrightText: 2026 Baris Altuncay
// SPDX-License-Identifier: MIT
#include "platform.h"

#include "sigupdate.h"

#include <atomic>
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

// A request whose waits end when it is cancelled. Closing a synchronous
// request from another thread isn't allowed, so it is asynchronous.
class Request
{
public:
    explicit Request(const std::atomic<bool> &cancelled) : m_cancelled(cancelled) {}
    Request(const Request &) = delete;
    Request &operator=(const Request &) = delete;
    ~Request()
    {
        if (!m_request)
            return;
        WinHttpCloseHandle(m_request);
        // Until then WinHTTP may still use this object and the buffer.
        WaitForSingleObject(m_closed.get(), INFINITE);
    }

    bool open(HINTERNET connection, const wchar_t *path, DWORD flags)
    {
        if (!m_done || !m_closed)
            return false;
        const HINTERNET request = WinHttpOpenRequest(connection, L"GET", path, nullptr, WINHTTP_NO_REFERER,
                                                     WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
        if (!request)
            return false;
        DWORD_PTR context = reinterpret_cast<DWORD_PTR>(this);
        if (!WinHttpSetOption(request, WINHTTP_OPTION_CONTEXT_VALUE, &context, sizeof(context))
            || WinHttpSetStatusCallback(request, callback, WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS | WINHTTP_CALLBACK_FLAG_HANDLES, 0)
                == WINHTTP_INVALID_STATUS_CALLBACK) {
            WinHttpCloseHandle(request);
            return false;
        }
        m_request = request;
        return true;
    }
    HINTERNET get() const { return m_request; }

    bool send()
    {
        return wait(WinHttpSendRequest(m_request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0,
                                       reinterpret_cast<DWORD_PTR>(this)))
            && wait(WinHttpReceiveResponse(m_request, nullptr));
    }
    bool read()
    {
        m_size = 0;
        return wait(WinHttpReadData(m_request, m_buffer.data(), DWORD(m_buffer.size()), nullptr));
    }
    const char *data() const { return m_buffer.data(); }
    std::size_t size() const { return m_size; }

private:
    static void CALLBACK callback(HINTERNET, DWORD_PTR context, DWORD status, void *, DWORD size)
    {
        auto *self = reinterpret_cast<Request *>(context);
        if (!self)
            return;
        switch (status) {
        case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING:
            SetEvent(self->m_closed.get());
            return;
        case WINHTTP_CALLBACK_STATUS_READ_COMPLETE:
            self->m_size = size;
            break;
        case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
            self->m_failed = true;
            break;
        case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
        case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
            break;
        default:
            return;
        }
        SetEvent(self->m_done.get());
    }
    bool wait(BOOL started)
    {
        if (!started)
            return false;
        while (WaitForSingleObject(m_done.get(), 100) == WAIT_TIMEOUT) {
            if (m_cancelled)
                return false;
        }
        return !m_failed && !m_cancelled;
    }

    const std::atomic<bool> &m_cancelled;
    std::unique_ptr<void, CloseFile> m_done{CreateEventW(nullptr, FALSE, FALSE, nullptr)};
    std::unique_ptr<void, CloseFile> m_closed{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    std::string m_buffer = std::string(64 * 1024, '\0');
    HINTERNET m_request = nullptr;
    std::atomic<std::size_t> m_size{0};
    std::atomic<bool> m_failed{false};
};

// Where an open file really is, whatever links the path to it went through.
std::wstring realPath(HANDLE file)
{
    std::wstring path(32768, L'\0');
    const DWORD size = GetFinalPathNameByHandleW(file, path.data(), DWORD(path.size()), FILE_NAME_NORMALIZED);
    if (size == 0 || size >= path.size())
        return {};
    path.resize(size);
    // ShellExecute doesn't take this form.
    if (path.compare(0, 8, L"\\\\?\\UNC\\") == 0)
        return L"\\\\" + path.substr(8);
    if (path.compare(0, 4, L"\\\\?\\") == 0)
        return path.substr(4);
    return path;
}

std::wstring wide(const std::string &text)
{
    const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(), int(text.size()), nullptr, 0);
    std::wstring out(std::size_t(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), int(text.size()), out.data(), size);
    return out;
}

}

bool fetchUrl(const std::string &url, const Sink &sink, const std::atomic<bool> &cancelled)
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
                                       WINHTTP_NO_PROXY_BYPASS, WINHTTP_FLAG_ASYNC));
    if (!session || !WinHttpSetTimeouts(session.get(), 15000, 15000, 15000, 15000))
        return false;
    const Internet connection(WinHttpConnect(session.get(), host, parts.nPort, 0));
    if (!connection)
        return false;
    Request request(cancelled);
    if (!request.open(connection.get(), parts.lpszUrlPath,
                      WINHTTP_FLAG_REFRESH | (parts.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0))
        || !request.send())
        return false;
    DWORD status = 0;
    DWORD size = sizeof(status);
    if (!WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                             &status, &size, WINHTTP_NO_HEADER_INDEX)
        || status != 200)
        return false;
    while (request.read()) {
        if (request.size() == 0)
            return true;
        if (!sink(request.data(), request.size()))
            return false;
    }
    return false;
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

    const std::wstring checked = realPath(handle);
    if (checked.empty())
        return SIGUPDATE_ERROR_FILE;
    const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    const std::wstring wideArguments = wide(arguments);
    SHELLEXECUTEINFOW info = {};
    info.cbSize = sizeof(info);
    info.fMask = SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC;
    info.lpFile = checked.c_str();
    info.lpParameters = wideArguments.c_str();
    info.nShow = SW_SHOWNORMAL;
    const bool started = ShellExecuteExW(&info);
    if (SUCCEEDED(com))
        CoUninitialize();
    return started ? SIGUPDATE_OK : SIGUPDATE_ERROR_START;
}
