#include "common.h"

#include <algorithm>
#include <cstdio>
#include <cstring>

#include <bcrypt.h>
#include <dpapi.h>
#include <psa/crypto.h>
#include <shlobj.h>

std::string win_error_message(DWORD err) {
    if (err == 0) err = ERROR_GEN_FAILURE;
    LPWSTR buf = nullptr;
    DWORD n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, err,
                             0, reinterpret_cast<LPWSTR>(&buf), 0, nullptr);
    std::wstring msg = (n && buf) ? std::wstring(buf, n) : L"unknown error";
    if (buf) LocalFree(buf);
    while (!msg.empty() && (msg.back() == L'\r' || msg.back() == L'\n' || msg.back() == L' ' || msg.back() == L'.')) msg.pop_back();
    return wide_to_utf8(msg);
}

void throw_win32(const std::string& code, const std::string& context, DWORD err) {
    if (err == 0) err = GetLastError();
    throw vb_error(code, context + ": " + win_error_message(err) + " (win32=" + std::to_string(err) + ")");
}

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) throw vb_error("invalid_utf8", "invalid UTF-8");
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), &w[0], n);
    return w;
}

std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) throw vb_error("invalid_utf16", "invalid UTF-16");
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), &s[0], n, nullptr, nullptr);
    return s;
}

static const char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string base64_encode(const uint8_t* data, size_t len) {
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    size_t i = 0;
    while (i + 2 < len) {
        uint32_t v = (uint32_t(data[i]) << 16) | (uint32_t(data[i + 1]) << 8) | data[i + 2];
        out.push_back(kB64[(v >> 18) & 63]);
        out.push_back(kB64[(v >> 12) & 63]);
        out.push_back(kB64[(v >> 6) & 63]);
        out.push_back(kB64[v & 63]);
        i += 3;
    }
    if (i < len) {
        uint32_t v = uint32_t(data[i]) << 16;
        if (i + 1 < len) v |= uint32_t(data[i + 1]) << 8;
        out.push_back(kB64[(v >> 18) & 63]);
        out.push_back(kB64[(v >> 12) & 63]);
        out.push_back(i + 1 < len ? kB64[(v >> 6) & 63] : '=');
        out.push_back('=');
    }
    return out;
}

std::string base64_encode(const std::string& s) {
    return base64_encode(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

std::vector<uint8_t> base64_decode(const std::string& s) {
    static int8_t table[256];
    static bool init = false;
    if (!init) {
        std::memset(table, -1, sizeof(table));
        for (int i = 0; i < 64; ++i) table[static_cast<unsigned char>(kB64[i])] = static_cast<int8_t>(i);
        init = true;
    }
    std::vector<uint8_t> out;
    uint32_t acc = 0;
    int bits = 0, pad = 0;
    for (unsigned char c : s) {
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
        if (c == '=') {
            ++pad;
            continue;
        }
        if (pad) throw vb_error("invalid_base64", "characters after base64 padding");
        int8_t v = table[c];
        if (v < 0) throw vb_error("invalid_base64", "invalid base64 character");
        acc = (acc << 6) | uint32_t(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(uint8_t((acc >> bits) & 0xFF));
        }
    }
    if (pad > 2) throw vb_error("invalid_base64", "invalid base64 padding");
    return out;
}

std::string hex_encode(const uint8_t* data, size_t len) {
    static const char* digits = "0123456789abcdef";
    std::string out(len * 2, '0');
    for (size_t i = 0; i < len; ++i) {
        out[i * 2] = digits[data[i] >> 4];
        out[i * 2 + 1] = digits[data[i] & 0xF];
    }
    return out;
}

std::vector<uint8_t> hex_decode(const std::string& s) {
    if (s.size() % 2) throw vb_error("invalid_hex", "hex string must have even length");
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::vector<uint8_t> out(s.size() / 2);
    for (size_t i = 0; i < s.size(); i += 2) {
        int hi = val(s[i]), lo = val(s[i + 1]);
        if (hi < 0 || lo < 0) throw vb_error("invalid_hex", "invalid hex character");
        out[i / 2] = uint8_t((hi << 4) | lo);
    }
    return out;
}

std::string sha256_hex(const uint8_t* data, size_t len) {
    uint8_t out[32];
    size_t out_len = 0;
    psa_status_t st = psa_hash_compute(PSA_ALG_SHA_256, data, len, out, sizeof(out), &out_len);
    if (st != PSA_SUCCESS || out_len != 32) throw vb_error("hash_failed", "psa_hash_compute(SHA-256) failed");
    return hex_encode(out, sizeof(out));
}

std::string iso_now_utc() {
    SYSTEMTIME st{};
    GetSystemTime(&st);
    char buf[48];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute,
                  st.wSecond, st.wMilliseconds);
    return buf;
}

std::wstring exe_dir() {
    wchar_t path[MAX_PATH * 4]{};
    DWORD n = GetModuleFileNameW(nullptr, path, ARRAYSIZE(path));
    std::wstring p(path, n);
    size_t pos = p.find_last_of(L'\\');
    return pos == std::wstring::npos ? L"." : p.substr(0, pos);
}

std::wstring local_appdata_dir() {
    wchar_t* buf = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_CREATE, nullptr, &buf)) && buf) {
        std::wstring out(buf);
        CoTaskMemFree(buf);
        return out;
    }
    return exe_dir();
}

std::wstring state_dir() {
    return local_appdata_dir() + L"\\NT6Bridge";
}

bool ensure_directories(const std::wstring& dir) {
    if (dir.empty()) return true;
    if (CreateDirectoryW(dir.c_str(), nullptr)) return true;
    DWORD err = GetLastError();
    if (err == ERROR_ALREADY_EXISTS) {
        DWORD attrs = GetFileAttributesW(dir.c_str());
        return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY);
    }
    size_t pos = dir.find_last_of(L'\\');
    if (pos == std::wstring::npos) return false;
    std::wstring parent = dir.substr(0, pos);
    if (!parent.empty() && !ensure_directories(parent)) return false;
    if (CreateDirectoryW(dir.c_str(), nullptr)) return true;
    err = GetLastError();
    if (err == ERROR_ALREADY_EXISTS) return true;
    return false;
}

bool file_exists(const std::wstring& path) {
    DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

std::vector<uint8_t> read_file(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) throw_win32("file_read_failed", "cannot open " + wide_to_utf8(path));
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > 8 * 1024 * 1024) {
        CloseHandle(h);
        throw vb_error("file_read_failed", "file is too large or unreadable: " + wide_to_utf8(path));
    }
    std::vector<uint8_t> data(static_cast<size_t>(sz.QuadPart));
    DWORD total = 0;
    while (total < data.size()) {
        DWORD got = 0;
        if (!ReadFile(h, data.data() + total, static_cast<DWORD>(data.size() - total), &got, nullptr)) {
            DWORD err = GetLastError();
            CloseHandle(h);
            throw_win32("file_read_failed", "ReadFile failed", err);
        }
        if (got == 0) break;
        total += got;
    }
    CloseHandle(h);
    data.resize(total);
    return data;
}

void write_file_atomic(const std::wstring& path, const uint8_t* data, size_t len) {
    std::wstring tmp = path + L".tmp";
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) throw_win32("file_write_failed", "cannot create " + wide_to_utf8(tmp));
    size_t off = 0;
    while (off < len) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - off, 1 << 20));
        DWORD written = 0;
        if (!WriteFile(h, data + off, chunk, &written, nullptr)) {
            DWORD err = GetLastError();
            CloseHandle(h);
            DeleteFileW(tmp.c_str());
            throw_win32("file_write_failed", "WriteFile failed", err);
        }
        off += written;
    }
    FlushFileBuffers(h);
    CloseHandle(h);
    if (!MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DWORD err = GetLastError();
        DeleteFileW(tmp.c_str());
        throw_win32("file_write_failed", "MoveFileExW failed for " + wide_to_utf8(path), err);
    }
}

void delete_file(const std::wstring& path) {
    DeleteFileW(path.c_str());
}

std::string read_file_utf8(const std::wstring& path) {
    auto data = read_file(path);
    return std::string(data.begin(), data.end());
}

void write_file_utf8_atomic(const std::wstring& path, const std::string& text) {
    write_file_atomic(path, reinterpret_cast<const uint8_t*>(text.data()), text.size());
}

std::vector<uint8_t> dpapi_protect(const uint8_t* data, size_t len) {
    DATA_BLOB in{};
    in.pbData = const_cast<BYTE*>(data);
    in.cbData = static_cast<DWORD>(len);
    DATA_BLOB out{};
    if (!CryptProtectData(&in, L"NT6Bridge", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        throw_win32("dpapi_failed", "CryptProtectData failed");
    }
    std::vector<uint8_t> result(out.pbData, out.pbData + out.cbData);
    LocalFree(out.pbData);
    return result;
}

std::vector<uint8_t> dpapi_unprotect(const uint8_t* data, size_t len) {
    DATA_BLOB in{};
    in.pbData = const_cast<BYTE*>(data);
    in.cbData = static_cast<DWORD>(len);
    DATA_BLOB out{};
    if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        throw_win32("dpapi_failed", "CryptUnprotectData failed (different user or corrupted state)");
    }
    std::vector<uint8_t> result(out.pbData, out.pbData + out.cbData);
    SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    return result;
}

void vb_log::open(const std::wstring& dir) {
    if (!cs_ready_) {
        InitializeCriticalSection(&cs_);
        cs_ready_ = true;
    }
    ensure_directories(dir);
    SYSTEMTIME st{};
    GetLocalTime(&st);
    wchar_t name[64];
    std::swprintf(name, ARRAYSIZE(name), L"agent-%04u%02u%02u.log", st.wYear, st.wMonth, st.wDay);
    path_ = dir + L"\\" + name;
}

void vb_log::line(const std::string& text) {
    if (!cs_ready_) return;
    EnterCriticalSection(&cs_);
    std::string entry = iso_now_utc() + " " + text + "\r\n";
    text_ += entry;
    if (text_.size() > 256 * 1024) text_.erase(0, text_.size() - 200 * 1024);
    if (!path_.empty()) {
        HANDLE h = CreateFileW(path_.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            WriteFile(h, entry.data(), static_cast<DWORD>(entry.size()), &written, nullptr);
            CloseHandle(h);
        }
    }
    LeaveCriticalSection(&cs_);
}

vb_log& log_sink() {
    static vb_log instance;
    return instance;
}

void log_line(const std::string& text) {
    log_sink().line(text);
}