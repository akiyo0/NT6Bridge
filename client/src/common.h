#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <windows.h>
#include <cstdint>
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

using json = nlohmann::json;

#ifndef VB_VERSION
#define VB_VERSION "0.2.1"
#endif

// Console identity used by both the agent and the keytool. Never used for DNS.
#define VB_CONTROLLER_NAME "controller.nt6bridge.invalid"
#define VB_ALPN_OFFER "vb-offer/1"
#define VB_ALPN_ENROLL "vb-enroll/1"
#define VB_ALPN_BUSINESS "vb/1"

#define VB_FRAME_MAX_HEADER 65536u
#define VB_FRAME_MAX_BODY 262144u
#define VB_PAIRING_MAX_BODY 16384u

class vb_error : public std::runtime_error {
public:
    std::string code;
    vb_error(std::string code_, const std::string& message) : std::runtime_error(message), code(std::move(code_)) {}
};

[[noreturn]] void throw_win32(const std::string& code, const std::string& context, DWORD err = GetLastError());

std::wstring utf8_to_wide(const std::string& s);
std::string wide_to_utf8(const std::wstring& s);
std::string win_error_message(DWORD err);
std::string base64_encode(const uint8_t* data, size_t len);
std::string base64_encode(const std::string& s);
std::vector<uint8_t> base64_decode(const std::string& s);
std::string hex_encode(const uint8_t* data, size_t len);
std::vector<uint8_t> hex_decode(const std::string& s);
std::string sha256_hex(const uint8_t* data, size_t len);
std::string iso_now_utc();

std::wstring exe_dir();
std::wstring local_appdata_dir();
std::wstring state_dir();
bool ensure_directories(const std::wstring& dir);
bool file_exists(const std::wstring& path);
std::vector<uint8_t> read_file(const std::wstring& path);
void write_file_atomic(const std::wstring& path, const uint8_t* data, size_t len);
void delete_file(const std::wstring& path);
std::string read_file_utf8(const std::wstring& path);
void write_file_utf8_atomic(const std::wstring& path, const std::string& text);

// DPAPI (current user scope).
std::vector<uint8_t> dpapi_protect(const uint8_t* data, size_t len);
std::vector<uint8_t> dpapi_unprotect(const uint8_t* data, size_t len);

class vb_log {
public:
    void open(const std::wstring& dir);
    void line(const std::string& text);
    const std::string& tail() const { return text_; }

private:
    CRITICAL_SECTION cs_{};
    bool cs_ready_ = false;
    std::wstring path_;
    std::string text_;
};

vb_log& log_sink();
void log_line(const std::string& text);