#include "files.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <vector>

#include <bcrypt.h>
#include <psa/crypto.h>

namespace {

struct Root {
    std::string id;
    std::wstring path;
    std::string display;
};

std::vector<Root> g_roots;

struct Transfer {
    HANDLE handle = INVALID_HANDLE_VALUE;
    std::wstring path;
    uint64_t size = 0;
    uint64_t bytes_read = 0;
    std::string revision;
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::vector<uint8_t> hash_obj;
    bool hash_started = false;
};
std::map<std::string, Transfer> g_transfers;

std::wstring roots_path() {
    return state_dir() + L"\\roots.json";
}

std::string get_s(const json& p, const char* k, const std::string& def = "") {
    auto it = p.find(k);
    if (it == p.end() || it->is_null()) return def;
    if (!it->is_string()) throw vb_error("invalid_param", std::string(k) + " must be a string");
    return it->get<std::string>();
}

uint64_t get_u(const json& p, const char* k, uint64_t def) {
    auto it = p.find(k);
    if (it == p.end() || it->is_null()) return def;
    if (it->is_number_unsigned()) return it->get<uint64_t>();
    if (it->is_number_integer()) {
        int64_t v = it->get<int64_t>();
        if (v < 0) throw vb_error("invalid_param", std::string(k) + " must be non-negative");
        return static_cast<uint64_t>(v);
    }
    if (it->is_string()) {
        try {
            return std::stoull(it->get<std::string>());
        } catch (...) {
            throw vb_error("invalid_param", std::string(k) + " must be an unsigned decimal string");
        }
    }
    throw vb_error("invalid_param", std::string(k) + " must be an integer or decimal string");
}

std::string random_id(size_t bytes) {
    std::vector<uint8_t> buf(bytes);
    if (psa_generate_random(buf.data(), buf.size()) != PSA_SUCCESS) throw vb_error("entropy_failed", "random source failed");
    static const char* hex = "0123456789abcdef";
    std::string out;
    for (uint8_t b : buf) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 15]);
    }
    return out;
}

std::wstring full_path(const std::wstring& path) {
    DWORD n = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    if (n == 0) throw vb_error("invalid_path", "GetFullPathNameW failed");
    std::wstring buf(static_cast<size_t>(n) + 1, L'\0');
    DWORD got = GetFullPathNameW(path.c_str(), n + 1, &buf[0], nullptr);
    if (got == 0 || got > n) throw vb_error("invalid_path", "GetFullPathNameW failed");
    buf.resize(got);
    for (auto& c : buf) if (c == L'/') c = L'\\';
    while (buf.size() > 3 && buf.back() == L'\\') buf.pop_back();
    return buf;
}

bool within_root(const std::wstring& path, const std::wstring& root) {
    std::wstring r = root;
    while (r.size() > 3 && r.back() == L'\\') r.pop_back();
    if (path.size() < r.size()) return false;
    if (_wcsnicmp(path.c_str(), r.c_str(), r.size()) != 0) return false;
    if (path.size() == r.size()) return true;
    return r.back() == L'\\' || path[r.size()] == L'\\';
}

void save_roots() {
    json arr = json::array();
    for (const auto& r : g_roots) {
        arr.push_back(json{{"root_id", r.id}, {"path", wide_to_utf8(r.path)}, {"display_name", r.display}});
    }
    ensure_directories(state_dir());
    write_file_utf8_atomic(roots_path(), json{{"version", 1}, {"roots", arr}}.dump(2) + "\n");
}

void load_roots() {
    g_roots.clear();
    if (!file_exists(roots_path())) return;
    try {
        json j = json::parse(read_file_utf8(roots_path()));
        if (!j.contains("roots") || !j["roots"].is_array()) return;
        for (const auto& item : j["roots"]) {
            if (!item.is_object()) continue;
            Root r;
            r.id = item.value("root_id", "");
            r.display = item.value("display_name", "");
            std::string p = item.value("path", "");
            if (r.id.size() != 16 || p.empty()) continue;
            r.path = full_path(utf8_to_wide(p));
            g_roots.push_back(std::move(r));
        }
    } catch (...) {
        g_roots.clear();
    }
}

const Root* find_root(const std::string& id) {
    for (const auto& r : g_roots) {
        if (r.id == id) return &r;
    }
    return nullptr;
}

bool reserved_component(const std::wstring& c) {
    std::wstring base = c;
    size_t dot = base.find(L'.');
    if (dot != std::wstring::npos) base = base.substr(0, dot);
    if (!base.empty() && base.back() == L' ') base.pop_back();
    for (auto& ch : base) ch = static_cast<wchar_t>(towupper(ch));
    static const wchar_t* reserved[] = {L"CON", L"PRN", L"AUX", L"NUL", L"COM1", L"COM2", L"COM3", L"COM4", L"COM5", L"COM6",
                                        L"COM7", L"COM8", L"COM9", L"LPT1", L"LPT2", L"LPT3", L"LPT4", L"LPT5", L"LPT6", L"LPT7",
                                        L"LPT8", L"LPT9"};
    for (const auto* r : reserved) {
        if (base == r) return true;
    }
    return false;
}

// Normalize a root-relative path and reject absolute paths, drive letters, ADS, traversal and device names.
std::wstring normalize_rel(const std::string& raw, bool allow_empty) {
    std::wstring rel = utf8_to_wide(raw);
    for (auto& c : rel) {
        if (c == L'/') c = L'\\';
    }
    if (rel.empty()) {
        if (!allow_empty) throw vb_error("invalid_param", "path must not be empty");
        return rel;
    }
    if (rel[0] == L'\\' || rel.find(L':') != std::wstring::npos) {
        throw vb_error("invalid_param", "path must be relative to the root and must not contain ':'");
    }
    std::vector<std::wstring> parts;
    size_t pos = 0;
    while (pos <= rel.size()) {
        size_t sep = rel.find(L'\\', pos);
        std::wstring part = rel.substr(pos, sep == std::wstring::npos ? std::wstring::npos : sep - pos);
        if (part.empty() || part == L".") {
            if (parts.empty() && part.empty() && sep == std::wstring::npos) break;
            throw vb_error("invalid_param", "path contains an empty or '.' component");
        }
        if (part == L"..") throw vb_error("invalid_param", "path traversal ('..') is not allowed");
        if (part.back() == L' ' || part.back() == L'.') throw vb_error("invalid_param", "path component ends with a space or dot");
        if (reserved_component(part)) throw vb_error("invalid_param", "path contains a reserved device name");
        parts.push_back(part);
        if (sep == std::wstring::npos) break;
        pos = sep + 1;
    }
    std::wstring out;
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i) out += L"\\";
        out += parts[i];
    }
    return out;
}

std::wstring resolve_in_root(const Root& root, const std::string& rel_raw, bool allow_empty) {
    std::wstring rel = normalize_rel(rel_raw, allow_empty);
    std::wstring full = rel.empty() ? root.path : full_path(root.path + L"\\" + rel);
    if (!within_root(full, root.path)) throw vb_error("invalid_param", "path escapes the authorized root");
    if (full == root.path) return full;
    // Walk components and reject reparse points (symlinks, junctions, mount points).
    std::wstring cur = root.path;
    size_t pos = 0;
    while (pos < rel.size()) {
        size_t sep = rel.find(L'\\', pos);
        std::wstring part = rel.substr(pos, sep == std::wstring::npos ? std::wstring::npos : sep - pos);
        cur += L"\\" + part;
        DWORD attrs = GetFileAttributesW(cur.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) throw vb_error("path_not_found", "path does not exist: " + wide_to_utf8(cur));
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) throw vb_error("invalid_param", "reparse points are not allowed: " + wide_to_utf8(cur));
        if (sep == std::wstring::npos) break;
        pos = sep + 1;
    }
    return full;
}

uint64_t ft64(const FILETIME& f) {
    return (static_cast<uint64_t>(f.dwHighDateTime) << 32) | f.dwLowDateTime;
}

std::string revision_of(const BY_HANDLE_FILE_INFORMATION& info) {
    uint64_t size = (static_cast<uint64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
    return "v1-" + std::to_string(size) + "-" + std::to_string(ft64(info.ftLastWriteTime));
}

std::string revision_of(const WIN32_FILE_ATTRIBUTE_DATA& d) {
    uint64_t size = (static_cast<uint64_t>(d.nFileSizeHigh) << 32) | d.nFileSizeLow;
    return "v1-" + std::to_string(size) + "-" + std::to_string(ft64(d.ftLastWriteTime));
}

std::string revision_of(const WIN32_FIND_DATAW& d) {
    uint64_t size = (static_cast<uint64_t>(d.nFileSizeHigh) << 32) | d.nFileSizeLow;
    return "v1-" + std::to_string(size) + "-" + std::to_string(ft64(d.ftLastWriteTime));
}

HANDLE open_verified(const std::wstring& path, DWORD access, DWORD share, bool directory = false) {
    DWORD flags = FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT;
    if (directory) flags |= FILE_FLAG_BACKUP_SEMANTICS;
    HANDLE h = CreateFileW(path.c_str(), access, share, nullptr, OPEN_EXISTING, flags, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) throw vb_error("path_not_found", "path not found");
        if (err == ERROR_ACCESS_DENIED) throw vb_error("access_denied", "access denied");
        throw_win32("open_failed", "cannot open " + wide_to_utf8(path), err);
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(h, &info)) {
        CloseHandle(h);
        throw vb_error("open_failed", "GetFileInformationByHandle failed");
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        CloseHandle(h);
        throw vb_error("invalid_param", "reparse points are not allowed");
    }
    return h;
}

std::string time_iso(const FILETIME& ft) {
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&ft, &st)) return "";
    char buf[48];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
                  st.wMilliseconds);
    return buf;
}

json attrs_json(DWORD a) {
    json j = json::array();
    if (a & FILE_ATTRIBUTE_DIRECTORY) j.push_back("directory");
    if (a & FILE_ATTRIBUTE_READONLY) j.push_back("readonly");
    if (a & FILE_ATTRIBUTE_HIDDEN) j.push_back("hidden");
    if (a & FILE_ATTRIBUTE_SYSTEM) j.push_back("system");
    if (a & FILE_ATTRIBUTE_ARCHIVE) j.push_back("archive");
    if (a & FILE_ATTRIBUTE_COMPRESSED) j.push_back("compressed");
    if (a & FILE_ATTRIBUTE_ENCRYPTED) j.push_back("encrypted");
    return j;
}

json cmd_roots(const json&) {
    json arr = json::array();
    for (const auto& r : g_roots) {
        arr.push_back(json{{"root_id", r.id}, {"display_name", r.display}, {"permission", "read"}});
    }
    return json{{"roots", arr}};
}

json cmd_list(const json& p) {
    const Root* root = find_root(get_s(p, "root_id"));
    if (!root) throw vb_error("unknown_root", "unknown root_id");
    std::wstring path = resolve_in_root(*root, get_s(p, "path"), true);
    DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) throw vb_error("path_not_found", "directory not found");
    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) throw vb_error("not_a_directory", "path is not a directory");
    HANDLE dir_h = open_verified(path, FILE_LIST_DIRECTORY | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, true);
    CloseHandle(dir_h);
    struct Entry {
        std::wstring name;
        bool dir = false;
        uint64_t size = 0;
        DWORD attrs = 0;
        FILETIME mtime{};
        std::string revision;
    };
    std::vector<Entry> entries;
    std::wstring pattern = path;
    if (pattern.empty() || pattern.back() != L'\\') pattern += L"\\";
    pattern += L"*";
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileExW(pattern.c_str(), FindExInfoStandard, &fd, FindExSearchNameMatch, nullptr, 0);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
            Entry e;
            e.name = fd.cFileName;
            e.dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            e.size = (static_cast<uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
            e.attrs = fd.dwFileAttributes;
            e.mtime = fd.ftLastWriteTime;
            e.revision = revision_of(fd);
            entries.push_back(std::move(e));
        } while (FindNextFileW(h, &fd));
        CloseHandle(h);
    }
    std::sort(entries.begin(), entries.end(), [](const Entry& a, const Entry& b) {
        if (a.dir != b.dir) return a.dir > b.dir;
        return _wcsicmp(a.name.c_str(), b.name.c_str()) < 0;
    });
    json arr = json::array();
    for (const auto& e : entries) {
        if (arr.size() >= 2000) break;
        arr.push_back(json{{"name", wide_to_utf8(e.name)},
                           {"type", e.dir ? "directory" : "file"},
                           {"size", e.dir ? 0 : e.size},
                           {"modified_time", time_iso(e.mtime)},
                           {"revision", e.dir ? json(nullptr) : json(e.revision)},
                           {"attributes", attrs_json(e.attrs)}});
    }
    return json{{"root_id", root->id}, {"path", get_s(p, "path")}, {"count", arr.size()}, {"entries", arr}, {"truncated", entries.size() > arr.size()}};
}

json cmd_stat(const json& p) {
    const Root* root = find_root(get_s(p, "root_id"));
    if (!root) throw vb_error("unknown_root", "unknown root_id");
    std::wstring path = resolve_in_root(*root, get_s(p, "path"), false);
    WIN32_FILE_ATTRIBUTE_DATA d{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &d)) {
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return json{{"exists", false}, {"root_id", root->id}, {"path", get_s(p, "path")}};
        throw_win32("stat_failed", "GetFileAttributesExW failed", err);
    }
    bool dir = (d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if (d.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) throw vb_error("invalid_param", "reparse points are not allowed");
    uint64_t size = (static_cast<uint64_t>(d.nFileSizeHigh) << 32) | d.nFileSizeLow;
    return json{{"exists", true},
                {"root_id", root->id},
                {"path", get_s(p, "path")},
                {"type", dir ? "directory" : "file"},
                {"size", dir ? 0 : size},
                {"attributes", attrs_json(d.dwFileAttributes)},
                {"modified_time", time_iso(d.ftLastWriteTime)},
                {"revision", dir ? json(nullptr) : json(revision_of(d))}};
}

json cmd_search(const json& p) {
    const Root* root = find_root(get_s(p, "root_id"));
    if (!root) throw vb_error("unknown_root", "unknown root_id");
    std::wstring start = resolve_in_root(*root, get_s(p, "path"), true);
    DWORD attrs = GetFileAttributesW(start.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_DIRECTORY)) throw vb_error("not_a_directory", "start path is not a directory");
    std::string pattern_s = get_s(p, "pattern", "*");
    if (pattern_s.empty()) pattern_s = "*";
    if (pattern_s.find('\\') != std::string::npos || pattern_s.find('/') != std::string::npos) {
        throw vb_error("invalid_param", "pattern must not contain path separators");
    }
    std::wstring pattern = utf8_to_wide(pattern_s);
    int max_depth = static_cast<int>(get_u(p, "max_depth", 3));
    if (max_depth < 0 || max_depth > 10) throw vb_error("invalid_param", "max_depth must be 0..10");
    uint64_t max_results = get_u(p, "max_results", 200);
    if (max_results == 0 || max_results > 1000) throw vb_error("invalid_param", "max_results must be 1..1000");
    json results = json::array();
    bool truncated = false;
    std::string rel_base = get_s(p, "path");
    for (auto& c : rel_base) if (c == '/') c = '\\';
    std::function<void(const std::wstring&, int, const std::wstring&)> walk = [&](const std::wstring& dir, int depth, const std::wstring& rel) {
        if (results.size() >= max_results) {
            truncated = true;
            return;
        }
        std::wstring pat = dir + L"\\" + pattern;
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileExW(pat.c_str(), FindExInfoStandard, &fd, FindExSearchNameMatch, nullptr, 0);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
                if (results.size() >= max_results) {
                    truncated = true;
                    break;
                }
                std::wstring child_rel = rel.empty() ? fd.cFileName : rel + L"\\" + fd.cFileName;
                bool is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                results.push_back(json{{"path", wide_to_utf8(child_rel)},
                                       {"type", is_dir ? "directory" : "file"},
                                       {"size", is_dir ? 0 : ((static_cast<uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow)},
                                       {"modified_time", time_iso(fd.ftLastWriteTime)}});
            } while (FindNextFileW(h, &fd));
            CloseHandle(h);
        }
        if (depth >= max_depth) return;
        WIN32_FIND_DATAW sub{};
        HANDLE sh = FindFirstFileExW((dir + L"\\*").c_str(), FindExInfoStandard, &sub, FindExSearchNameMatch, nullptr, 0);
        if (sh == INVALID_HANDLE_VALUE) return;
        std::vector<std::wstring> dirs;
        do {
            if (wcscmp(sub.cFileName, L".") == 0 || wcscmp(sub.cFileName, L"..") == 0) continue;
            if (sub.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (!(sub.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) dirs.push_back(sub.cFileName);
            }
        } while (FindNextFileW(sh, &sub));
        CloseHandle(sh);
        std::sort(dirs.begin(), dirs.end());
        for (const auto& d : dirs) {
            if (truncated) break;
            std::wstring next = dir + L"\\" + d;
            std::wstring child_rel = rel.empty() ? d : rel + L"\\" + d;
            walk(next, depth + 1, child_rel);
        }
    };
    std::wstring base_rel = normalize_rel(get_s(p, "path"), true);
    walk(start, 0, base_rel);
    return json{{"root_id", root->id}, {"path", get_s(p, "path")}, {"pattern", pattern_s}, {"count", results.size()}, {"truncated", truncated}, {"results", results}};
}

size_t utf8_tail_trim(const uint8_t* data, size_t len) {
    for (size_t back = 1; back <= 3 && back <= len; ++back) {
        uint8_t c = data[len - back];
        if ((c & 0xC0) == 0x80) continue;
        size_t need = 0;
        if (c >= 0xC2 && c <= 0xDF) need = 2;
        else if (c >= 0xE0 && c <= 0xEF) need = 3;
        else if (c >= 0xF0 && c <= 0xF4) need = 4;
        else return 0;
        return back < need ? back : 0;
    }
    return 0;
}

std::string decode_ansi(const std::vector<uint8_t>& raw, uint64_t got, bool more) {
    size_t len = raw.size();
    if (more && len > 0 && IsDBCSLeadByteEx(CP_ACP, raw[len - 1])) len -= 1;
    std::string out = wide_to_utf8(utf8_to_wide(std::string()));  // empty
    if (len == 0) return out;
    int n = MultiByteToWideChar(CP_ACP, 0, reinterpret_cast<const char*>(raw.data()), static_cast<int>(len), nullptr, 0);
    if (n <= 0) return "";
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_ACP, 0, reinterpret_cast<const char*>(raw.data()), static_cast<int>(len), &w[0], n);
    return wide_to_utf8(w);
}

json cmd_read_text(const json& p) {
    const Root* root = find_root(get_s(p, "root_id"));
    if (!root) throw vb_error("unknown_root", "unknown root_id");
    std::wstring path = resolve_in_root(*root, get_s(p, "path"), false);
    uint64_t offset = get_u(p, "offset", 0);
    uint64_t max_bytes = get_u(p, "max_bytes", 4096);
    if (max_bytes == 0 || max_bytes > 8192) throw vb_error("invalid_param", "max_bytes must be in 1..8192");
    std::string encoding = get_s(p, "encoding", "auto");
    std::transform(encoding.begin(), encoding.end(), encoding.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (encoding != "auto" && encoding != "utf8" && encoding != "utf16le" && encoding != "gbk" && encoding != "ansi") {
        throw vb_error("invalid_param", "encoding must be auto, utf8, utf16le, gbk or ansi");
    }
    std::string want_rev = get_s(p, "revision");
    HANDLE h = open_verified(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(h, &info)) {
        CloseHandle(h);
        throw vb_error("stat_failed", "GetFileInformationByHandle failed");
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        CloseHandle(h);
        throw vb_error("is_directory", "path is a directory");
    }
    std::string revision = revision_of(info);
    if (!want_rev.empty() && want_rev != revision) {
        CloseHandle(h);
        throw vb_error("FILE_CHANGED", "file revision changed since it was opened");
    }
    uint64_t size = (static_cast<uint64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
    std::vector<uint8_t> data;
    uint64_t got = 0;
    if (offset < size) {
        LARGE_INTEGER pos{};
        pos.QuadPart = static_cast<LONGLONG>(offset);
        SetFilePointerEx(h, pos, nullptr, FILE_BEGIN);
        uint64_t want = std::min<uint64_t>(max_bytes, size - offset);
        data.resize(static_cast<size_t>(want));
        while (got < want) {
            DWORD n = 0;
            if (!ReadFile(h, data.data() + got, static_cast<DWORD>(want - got), &n, nullptr)) break;
            if (n == 0) break;
            got += n;
        }
        data.resize(static_cast<size_t>(got));
    }
    CloseHandle(h);
    bool more = offset + got < size;
    json out{{"root_id", root->id}, {"path", get_s(p, "path")}, {"size", size}, {"offset", offset}, {"encoding", encoding},
             {"revision", revision}, {"eof", !more}};

    const uint8_t* ptr = data.data();
    size_t len = data.size();
    bool used_utf8 = false;
    if (encoding == "auto") {
        if (len >= 3 && ptr[0] == 0xEF && ptr[1] == 0xBB && ptr[2] == 0xBF) {
            encoding = "utf8";
            ptr += 3;
            len -= 3;
        } else if (len >= 2 && ptr[0] == 0xFF && ptr[1] == 0xFE) {
            encoding = "utf16le";
            ptr += 2;
            len -= 2;
        } else {
            bool nul = std::find(data.begin(), data.end(), 0) != data.end();
            if (!nul) {
                std::string decoded;
                size_t trim = 0;
                int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, reinterpret_cast<const char*>(ptr), static_cast<int>(len), nullptr, 0);
                if (n <= 0 && more) {
                    trim = utf8_tail_trim(ptr, len);
                    if (trim > 0) n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, reinterpret_cast<const char*>(ptr), static_cast<int>(len - trim), nullptr, 0);
                }
                if (n > 0) {
                    used_utf8 = true;
                    encoding = "utf8";
                    len -= trim;
                    got -= trim;
                }
            }
            if (!used_utf8) encoding = "ansi";
        }
    }
    if (encoding == "utf8") {
        size_t trim = 0;
        int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, reinterpret_cast<const char*>(ptr), static_cast<int>(len), nullptr, 0);
        if (n <= 0 && more) {
            trim = utf8_tail_trim(ptr, len);
            if (trim > 0) n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, reinterpret_cast<const char*>(ptr), static_cast<int>(len - trim), nullptr, 0);
        }
        if (n <= 0) {
            if (!more) {
                out["encoding"] = "utf8";
                out["data"] = std::string(reinterpret_cast<const char*>(ptr), len);
                out["bytes_read"] = got;
                out["next_offset"] = std::to_string(offset + got);
                return out;
            }
            throw vb_error("DECODE_FAILED", "chunk is not valid UTF-8; try encoding=ansi or gbk");
        }
        len -= trim;
        got -= trim;
        out["encoding"] = "utf8";
        out["data"] = std::string(reinterpret_cast<const char*>(ptr), len);
    } else if (encoding == "utf16le") {
        if (len % 2 == 1 && more) {
            len -= 1;
            got -= 1;
        }
        if (len % 2 == 1) len -= 1;
        std::wstring w(len / 2, L'\0');
        if (len > 0) std::memcpy(&w[0], ptr, len);
        out["encoding"] = "utf16le";
        out["data"] = wide_to_utf8(w);
    } else {
        if (more && len > 0 && IsDBCSLeadByteEx(CP_ACP, ptr[len - 1])) len -= 1;
        out["encoding"] = "ansi";
        out["data"] = decode_ansi(std::vector<uint8_t>(ptr, ptr + len), got, false);
        got = len;
    }
    out["bytes_read"] = got;
    out["next_offset"] = std::to_string(offset + got);
    out["eof"] = offset + got >= size;
    return out;
}

void close_transfer(const std::string& id) {
    auto it = g_transfers.find(id);
    if (it == g_transfers.end()) return;
    if (it->second.handle != INVALID_HANDLE_VALUE) CloseHandle(it->second.handle);
    if (it->second.hash) BCryptDestroyHash(it->second.hash);
    if (it->second.alg) BCryptCloseAlgorithmProvider(it->second.alg, 0);
    g_transfers.erase(it);
}

json cmd_open_read(const json& p) {
    const Root* root = find_root(get_s(p, "root_id"));
    if (!root) throw vb_error("unknown_root", "unknown root_id");
    std::wstring path = resolve_in_root(*root, get_s(p, "path"), false);
    std::string want_rev = get_s(p, "revision");
    if (g_transfers.size() >= 4) throw vb_error("BUSY", "too many open downloads (max 4)");
    HANDLE h = open_verified(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(h, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
        CloseHandle(h);
        throw vb_error(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY ? "is_directory" : "stat_failed", "not a regular file");
    }
    uint64_t size = (static_cast<uint64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
    if (size > 100ULL * 1024 * 1024) {
        CloseHandle(h);
        throw vb_error("TOO_LARGE", "files larger than 100 MiB are not exported");
    }
    std::string revision = revision_of(info);
    if (!want_rev.empty() && want_rev != revision) {
        CloseHandle(h);
        throw vb_error("FILE_CHANGED", "file revision mismatch");
    }
    Transfer t;
    t.handle = h;
    t.path = path;
    t.size = size;
    t.revision = revision;
    if (BCryptOpenAlgorithmProvider(&t.alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
        CloseHandle(h);
        throw vb_error("internal_error", "BCryptOpenAlgorithmProvider failed");
    }
    DWORD obj_len = 0, cb = 0;
    BCryptGetProperty(t.alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &cb, 0);
    t.hash_obj.resize(obj_len);
    if (BCryptCreateHash(t.alg, &t.hash, t.hash_obj.data(), obj_len, nullptr, 0, 0) != 0) {
        close_transfer("__none__");
        CloseHandle(h);
        BCryptCloseAlgorithmProvider(t.alg, 0);
        throw vb_error("internal_error", "BCryptCreateHash failed");
    }
    std::string id = random_id(16);
    g_transfers[id] = std::move(t);
    return json{{"transfer_id", id}, {"size", std::to_string(size)}, {"revision", revision}, {"root_id", root->id}, {"path", get_s(p, "path")}};
}

bool cmd_read_chunk(const json& p, binary_reply& out) {
    std::string id = get_s(p, "transfer_id");
    auto it = g_transfers.find(id);
    if (it == g_transfers.end()) throw vb_error("unknown_transfer", "unknown transfer_id");
    Transfer& t = it->second;
    uint64_t offset = get_u(p, "offset", t.bytes_read);
    uint64_t want = get_u(p, "size", 262144);
    if (want == 0 || want > 262144) throw vb_error("invalid_param", "size must be in 1..262144");
    if (offset != t.bytes_read) throw vb_error("OFFSET_MISMATCH", "read_chunk must be sequential; offset must equal the next offset");
    if (offset > t.size) throw vb_error("OFFSET_MISMATCH", "offset is beyond the end of the file");
    uint64_t remaining = t.size - offset;
    uint64_t take = std::min<uint64_t>(want, remaining);
    std::vector<uint8_t> buf(static_cast<size_t>(take));
    SIZE_T got = 0;
    if (take > 0) {
        LARGE_INTEGER pos{};
        pos.QuadPart = static_cast<LONGLONG>(offset);
        if (!SetFilePointerEx(t.handle, pos, nullptr, FILE_BEGIN)) throw vb_error("seek_failed", "SetFilePointerEx failed");
        if (!ReadFile(t.handle, buf.data(), static_cast<DWORD>(take), reinterpret_cast<LPDWORD>(&got), nullptr)) {
            throw vb_error("read_failed", "ReadFile failed");
        }
        if (got == 0) throw vb_error("read_failed", "unexpected empty read before end of file");
        buf.resize(got);
        if (BCryptHashData(t.hash, buf.data(), static_cast<ULONG>(got), 0) != 0) throw vb_error("internal_error", "BCryptHashData failed");
        bool changed = false;
        BY_HANDLE_FILE_INFORMATION info{};
        if (GetFileInformationByHandle(t.handle, &info)) {
            if (revision_of(info) != t.revision) changed = true;
        }
        if (changed) throw vb_error("FILE_CHANGED", "file changed during download");
        t.bytes_read += got;
    }
    out.meta = json{{"transfer_id", id}, {"offset", std::to_string(offset)}, {"bytes_read", got}, {"eof", t.bytes_read >= t.size}, {"total_bytes", std::to_string(t.size)}};
    out.body = std::move(buf);
    return true;
}

json cmd_close_read(const json& p) {
    std::string id = get_s(p, "transfer_id");
    auto it = g_transfers.find(id);
    if (it == g_transfers.end()) throw vb_error("unknown_transfer", "unknown transfer_id");
    Transfer& t = it->second;
    if (t.bytes_read != t.size) {
        close_transfer(id);
        throw vb_error("INCOMPLETE_TRANSFER", "download closed before all bytes were read");
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(t.handle, &info) || revision_of(info) != t.revision) {
        close_transfer(id);
        throw vb_error("FILE_CHANGED", "file changed during download");
    }
    std::vector<uint8_t> digest(32);
    if (BCryptFinishHash(t.hash, digest.data(), 32, 0) != 0) {
        close_transfer(id);
        throw vb_error("internal_error", "BCryptFinishHash failed");
    }
    std::string sha = hex_encode(digest.data(), digest.size());
    uint64_t total = t.size;
    close_transfer(id);
    return json{{"transfer_id", id}, {"total_bytes", std::to_string(total)}, {"sha256", sha}};
}

}  // namespace

void files_init() {
    load_roots();
}

bool files_add_root(const std::wstring& path, json& out) {
    try {
        std::wstring full = full_path(path);
        DWORD attrs = GetFileAttributesW(full.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
            out = json{{"ok", false}, {"error", "not a directory"}};
            return false;
        }
        for (const auto& r : g_roots) {
            if (_wcsicmp(r.path.c_str(), full.c_str()) == 0) {
                out = json{{"ok", true}, {"root_id", r.id}, {"path", wide_to_utf8(full)}, {"existing", true}};
                return true;
            }
        }
        Root r;
        r.id = random_id(8);
        r.path = full;
        std::wstring name = full;
        if (name.size() > 3 && name.back() == L'\\') name.pop_back();
        size_t slash = name.find_last_of(L'\\');
        r.display = wide_to_utf8(slash == std::wstring::npos ? name : name.substr(slash + 1));
        g_roots.push_back(r);
        save_roots();
        out = json{{"ok", true}, {"root_id", r.id}, {"path", wide_to_utf8(r.path)}, {"display_name", r.display}};
        return true;
    } catch (const std::exception& e) {
        out = json{{"ok", false}, {"error", e.what()}};
        return false;
    }
}

json file_commands() {
    return json{{"commands", json::array({"file.roots", "file.list", "file.stat", "file.search", "file.read_text", "file.open_read", "file.read_chunk", "file.close_read"})}};
}

bool is_file_command(const std::string& cmd) {
    return cmd.rfind("file.", 0) == 0;
}

json file_dispatch(const std::string& cmd, const json& params) {
    if (cmd == "file.roots") return cmd_roots(params);
    if (cmd == "file.list") return cmd_list(params);
    if (cmd == "file.stat") return cmd_stat(params);
    if (cmd == "file.search") return cmd_search(params);
    if (cmd == "file.read_text") return cmd_read_text(params);
    if (cmd == "file.open_read") return cmd_open_read(params);
    if (cmd == "file.close_read") return cmd_close_read(params);
    if (cmd == "file.read_chunk") throw vb_error("PROTOCOL_ERROR", "file.read_chunk requires a binary reply");
    throw vb_error("UNSUPPORTED", "unsupported file command: " + cmd);
}

bool file_binary_dispatch(const std::string& cmd, const json& params, binary_reply& out) {
    if (cmd == "file.read_chunk") {
        cmd_read_chunk(params, out);
        return true;
    }
    return false;
}
