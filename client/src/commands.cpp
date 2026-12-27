#include "commands.h"

#include "input.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <thread>

#include <objidl.h>
#include <propidl.h>
#include <gdiplus.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <winsvc.h>

namespace {

bool iequals(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) return false;
    }
    return true;
}

bool contains_ci(const std::string& haystack, const std::string& needle) {
    if (needle.empty()) return true;
    if (needle.size() > haystack.size()) return false;
    for (size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
        bool ok = true;
        for (size_t j = 0; j < needle.size(); ++j) {
            if (std::tolower(static_cast<unsigned char>(haystack[i + j])) !=
                std::tolower(static_cast<unsigned char>(needle[j]))) {
                ok = false;
                break;
            }
        }
        if (ok) return true;
    }
    return false;
}

std::string filetime_iso(const FILETIME& ft) {
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&ft, &st)) return "";
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ", st.wYear, st.wMonth, st.wDay, st.wHour,
                  st.wMinute, st.wSecond, st.wMilliseconds);
    return buf;
}

int64_t filetime_unix(const FILETIME& ft) {
    uint64_t t = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    if (t < 116444736000000000ULL) return 0;
    return static_cast<int64_t>((t - 116444736000000000ULL) / 10000000ULL);
}

std::string hwnd_hex(HWND hwnd) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(hwnd)));
    return buf;
}

int64_t get_int(const json& p, const char* key, int64_t def) {
    auto it = p.find(key);
    if (it == p.end() || it->is_null()) return def;
    if (it->is_number_integer()) return it->get<int64_t>();
    if (it->is_number_unsigned()) return static_cast<int64_t>(it->get<uint64_t>());
    if (it->is_string()) {
        try {
            return static_cast<int64_t>(std::stoll(it->get<std::string>()));
        } catch (...) {
            throw vb_error("invalid_param", std::string(key) + " must be an integer");
        }
    }
    throw vb_error("invalid_param", std::string(key) + " must be an integer");
}

std::string get_string(const json& p, const char* key, const std::string& def = "") {
    auto it = p.find(key);
    if (it == p.end() || it->is_null()) return def;
    if (!it->is_string()) throw vb_error("invalid_param", std::string(key) + " must be a string");
    return it->get<std::string>();
}

bool get_bool(const json& p, const char* key, bool def) {
    auto it = p.find(key);
    if (it == p.end() || it->is_null()) return def;
    if (it->is_boolean()) return it->get<bool>();
    throw vb_error("invalid_param", std::string(key) + " must be a boolean");
}

uint64_t ft_u64(const FILETIME& f) {
    return (static_cast<uint64_t>(f.dwHighDateTime) << 32) | f.dwLowDateTime;
}

struct CpuTimes {
    uint64_t idle = 0;
    uint64_t kernel = 0;
    uint64_t user = 0;
};

CpuTimes system_cpu() {
    FILETIME idle{}, kernel{}, user{};
    GetSystemTimes(&idle, &kernel, &user);
    return {ft_u64(idle), ft_u64(kernel), ft_u64(user)};
}

double cpu_percent(const CpuTimes& a, const CpuTimes& b) {
    uint64_t idle = b.idle >= a.idle ? b.idle - a.idle : 0;
    uint64_t kernel = b.kernel >= a.kernel ? b.kernel - a.kernel : 0;
    uint64_t user = b.user >= a.user ? b.user - a.user : 0;
    uint64_t total = kernel + user;
    if (total == 0) return 0.0;
    if (idle > total) idle = total;
    return 100.0 * static_cast<double>(total - idle) / static_cast<double>(total);
}

json os_version() {
    OSVERSIONINFOW vi{};
    vi.dwOSVersionInfoSize = sizeof(vi);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll) {
        using fn_t = LONG(WINAPI*)(OSVERSIONINFOW*);
        auto fn = reinterpret_cast<fn_t>(reinterpret_cast<void*>(GetProcAddress(ntdll, "RtlGetVersion")));
        if (fn) fn(&vi);
    }
    std::string name = "Windows";
    if (vi.dwMajorVersion == 6 && vi.dwMinorVersion == 0) name = "Windows Vista";
    else if (vi.dwMajorVersion == 6 && vi.dwMinorVersion == 1) name = "Windows 7";
    else if (vi.dwMajorVersion == 6 && vi.dwMinorVersion == 2) name = "Windows 8";
    else if (vi.dwMajorVersion == 6 && vi.dwMinorVersion == 3) name = "Windows 8.1";
    else if (vi.dwMajorVersion == 10) name = "Windows 10 or later";
    return json{{"name", name},
                {"version", std::to_string(vi.dwMajorVersion) + "." + std::to_string(vi.dwMinorVersion) + "." + std::to_string(vi.dwBuildNumber)},
                {"major", vi.dwMajorVersion},
                {"minor", vi.dwMinorVersion},
                {"build", vi.dwBuildNumber},
                {"service_pack", wide_to_utf8(vi.szCSDVersion)}};
}

json cmd_sys_info(const json&) {
    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    BOOL wow = FALSE;
    IsWow64Process(GetCurrentProcess(), &wow);
    wchar_t computer[256]{};
    DWORD clen = 256;
    GetComputerNameW(computer, &clen);
    wchar_t user[256]{};
    DWORD ulen = 256;
    GetUserNameW(user, &ulen);
    bool elevated = false;
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        TOKEN_ELEVATION elev{};
        DWORD ret = 0;
        if (GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &ret)) elevated = elev.TokenIsElevated != 0;
        CloseHandle(token);
    }
    DWORD session = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &session);
    return json{{"agent_version", VB_VERSION},
                {"agent_arch", sizeof(void*) == 8 ? "x64" : "x86"},
                {"is_wow64", wow != FALSE},
                {"os", os_version()},
                {"os_arch", si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64 ? "x64" : "x86"},
                {"hostname", wide_to_utf8(computer)},
                {"user", wide_to_utf8(user)},
                {"elevated", elevated},
                {"session_id", session},
                {"cpu_count", si.dwNumberOfProcessors},
                {"uptime_seconds", GetTickCount64() / 1000},
                {"now_utc", iso_now_utc()}};
}

json cmd_sys_stats(const json& p) {
    bool include_disks = get_bool(p, "include_disks", true);
    CpuTimes a = system_cpu();
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    CpuTimes b = system_cpu();
    MEMORYSTATUSEX mem{};
    mem.dwLength = sizeof(mem);
    GlobalMemoryStatusEx(&mem);
    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    json out{{"sampled_ms", 300},
             {"cpu", {{"usage_percent", cpu_percent(a, b)}, {"logical_processors", si.dwNumberOfProcessors}}},
             {"memory",
              {{"total_bytes", mem.ullTotalPhys},
               {"available_bytes", mem.ullAvailPhys},
               {"used_bytes", mem.ullTotalPhys - mem.ullAvailPhys},
               {"usage_percent", mem.dwMemoryLoad},
               {"commit_total_bytes", mem.ullTotalPageFile},
               {"commit_available_bytes", mem.ullAvailPageFile}}},
             {"process_count", 0},
             {"uptime_seconds", GetTickCount64() / 1000}};
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        uint64_t count = 0;
        if (Process32FirstW(snap, &pe)) {
            do {
                ++count;
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
        out["process_count"] = count;
    }
    if (include_disks) {
        json drives = json::array();
        wchar_t buf[512]{};
        DWORD n = GetLogicalDriveStringsW(511, buf);
        if (n > 0) {
            for (const wchar_t* d = buf; *d; d += wcslen(d) + 1) {
                ULARGE_INTEGER avail{}, total{}, free{};
                if (GetDiskFreeSpaceExW(d, &avail, &total, &free)) {
                    drives.push_back(json{{"drive", wide_to_utf8(d)},
                                          {"total_bytes", total.QuadPart},
                                          {"free_bytes", free.QuadPart}});
                }
            }
        }
        out["drives"] = drives;
    }
    return out;
}

struct ProcEntry {
    DWORD pid = 0;
    DWORD ppid = 0;
    DWORD threads = 0;
    std::wstring name;
};

std::vector<ProcEntry> snapshot_processes() {
    std::vector<ProcEntry> list;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) throw vb_error("snapshot_failed", "CreateToolhelp32Snapshot failed");
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            ProcEntry e;
            e.pid = pe.th32ProcessID;
            e.ppid = pe.th32ParentProcessID;
            e.threads = pe.cntThreads;
            e.name = pe.szExeFile;
            list.push_back(std::move(e));
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return list;
}

// Leading part of SYSTEM_PROCESS_INFORMATION; this layout is the same from Vista to Windows 10.
struct SysProcInfo {
    ULONG next_offset;
    ULONG threads;
    LARGE_INTEGER reserved[3];
    LARGE_INTEGER create_time;
    LARGE_INTEGER user_time;
    LARGE_INTEGER kernel_time;
    USHORT name_length;
    USHORT name_max_length;
    PWSTR name;
    LONG base_priority;
    HANDLE pid;
    HANDLE ppid;
    ULONG handle_count;
    ULONG session_id;
    ULONG_PTR reserved2;
    SIZE_T peak_virtual_size;
    SIZE_T virtual_size;
    ULONG page_fault_count;
    SIZE_T peak_working_set;
    SIZE_T working_set;
    SIZE_T quota[4];
    SIZE_T pagefile_usage;
    SIZE_T peak_pagefile_usage;
    SIZE_T private_bytes;
};
static_assert(offsetof(SysProcInfo, private_bytes) == (sizeof(void*) == 8 ? 0xC8 : 0x84), "SYSTEM_PROCESS_INFORMATION layout");

struct ProcMemory {
    uint64_t working_set = 0;
    uint64_t private_bytes = 0;
    DWORD handles = 0;
};

// One system-wide query. It opens no process, so services are covered without administrator rights.
// Returns an empty map on failure; callers then leave the memory fields out.
std::map<DWORD, ProcMemory> query_process_memory() {
    std::map<DWORD, ProcMemory> result;
    using fn_t = LONG(WINAPI*)(ULONG, void*, ULONG, ULONG*);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto fn = ntdll ? reinterpret_cast<fn_t>(reinterpret_cast<void*>(GetProcAddress(ntdll, "NtQuerySystemInformation"))) : nullptr;
    if (!fn) return result;
    const ULONG kSystemProcessInformation = 5;
    const LONG kLengthMismatch = static_cast<LONG>(0xC0000004);
    std::vector<uint64_t> buf(256 * 1024 / sizeof(uint64_t));
    ULONG needed = 0;
    LONG status = kLengthMismatch;
    for (int attempt = 0; attempt < 8; ++attempt) {
        status = fn(kSystemProcessInformation, buf.data(), static_cast<ULONG>(buf.size() * sizeof(uint64_t)), &needed);
        if (status != kLengthMismatch) break;
        // Processes can start between calls, so leave some room.
        size_t bytes = std::max<size_t>(buf.size() * sizeof(uint64_t) * 2, static_cast<size_t>(needed) + 64 * 1024);
        if (bytes > 64 * 1024 * 1024) return result;
        buf.assign(bytes / sizeof(uint64_t) + 1, 0);
    }
    if (status < 0) return result;
    const auto* base = reinterpret_cast<const uint8_t*>(buf.data());
    const size_t size = buf.size() * sizeof(uint64_t);
    size_t offset = 0;
    while (offset + sizeof(SysProcInfo) <= size) {
        const auto* info = reinterpret_cast<const SysProcInfo*>(base + offset);
        ProcMemory m;
        m.working_set = info->working_set;
        m.private_bytes = info->private_bytes;
        m.handles = info->handle_count;
        result[static_cast<DWORD>(reinterpret_cast<uintptr_t>(info->pid))] = m;
        if (info->next_offset == 0) break;
        offset += info->next_offset;
    }
    return result;
}

json cmd_proc_list(const json& p) {
    std::string filter = get_string(p, "name");
    bool include_memory = get_bool(p, "include_memory", false);
    auto list = snapshot_processes();
    std::sort(list.begin(), list.end(), [](const ProcEntry& a, const ProcEntry& b) { return a.pid < b.pid; });
    std::map<DWORD, ProcMemory> memory;
    if (include_memory) memory = query_process_memory();
    json arr = json::array();
    for (const auto& e : list) {
        std::string name = wide_to_utf8(e.name);
        if (!filter.empty() && !contains_ci(name, filter)) continue;
        json item{{"pid", e.pid}, {"ppid", e.ppid}, {"name", name}, {"threads", e.threads}};
        if (include_memory) {
            auto it = memory.find(e.pid);
            if (it != memory.end()) {
                item["working_set_bytes"] = it->second.working_set;
                item["private_bytes"] = it->second.private_bytes;
            }
        }
        arr.push_back(std::move(item));
    }
    return json{{"count", arr.size()}, {"processes", arr}};
}

bool find_process(const json& p, DWORD& pid, ProcEntry& entry) {
    if (p.contains("pid") && !p["pid"].is_null()) {
        int64_t v = get_int(p, "pid", 0);
        if (v <= 0 || v > 0xFFFFFFFFLL) throw vb_error("invalid_param", "pid out of range");
        pid = static_cast<DWORD>(v);
        for (const auto& e : snapshot_processes()) {
            if (e.pid == pid) {
                entry = e;
                return true;
            }
        }
        return false;
    }
    std::string name = get_string(p, "name");
    if (name.empty()) throw vb_error("invalid_param", "provide pid or name");
    if (name.find('.') == std::string::npos) name += ".exe";
    for (const auto& e : snapshot_processes()) {
        if (iequals(wide_to_utf8(e.name), name)) {
            entry = e;
            pid = e.pid;
            return true;
        }
    }
    for (const auto& e : snapshot_processes()) {
        if (contains_ci(wide_to_utf8(e.name), name)) {
            entry = e;
            pid = e.pid;
            return true;
        }
    }
    return false;
}

json cmd_proc_get(const json& p) {
    DWORD pid = 0;
    ProcEntry entry;
    if (!find_process(p, pid, entry)) throw vb_error("process_not_found", "process not found");
    json out{{"pid", entry.pid}, {"ppid", entry.ppid}, {"name", wide_to_utf8(entry.name)}, {"threads", entry.threads},
             {"path", nullptr}, {"start_time", nullptr}, {"start_time_unix", nullptr}, {"kernel_time_ms", nullptr},
             {"user_time_ms", nullptr}, {"working_set_bytes", nullptr}, {"private_bytes", nullptr}, {"handle_count", nullptr},
             {"accessible", false}};
    auto memory = query_process_memory();
    auto it = memory.find(pid);
    if (it != memory.end()) {
        out["working_set_bytes"] = it->second.working_set;
        out["private_bytes"] = it->second.private_bytes;
        out["handle_count"] = it->second.handles;
    }
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h) h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h) return out;
    out["accessible"] = true;
    wchar_t path[32768]{};
    DWORD path_len = 32768;
    if (QueryFullProcessImageNameW(h, 0, path, &path_len)) out["path"] = wide_to_utf8(path);
    FILETIME creation{}, exit_time{}, kernel{}, user{};
    if (GetProcessTimes(h, &creation, &exit_time, &kernel, &user)) {
        out["start_time"] = filetime_iso(creation);
        out["start_time_unix"] = filetime_unix(creation);
        auto ms = [](const FILETIME& ft) { return ft_u64(ft) / 10000ULL; };
        out["kernel_time_ms"] = ms(kernel);
        out["user_time_ms"] = ms(user);
    }
    CloseHandle(h);
    return out;
}

json cmd_proc_metrics(const json& p) {
    DWORD pid = 0;
    ProcEntry entry;
    if (!find_process(p, pid, entry)) throw vb_error("process_not_found", "process not found");
    int window_s = static_cast<int>(get_int(p, "window_s", 1));
    if (window_s < 1 || window_s > 10) window_s = 1;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h) h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h) throw vb_error("access_denied", "cannot open process for metrics");
    auto proc_times = [&](uint64_t& kernel, uint64_t& user) {
        FILETIME c{}, e{}, k{}, u{};
        if (!GetProcessTimes(h, &c, &e, &k, &u)) return false;
        kernel = ft_u64(k);
        user = ft_u64(u);
        return true;
    };
    uint64_t ka = 0, ua = 0;
    CpuTimes sa = system_cpu();
    if (!proc_times(ka, ua)) {
        CloseHandle(h);
        throw vb_error("proc_times_failed", "GetProcessTimes failed");
    }
    std::this_thread::sleep_for(std::chrono::seconds(window_s));
    uint64_t kb = 0, ub = 0;
    CpuTimes sb = system_cpu();
    bool ok = proc_times(kb, ub);
    PROCESS_MEMORY_COUNTERS_EX pmc{};
    pmc.cb = sizeof(pmc);
    GetProcessMemoryInfo(h, reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc), sizeof(pmc));
    DWORD handles = 0;
    GetProcessHandleCount(h, &handles);
    CloseHandle(h);
    if (!ok) throw vb_error("proc_times_failed", "GetProcessTimes failed");
    uint64_t system_delta = (sb.kernel - sa.kernel) + (sb.user - sa.user);
    uint64_t proc_delta = (kb - ka) + (ub - ua);
    double cpu = system_delta > 0 ? 100.0 * static_cast<double>(proc_delta) / static_cast<double>(system_delta) : 0.0;
    return json{{"pid", pid},
                {"name", wide_to_utf8(entry.name)},
                {"window_s", window_s},
                {"cpu_percent", cpu},
                {"working_set_bytes", static_cast<uint64_t>(pmc.WorkingSetSize)},
                {"private_bytes", static_cast<uint64_t>(pmc.PrivateUsage)},
                {"handle_count", handles},
                {"cpu_basis", "process user+kernel delta / system user+kernel delta"}};
}

struct MonitorEntry {
    int index = 0;
    RECT rect{};
    RECT work{};
    bool primary = false;
    std::wstring device;
};

BOOL CALLBACK monitor_proc(HMONITOR hmon, HDC, LPRECT, LPARAM lp) {
    auto* list = reinterpret_cast<std::vector<MonitorEntry>*>(lp);
    MONITORINFOEXW mi{};
    mi.cbSize = sizeof(mi);
    if (!GetMonitorInfoW(hmon, &mi)) return TRUE;
    MonitorEntry e;
    e.index = static_cast<int>(list->size());
    e.rect = mi.rcMonitor;
    e.work = mi.rcWork;
    e.primary = (mi.dwFlags & MONITORINFOF_PRIMARY) != 0;
    e.device = mi.szDevice;
    list->push_back(std::move(e));
    return TRUE;
}

json rect_json(const RECT& r) {
    return json{{"left", r.left}, {"top", r.top}, {"right", r.right}, {"bottom", r.bottom}, {"width", r.right - r.left},
                {"height", r.bottom - r.top}};
}

json cmd_monitors(const json&) {
    std::vector<MonitorEntry> list;
    EnumDisplayMonitors(nullptr, nullptr, monitor_proc, reinterpret_cast<LPARAM>(&list));
    json arr = json::array();
    for (const auto& e : list) {
        arr.push_back(json{{"index", e.index}, {"device", wide_to_utf8(e.device)}, {"primary", e.primary},
                           {"bounds", rect_json(e.rect)}, {"work_area", rect_json(e.work)},
                           {"width", e.rect.right - e.rect.left}, {"height", e.rect.bottom - e.rect.top}});
    }
    return json{{"count", arr.size()}, {"monitors", arr}};
}

int encoder_clsid(const wchar_t* mime, CLSID* clsid) {
    UINT num = 0, size = 0;
    Gdiplus::GetImageEncodersSize(&num, &size);
    if (size == 0) return -1;
    std::vector<BYTE> buf(size);
    auto* info = reinterpret_cast<Gdiplus::ImageCodecInfo*>(buf.data());
    if (Gdiplus::GetImageEncoders(num, size, info) != Gdiplus::Ok) return -1;
    for (UINT i = 0; i < num; ++i) {
        if (wcscmp(info[i].MimeType, mime) == 0) {
            *clsid = info[i].Clsid;
            return 0;
        }
    }
    return -1;
}

struct CaptureRes {
    HDC screen = nullptr;
    HDC mem = nullptr;
    HBITMAP bmp = nullptr;
    HGDIOBJ old = nullptr;
    ~CaptureRes() {
        if (mem && old) SelectObject(mem, old);
        if (bmp) DeleteObject(bmp);
        if (mem) DeleteDC(mem);
        if (screen) ReleaseDC(nullptr, screen);
    }
};

observation_image capture(const json& p) {
    std::vector<MonitorEntry> monitors;
    EnumDisplayMonitors(nullptr, nullptr, monitor_proc, reinterpret_cast<LPARAM>(&monitors));
    int left = 0, top = 0, right = 0, bottom = 0;
    json monitor_desc;
    std::string monitor = "primary";
    auto it = p.find("monitor");
    if (it != p.end()) {
        if (it->is_string()) monitor = it->get<std::string>();
        else if (it->is_number_integer()) monitor = std::to_string(it->get<int>());
    }
    if (monitor == "all") {
        left = GetSystemMetrics(SM_XVIRTUALSCREEN);
        top = GetSystemMetrics(SM_YVIRTUALSCREEN);
        right = left + GetSystemMetrics(SM_CXVIRTUALSCREEN);
        bottom = top + GetSystemMetrics(SM_CYVIRTUALSCREEN);
        monitor_desc = json{{"device", "virtual"}};
    } else {
        int idx = 0;
        if (monitor != "primary" && !monitor.empty()) {
            try {
                idx = std::stoi(monitor);
            } catch (...) {
                idx = 0;
            }
        }
        const MonitorEntry* chosen = nullptr;
        for (const auto& m : monitors) {
            if (monitor == "primary" ? m.primary : m.index == idx) {
                chosen = &m;
                break;
            }
        }
        if (!chosen && !monitors.empty()) chosen = &monitors[0];
        if (!chosen) throw vb_error("capture_failed", "no monitor is visible from this desktop session");
        left = chosen->rect.left;
        top = chosen->rect.top;
        right = chosen->rect.right;
        bottom = chosen->rect.bottom;
        monitor_desc = json{{"index", chosen->index}, {"device", wide_to_utf8(chosen->device)}, {"primary", chosen->primary},
                            {"bounds", rect_json(chosen->rect)}};
    }
    int width = right - left, height = bottom - top;
    if (width <= 0 || height <= 0) throw vb_error("capture_failed", "invalid screen bounds");
    std::string format = get_string(p, "format", "png");
    int quality = static_cast<int>(get_int(p, "quality", 85));
    if (quality < 1 || quality > 100) quality = 85;
    int max_width = static_cast<int>(get_int(p, "max_width", 1600));
    if (max_width < 0 || max_width > 16384) max_width = 1600;

    CaptureRes res;
    res.screen = GetDC(nullptr);
    if (!res.screen) throw vb_error("capture_failed", "GetDC(NULL) failed");
    res.mem = CreateCompatibleDC(res.screen);
    res.bmp = CreateCompatibleBitmap(res.screen, width, height);
    if (!res.mem || !res.bmp) throw vb_error("capture_failed", "GDI bitmap allocation failed");
    res.old = SelectObject(res.mem, res.bmp);
    if (!BitBlt(res.mem, 0, 0, width, height, res.screen, left, top, SRCCOPY | CAPTUREBLT) &&
        !BitBlt(res.mem, 0, 0, width, height, res.screen, left, top, SRCCOPY)) {
        throw vb_error("capture_failed", "BitBlt failed");
    }
    int out_w = width, out_h = height;
    if (max_width > 0 && width > max_width) {
        out_w = max_width;
        out_h = std::max(1, static_cast<int>(static_cast<int64_t>(height) * out_w / width));
    }
    std::unique_ptr<Gdiplus::Bitmap> image(Gdiplus::Bitmap::FromHBITMAP(res.bmp, nullptr));
    if (!image || image->GetLastStatus() != Gdiplus::Ok) throw vb_error("encode_failed", "GDI+ image conversion failed");
    std::unique_ptr<Gdiplus::Bitmap> scaled;
    Gdiplus::Bitmap* src = image.get();
    if (out_w != width || out_h != height) {
        scaled.reset(new Gdiplus::Bitmap(out_w, out_h, PixelFormat32bppARGB));
        Gdiplus::Graphics g(scaled.get());
        g.SetInterpolationMode(Gdiplus::InterpolationModeHighQualityBicubic);
        g.DrawImage(image.get(), 0, 0, out_w, out_h);
        src = scaled.get();
    }
    CLSID clsid{};
    bool jpeg = format == "jpeg" || format == "jpg";
    if (encoder_clsid(jpeg ? L"image/jpeg" : L"image/png", &clsid) != 0) throw vb_error("encode_failed", "GDI+ encoder missing");
    Gdiplus::EncoderParameters params{};
    params.Count = 1;
    params.Parameter[0].Guid = Gdiplus::EncoderQuality;
    params.Parameter[0].Type = Gdiplus::EncoderParameterValueTypeLong;
    params.Parameter[0].NumberOfValues = 1;
    ULONG q = static_cast<ULONG>(quality);
    params.Parameter[0].Value = &q;
    IStream* stream = nullptr;
    if (FAILED(CreateStreamOnHGlobal(nullptr, TRUE, &stream)) || !stream) throw vb_error("encode_failed", "CreateStreamOnHGlobal failed");
    Gdiplus::Status st = src->Save(stream, &clsid, jpeg ? &params : nullptr);
    if (st != Gdiplus::Ok) {
        stream->Release();
        throw vb_error("encode_failed", "GDI+ Save failed");
    }
    STATSTG stat{};
    stream->Stat(&stat, STATFLAG_NONAME);
    size_t nbytes = static_cast<size_t>(stat.cbSize.QuadPart);
    std::vector<uint8_t> bytes(nbytes);
    HGLOBAL hg = nullptr;
    GetHGlobalFromStream(stream, &hg);
    void* ptr = hg ? GlobalLock(hg) : nullptr;
    if (ptr) std::memcpy(bytes.data(), ptr, nbytes);
    if (ptr) GlobalUnlock(hg);
    stream->Release();
    if (!ptr) throw vb_error("encode_failed", "screenshot bytes unavailable");
    observation_image out;
    out.mime = jpeg ? "image/jpeg" : "image/png";
    out.bytes = std::move(bytes);
    out.meta = json{{"mime", out.mime},
                    {"format", jpeg ? "jpeg" : "png"},
                    {"width", out_w},
                    {"height", out_h},
                    {"original_width", width},
                    {"original_height", height},
                    {"bytes", out.bytes.size()},
                    {"monitor", monitor_desc},
                    {"captured_at", iso_now_utc()}};
    json frame = register_frame(left, top, width, height, out_w, out_h, monitor_desc.dump());
    out.meta.update(frame);
    return out;
}

struct WindowCtx {
    json arr = json::array();
    std::wstring filter;
    bool visible_only = true;
    bool include_untitled = false;
};

BOOL CALLBACK enum_window_cb(HWND hwnd, LPARAM lp) {
    auto* c = reinterpret_cast<WindowCtx*>(lp);
    if (c->arr.size() >= 2000) return FALSE;
    bool visible = IsWindowVisible(hwnd) != FALSE;
    if (c->visible_only && !visible) return TRUE;
    int len = GetWindowTextLengthW(hwnd);
    if (len == 0 && !c->include_untitled) return TRUE;
    std::wstring title(static_cast<size_t>(len) + 1, L'\0');
    if (len > 0) GetWindowTextW(hwnd, &title[0], len + 1);
    title.resize(static_cast<size_t>(len > 0 ? len : 0));
    if (!c->filter.empty() && title.find(c->filter) == std::wstring::npos) return TRUE;
    wchar_t cls[256]{};
    GetClassNameW(hwnd, cls, 256);
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    RECT r{};
    GetWindowRect(hwnd, &r);
    c->arr.push_back(json{{"window_ref", window_ref(hwnd, pid)},
                          {"title", wide_to_utf8(title)},
                          {"class_name", wide_to_utf8(cls)},
                          {"process_id", pid},
                          {"visible", visible},
                          {"foreground", hwnd == GetForegroundWindow()},
                          {"rect", rect_json(r)}});
    return TRUE;
}

json cmd_windows(const json& p) {
    WindowCtx ctx;
    ctx.visible_only = !get_bool(p, "include_invisible", false);
    ctx.include_untitled = get_bool(p, "include_untitled", true);
    ctx.filter = utf8_to_wide(get_string(p, "title_contains"));
    HWND fg = GetForegroundWindow();
    EnumWindows(enum_window_cb, reinterpret_cast<LPARAM>(&ctx));
    return json{{"count", ctx.arr.size()}, {"foreground", fg ? json(hwnd_hex(fg)) : json(nullptr)}, {"windows", ctx.arr}};
}

}  // namespace

json cmd_services(const json&) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) throw_win32("service_error", "OpenSCManagerW failed");
    std::vector<BYTE> buf(256 * 1024);
    DWORD needed = 0, returned = 0, resume = 0;
    BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, buf.data(),
                                    static_cast<DWORD>(buf.size()), &needed, &returned, &resume, nullptr);
    if (!ok && GetLastError() == ERROR_MORE_DATA) {
        buf.resize(std::max<size_t>(needed + 4096, buf.size() * 2));
        resume = 0;
        ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, buf.data(),
                                   static_cast<DWORD>(buf.size()), &needed, &returned, &resume, nullptr);
    }
    if (!ok) {
        DWORD err = GetLastError();
        CloseServiceHandle(scm);
        throw_win32("service_error", "EnumServicesStatusExW failed", err);
    }
    auto* svc = reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW*>(buf.data());
    json arr = json::array();
    const char* names[] = {"", "stopped", "start_pending", "stop_pending", "running", "continue_pending", "pause_pending", "paused"};
    for (DWORD i = 0; i < returned; ++i) {
        DWORD state = svc[i].ServiceStatusProcess.dwCurrentState;
        arr.push_back(json{{"name", wide_to_utf8(svc[i].lpServiceName ? svc[i].lpServiceName : L"")},
                           {"display_name", wide_to_utf8(svc[i].lpDisplayName ? svc[i].lpDisplayName : L"")},
                           {"state", state <= 7 ? names[state] : "unknown"},
                           {"process_id", svc[i].ServiceStatusProcess.dwProcessId}});
    }
    CloseServiceHandle(scm);
    return json{{"count", arr.size()}, {"services", arr}};
}

json observation_dispatch(const std::string& cmd, const json& params) {
    if (cmd == "sys.info") return cmd_sys_info(params);
    if (cmd == "sys.stats") return cmd_sys_stats(params);
    if (cmd == "service.list") return cmd_services(params);
    if (cmd == "proc.list") return cmd_proc_list(params);
    if (cmd == "proc.get") return cmd_proc_get(params);
    if (cmd == "proc.metrics") return cmd_proc_metrics(params);
    if (cmd == "desktop.monitors") return cmd_monitors(params);
    if (cmd == "window.list") return cmd_windows(params);
    throw vb_error("UNSUPPORTED", "unsupported command: " + cmd);
}

bool observation_is_screenshot(const std::string& cmd) {
    return cmd == "desktop.screenshot";
}

observation_image observation_capture(const json& params) {
    return capture(params);
}
