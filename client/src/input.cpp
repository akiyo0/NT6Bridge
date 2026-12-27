#include "input.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <chrono>
#include <thread>
#include <map>
#include <vector>

#include <psa/crypto.h>

namespace {

struct MonitorInfo {
    RECT rect{};
    bool primary = false;
    std::wstring device;
};

BOOL CALLBACK mon_proc(HMONITOR hmon, HDC, LPRECT, LPARAM lp) {
    auto* list = reinterpret_cast<std::vector<MonitorInfo>*>(lp);
    MONITORINFOEXW mi{};
    mi.cbSize = sizeof(mi);
    if (!GetMonitorInfoW(hmon, &mi)) return TRUE;
    MonitorInfo m;
    m.rect = mi.rcMonitor;
    m.primary = (mi.dwFlags & MONITORINFOF_PRIMARY) != 0;
    m.device = mi.szDevice;
    list->push_back(std::move(m));
    return TRUE;
}

std::vector<MonitorInfo> monitors() {
    std::vector<MonitorInfo> list;
    EnumDisplayMonitors(nullptr, nullptr, mon_proc, reinterpret_cast<LPARAM>(&list));
    return list;
}

struct Frame {
    std::string id;
    int left = 0, top = 0, src_w = 0, src_h = 0, out_w = 0, out_h = 0;
    std::string layout;
    HWND foreground = nullptr;
    uint64_t created_ms = 0;
    bool used = false;
    std::string monitor;
};

std::map<std::string, Frame> g_frames;
std::string g_last_frame;

uint64_t now_ms() {
    return GetTickCount64();
}

std::string random_hex(size_t bytes) {
    std::vector<uint8_t> b(bytes);
    if (psa_generate_random(b.data(), b.size()) != PSA_SUCCESS) throw vb_error("entropy_failed", "random source failed");
    static const char* hex = "0123456789abcdef";
    std::string out;
    for (uint8_t x : b) {
        out.push_back(hex[x >> 4]);
        out.push_back(hex[x & 15]);
    }
    return out;
}

std::string get_s(const json& p, const char* k, const std::string& def = "") {
    auto it = p.find(k);
    if (it == p.end() || it->is_null()) return def;
    if (!it->is_string()) throw vb_error("invalid_param", std::string(k) + " must be a string");
    return it->get<std::string>();
}

int64_t get_i(const json& p, const char* k, int64_t def = 0) {
    auto it = p.find(k);
    if (it == p.end() || it->is_null()) return def;
    if (it->is_number_integer()) return it->get<int64_t>();
    if (it->is_number_unsigned()) return static_cast<int64_t>(it->get<uint64_t>());
    if (it->is_string()) {
        try {
            return std::stoll(it->get<std::string>());
        } catch (...) {
        }
    }
    throw vb_error("invalid_param", std::string(k) + " must be an integer");
}

Frame* fresh_frame(const std::string& id) {
    auto it = g_frames.find(id);
    if (it == g_frames.end()) throw vb_error("STALE_FRAME", "unknown or expired frame_id");
    Frame& f = it->second;
    if (f.used) throw vb_error("STALE_FRAME", "frame was already used by an input action; capture a new frame");
    if (now_ms() - f.created_ms > 30000) {
        g_frames.erase(it);
        throw vb_error("STALE_FRAME", "frame is older than 30 seconds");
    }
    if (layout_hash() != f.layout) throw vb_error("LAYOUT_CHANGED", "display layout changed since the frame was captured");
    if (GetForegroundWindow() != f.foreground) throw vb_error("TARGET_CHANGED", "foreground window changed since the frame was captured");
    return &f;
}

void consume(Frame* f) {
    f->used = true;
}

void map_point(const Frame& f, int x, int y, int& dx, int& dy) {
    if (x < 0 || y < 0 || x >= f.out_w || y >= f.out_h) throw vb_error("invalid_param", "point is outside the captured image");
    auto map_axis = [](int v, int out_n, int src_n, int origin) {
        if (out_n <= 1) return origin + src_n / 2;
        return origin + static_cast<int>(std::llround(static_cast<double>(v) * (src_n - 1) / (out_n - 1)));
    };
    dx = map_axis(x, f.out_w, f.src_w, f.left);
    dy = map_axis(y, f.out_h, f.src_h, f.top);
    // The point must remain inside the monitor rectangle (gaps between monitors are not clickable).
    if (dx < f.left || dy < f.top || dx >= f.left + f.src_w || dy >= f.top + f.src_h) {
        throw vb_error("invalid_param", "mapped point is outside the captured monitor");
    }
}

void sleep_ms(int ms) {
    if (ms > 0) std::this_thread::sleep_for(std::chrono::milliseconds(ms));
}

void send_inputs(std::vector<INPUT>& in) {
    if (in.empty()) return;
    UINT sent = SendInput(static_cast<UINT>(in.size()), in.data(), sizeof(INPUT));
    if (sent != in.size()) {
        DWORD err = GetLastError();
        std::string hint = (err == ERROR_ACCESS_DENIED || err == 0) ? " (UIPI may block input; run the agent elevated in the interactive desktop)" : "";
        throw_win32("input_failed", "SendInput injected " + std::to_string(sent) + "/" + std::to_string(in.size()) + " events" + hint, err);
    }
}

void send_one(INPUT& in) {
    std::vector<INPUT> v{in};
    send_inputs(v);
}

struct Button {
    DWORD down, up, data;
};

Button button_spec(const std::string& raw) {
    std::string b = raw;
    std::transform(b.begin(), b.end(), b.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (b == "left" || b.empty()) return {MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, 0};
    if (b == "right") return {MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, 0};
    if (b == "middle") return {MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, 0};
    throw vb_error("invalid_param", "button must be left, right or middle");
}

void button_event(const Button& b, bool down) {
    INPUT in{};
    in.type = INPUT_MOUSE;
    in.mi.dwFlags = down ? b.down : b.up;
    in.mi.mouseData = b.data;
    send_one(in);
}

void move_cursor(int x, int y) {
    // Use absolute SendInput with virtual desktop normalization, rounded to the nearest pixel.
    int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
    int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
    int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    if (vw <= 0 || vh <= 0) throw vb_error("no_desktop", "no interactive desktop");
    INPUT in{};
    in.type = INPUT_MOUSE;
    in.mi.dx = static_cast<LONG>((static_cast<int64_t>(x - vx) * 65535 + (vw - 1) / 2) / std::max(1, vw - 1));
    in.mi.dy = static_cast<LONG>((static_cast<int64_t>(y - vy) * 65535 + (vh - 1) / 2) / std::max(1, vh - 1));
    in.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
    send_one(in);
    sleep_ms(12);
}

// --- approved key allowlist ---
struct KeySpec {
    WORD vk;
    bool extended;
};

KeySpec key_token(const std::string& raw) {
    std::string t = raw;
    size_t b = t.find_first_not_of(" \t");
    size_t e = t.find_last_not_of(" \t");
    t = b == std::string::npos ? "" : t.substr(b, e - b + 1);
    std::transform(t.begin(), t.end(), t.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (t.size() == 1) {
        char c = t[0];
        if (c >= 'a' && c <= 'z') return {static_cast<WORD>(std::toupper(c)), false};
        if (c >= '0' && c <= '9') return {static_cast<WORD>(c), false};
        throw vb_error("KEY_NOT_ALLOWED", "key not in the approved list: " + raw);
    }
    if (t == "ctrl" || t == "control") return {VK_CONTROL, false};
    if (t == "shift") return {VK_SHIFT, false};
    if (t == "alt") return {VK_MENU, false};
    if (t == "enter" || t == "return") return {VK_RETURN, false};
    if (t == "esc" || t == "escape") return {VK_ESCAPE, false};
    if (t == "tab") return {VK_TAB, false};
    if (t == "space") return {VK_SPACE, false};
    if (t == "backspace") return {VK_BACK, false};
    if (t == "delete") return {VK_DELETE, true};
    if (t == "insert") return {VK_INSERT, true};
    if (t == "home") return {VK_HOME, true};
    if (t == "end") return {VK_END, true};
    if (t == "pageup") return {VK_PRIOR, true};
    if (t == "pagedown") return {VK_NEXT, true};
    if (t == "up") return {VK_UP, true};
    if (t == "down") return {VK_DOWN, true};
    if (t == "left") return {VK_LEFT, true};
    if (t == "right") return {VK_RIGHT, true};
    if (t.size() >= 2 && t[0] == 'f') {
        char* end = nullptr;
        long n = std::strtol(t.c_str() + 1, &end, 10);
        if (end && *end == '\0' && n >= 1 && n <= 12) return {static_cast<WORD>(VK_F1 + n - 1), false};
    }
    throw vb_error("KEY_NOT_ALLOWED", "key not in the approved list: " + raw);
}

void key_event(const KeySpec& k, bool up) {
    INPUT in{};
    in.type = INPUT_KEYBOARD;
    in.ki.wVk = k.vk;
    in.ki.wScan = static_cast<WORD>(MapVirtualKeyW(k.vk, MAPVK_VK_TO_VSC));
    in.ki.dwFlags = (up ? KEYEVENTF_KEYUP : 0) | (k.extended ? KEYEVENTF_EXTENDEDKEY : 0);
    send_one(in);
}

bool focus_is_password() {
    GUITHREADINFO gti{};
    gti.cbSize = sizeof(gti);
    if (!GetGUIThreadInfo(0, &gti) || !gti.hwndFocus) return false;
    wchar_t cls[64]{};
    GetClassNameW(gti.hwndFocus, cls, 64);
    if (_wcsicmp(cls, L"Edit") != 0) return false;
    LONG_PTR style = GetWindowLongPtrW(gti.hwndFocus, GWL_STYLE);
    return (style & ES_PASSWORD) != 0;
}

}  // namespace

std::string layout_hash() {
    auto list = monitors();
    std::string text;
    for (const auto& m : list) {
        char buf[160];
        std::snprintf(buf, sizeof(buf), "%s|%ld,%ld,%ld,%ld|%d;", wide_to_utf8(m.device).c_str(), m.rect.left, m.rect.top,
                      m.rect.right, m.rect.bottom, m.primary ? 1 : 0);
        text += buf;
    }
    uint8_t digest[32];
    size_t out_len = 0;
    if (psa_hash_compute(PSA_ALG_SHA_256, reinterpret_cast<const uint8_t*>(text.data()), text.size(), digest, sizeof(digest), &out_len) != PSA_SUCCESS) {
        return "0000000000000000";
    }
    static const char* hex = "0123456789abcdef";
    std::string out;
    for (int i = 0; i < 8; ++i) {
        out.push_back(hex[digest[i] >> 4]);
        out.push_back(hex[digest[i] & 15]);
    }
    return out;
}

json register_frame(int left, int top, int src_w, int src_h, int out_w, int out_h, const std::string& monitor_desc) {
    if (g_frames.size() > 16) g_frames.clear();
    Frame f;
    f.id = random_hex(16);
    f.left = left;
    f.top = top;
    f.src_w = src_w;
    f.src_h = src_h;
    f.out_w = out_w;
    f.out_h = out_h;
    f.layout = layout_hash();
    f.foreground = GetForegroundWindow();
    f.created_ms = now_ms();
    f.monitor = monitor_desc;
    g_frames[f.id] = f;
    g_last_frame = f.id;
    return json{{"frame_id", f.id}, {"layout_version", f.layout},
                {"foreground_window_ref", f.foreground ? json(window_ref(f.foreground, 0)) : json(nullptr)},
                {"failed_windows", 0}};
}

void invalidate_frames() {
    for (auto& kv : g_frames) kv.second.used = true;
}

std::string window_ref(HWND hwnd, DWORD pid) {
    if (pid == 0) GetWindowThreadProcessId(hwnd, &pid);
    char buf[64];
    std::snprintf(buf, sizeof(buf), "w1-%08lx-%llx", pid, static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(hwnd)));
    return buf;
}

static bool parse_window_ref(const std::string& ref, HWND& hwnd, DWORD& pid) {
    unsigned long p = 0;
    unsigned long long h = 0;
    if (std::sscanf(ref.c_str(), "w1-%8lx-%llx", &p, &h) != 2) return false;
    pid = static_cast<DWORD>(p);
    hwnd = reinterpret_cast<HWND>(static_cast<uintptr_t>(h));
    if (!IsWindow(hwnd)) return false;
    DWORD actual = 0;
    GetWindowThreadProcessId(hwnd, &actual);
    return actual == pid;
}

json input_dispatch(const std::string& cmd, const json& p) {
    if (cmd == "input.cursor_pos") {
        POINT pt{};
        if (!GetCursorPos(&pt)) throw vb_error("cursor_failed", "GetCursorPos failed");
        return json{{"x", pt.x}, {"y", pt.y}};
    }
    if (cmd == "desktop.wait_change") {
        std::string fid = get_s(p, "frame_id");
        auto it = g_frames.find(fid);
        if (it == g_frames.end()) throw vb_error("STALE_FRAME", "unknown frame_id");
        Frame f = it->second;
        int64_t timeout = get_i(p, "timeout_ms", 5000);
        if (timeout < 250 || timeout > 10000) throw vb_error("invalid_param", "timeout_ms must be in 250..10000");
        auto sample = [&](std::vector<uint8_t>& out) {
            HDC screen = GetDC(nullptr);
            HDC mem = CreateCompatibleDC(screen);
            HBITMAP bmp = CreateCompatibleBitmap(screen, f.src_w, f.src_h);
            HGDIOBJ old = SelectObject(mem, bmp);
            BITMAPINFO bmi{};
            bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bmi.bmiHeader.biWidth = f.src_w;
            bmi.bmiHeader.biHeight = -f.src_h;
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = BI_RGB;
            out.resize(static_cast<size_t>(f.src_w) * f.src_h * 4);
            BitBlt(mem, 0, 0, f.src_w, f.src_h, screen, f.left, f.top, SRCCOPY | CAPTUREBLT);
            GetDIBits(mem, bmp, 0, f.src_h, out.data(), &bmi, DIB_RGB_COLORS);
            SelectObject(mem, old);
            DeleteObject(bmp);
            DeleteDC(mem);
            ReleaseDC(nullptr, screen);
        };
        std::vector<uint8_t> base, cur;
        sample(base);
        uint64_t start = now_ms();
        while (now_ms() - start < static_cast<uint64_t>(timeout)) {
            sleep_ms(200);
            sample(cur);
            if (cur != base) return json{{"changed", true}, {"waited_ms", now_ms() - start}};
        }
        return json{{"changed", false}, {"waited_ms", now_ms() - start}};
    }
    if (cmd == "window.focus") {
        HWND hwnd = nullptr;
        DWORD pid = 0;
        std::string ref = get_s(p, "window_ref");
        if (!parse_window_ref(ref, hwnd, pid)) throw vb_error("TARGET_CHANGED", "window_ref is not valid for a current window");
        if (IsIconic(hwnd)) ShowWindow(hwnd, SW_RESTORE);
        HWND fg = GetForegroundWindow();
        DWORD fg_thread = fg ? GetWindowThreadProcessId(fg, nullptr) : 0;
        DWORD cur_thread = GetCurrentThreadId();
        bool attached = fg_thread && fg_thread != cur_thread && AttachThreadInput(cur_thread, fg_thread, TRUE);
        SetForegroundWindow(hwnd);
        BringWindowToTop(hwnd);
        SetFocus(hwnd);
        if (attached) AttachThreadInput(cur_thread, fg_thread, FALSE);
        bool focused = GetForegroundWindow() == hwnd;
        invalidate_frames();
        return json{{"window_ref", ref}, {"focused", focused}, {"foreground_window_ref", GetForegroundWindow() ? json(window_ref(GetForegroundWindow(), 0)) : json(nullptr)}};
    }
    if (cmd == "window.control") {
        HWND hwnd = nullptr;
        DWORD pid = 0;
        std::string ref = get_s(p, "window_ref");
        if (!parse_window_ref(ref, hwnd, pid)) throw vb_error("TARGET_CHANGED", "window_ref is not valid for a current window");
        std::string action = get_s(p, "action");
        std::transform(action.begin(), action.end(), action.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        bool ok = false;
        if (action == "minimize") ok = ShowWindow(hwnd, SW_MINIMIZE) != FALSE || IsIconic(hwnd);
        else if (action == "maximize") ok = ShowWindow(hwnd, SW_MAXIMIZE) != FALSE || IsZoomed(hwnd);
        else if (action == "restore") ok = ShowWindow(hwnd, SW_RESTORE) != FALSE;
        else throw vb_error("invalid_param", "action must be minimize, maximize or restore");
        invalidate_frames();
        return json{{"window_ref", ref}, {"action", action}, {"ok", ok}, {"minimized", IsIconic(hwnd) != FALSE}, {"maximized", IsZoomed(hwnd) != FALSE}};
    }

    // Frame-bound mouse and keyboard actions.
    Frame* f = fresh_frame(get_s(p, "frame_id"));
    if (cmd == "input.mouse_move") {
        int dx = 0, dy = 0;
        map_point(*f, static_cast<int>(get_i(p, "x")), static_cast<int>(get_i(p, "y")), dx, dy);
        move_cursor(dx, dy);
        consume(f);
        POINT pt{};
        GetCursorPos(&pt);
        return json{{"x", pt.x}, {"y", pt.y}, {"submitted", true}};
    }
    if (cmd == "input.mouse_click") {
        int dx = 0, dy = 0;
        map_point(*f, static_cast<int>(get_i(p, "x")), static_cast<int>(get_i(p, "y")), dx, dy);
        Button b = button_spec(get_s(p, "button", "left"));
        int count = static_cast<int>(get_i(p, "count", 1));
        if (count != 1 && count != 2) throw vb_error("invalid_param", "count must be 1 or 2");
        move_cursor(dx, dy);
        for (int i = 0; i < count; ++i) {
            button_event(b, true);
            sleep_ms(20);
            button_event(b, false);
            if (i + 1 < count) sleep_ms(60);
        }
        consume(f);
        return json{{"submitted", true}, {"x", dx}, {"y", dy}, {"count", count}, {"button", get_s(p, "button", "left")}};
    }
    if (cmd == "input.mouse_drag") {
        int fx = 0, fy = 0, tx = 0, ty = 0;
        map_point(*f, static_cast<int>(get_i(p, "from_x")), static_cast<int>(get_i(p, "from_y")), fx, fy);
        map_point(*f, static_cast<int>(get_i(p, "to_x")), static_cast<int>(get_i(p, "to_y")), tx, ty);
        Button b = button_spec(get_s(p, "button", "left"));
        int duration = static_cast<int>(get_i(p, "duration_ms", 500));
        if (duration < 10 || duration > 3000) throw vb_error("invalid_param", "duration_ms must be in 10..3000");
        const int steps = 20;
        move_cursor(fx, fy);
        button_event(b, true);
        bool released = false;
        try {
            for (int i = 1; i <= steps; ++i) {
                move_cursor(fx + (tx - fx) * i / steps, fy + (ty - fy) * i / steps);
                sleep_ms(duration / steps);
            }
            button_event(b, false);
            released = true;
        } catch (...) {
            if (!released) {
                try { button_event(b, false); } catch (...) {}
            }
            throw;
        }
        consume(f);
        return json{{"submitted", true}, {"released", released}, {"from", json::array({fx, fy})}, {"to", json::array({tx, ty})}};
    }
    if (cmd == "input.mouse_scroll") {
        int dx = 0, dy = 0;
        map_point(*f, static_cast<int>(get_i(p, "x")), static_cast<int>(get_i(p, "y")), dx, dy);
        int delta = static_cast<int>(get_i(p, "delta"));
        if (delta == 0 || delta < -10 || delta > 10) throw vb_error("invalid_param", "delta must be non-zero in -10..10");
        bool horizontal = p.value("horizontal", false);
        move_cursor(dx, dy);
        INPUT in{};
        in.type = INPUT_MOUSE;
        in.mi.dwFlags = horizontal ? MOUSEEVENTF_HWHEEL : MOUSEEVENTF_WHEEL;
        in.mi.mouseData = static_cast<DWORD>(static_cast<LONG>(delta * WHEEL_DELTA));
        send_one(in);
        consume(f);
        return json{{"submitted", true}, {"delta", delta}, {"horizontal", horizontal}};
    }
    if (cmd == "input.key_type") {
        std::string text = get_s(p, "text");
        if (text.empty()) throw vb_error("invalid_param", "text is empty");
        if (focus_is_password()) throw vb_error("TARGET_CHANGED", "focus is in a password field; typing refused");
        std::wstring w = utf8_to_wide(text);
        size_t count = 0;
        for (size_t i = 0; i < w.size(); ++i) {
            wchar_t ch = w[i];
            if ((ch >= 0xD800 && ch <= 0xDBFF) && i + 1 < w.size()) {
                ++i;
                count++;
            } else {
                count++;
            }
        }
        if (count > 1024) throw vb_error("TOO_LARGE", "text exceeds 1024 Unicode code points");
        for (size_t i = 0; i < w.size(); ++i) {
            wchar_t ch = w[i];
            if (ch == L'\r' || ch == L'\n' || ch == L'\t') {
                if (ch == L'\r' && i + 1 < w.size() && w[i + 1] == L'\n') continue;
                KeySpec k = ch == L'\t' ? KeySpec{VK_TAB, false} : KeySpec{VK_RETURN, false};
                key_event(k, false);
                sleep_ms(10);
                key_event(k, true);
                continue;
            }
            if (ch < 0x20) continue;
            INPUT in{};
            in.type = INPUT_KEYBOARD;
            in.ki.wScan = static_cast<WORD>(ch);
            in.ki.dwFlags = KEYEVENTF_UNICODE;
            send_one(in);
            in.ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
            send_one(in);
        }
        consume(f);
        return json{{"submitted", true}, {"code_points", count}};
    }
    if (cmd == "input.key_press") {
        std::string combo = get_s(p, "key");
        std::vector<std::string> tokens;
        size_t pos = 0;
        while (pos <= combo.size()) {
            size_t plus = combo.find('+', pos);
            tokens.push_back(combo.substr(pos, plus == std::string::npos ? std::string::npos : plus - pos));
            if (plus == std::string::npos) break;
            pos = plus + 1;
        }
        if (tokens.size() > 4) throw vb_error("invalid_param", "combination too long");
        std::vector<KeySpec> keys;
        for (const auto& t : tokens) keys.push_back(key_token(t));
        for (size_t i = 0; i + 1 < keys.size(); ++i) key_event(keys[i], false);
        sleep_ms(10);
        key_event(keys.back(), false);
        sleep_ms(40);
        key_event(keys.back(), true);
        for (size_t i = keys.size() - 1; i-- > 0;) key_event(keys[i], true);
        consume(f);
        return json{{"submitted", true}, {"key", combo}, {"tokens", keys.size()}};
    }
    throw vb_error("UNSUPPORTED", "unsupported input command: " + cmd);
}
