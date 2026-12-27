#include "gui.h"

#include "core.h"
#include "files.h"
#include "state.h"

#include <commctrl.h>
#include <shlobj.h>

#include <atomic>
#include <cstdio>
#include <functional>
#include <memory>
#include <string>
#include <thread>

#ifndef VB_TARGET_ADDRESS
#define VB_TARGET_ADDRESS ""
#endif
#ifndef VB_CA_PIN
#define VB_CA_PIN ""
#endif

// One page of standard Windows controls: system font, system colors, no owner drawing.
namespace {

constexpr int IDC_ADDR = 101;
constexpr int IDC_SELF = 102;
constexpr int IDC_PAIR = 103;
constexpr int IDC_CONNECT = 104;
constexpr int IDC_AUTO = 105;
constexpr int IDC_STATUS = 106;
constexpr int IDC_KEEP_AWAKE = 107;
constexpr int IDC_LOG = 108;
constexpr int IDC_ABOUT = 109;
constexpr int IDC_ADDROOT = 110;
constexpr int IDC_CODE = 113;
constexpr UINT WM_VB_ACCESS = WM_APP + 5;
constexpr int IDC_EXIT = 115;

constexpr UINT WM_VB_LOG = WM_APP + 1;
constexpr UINT WM_VB_DONE = WM_APP + 2;
constexpr UINT WM_VB_OFFER = WM_APP + 3;
constexpr UINT WM_VB_TEXT = WM_APP + 4;  // wParam: control id, lParam: new std::wstring

const wchar_t* const kCodeIdle = L"-";
constexpr uint16_t kDefaultPort = 48622;

struct done_msg {
    int action = 0;
    bool ok = false;
    std::wstring text;
};

struct offer_msg {
    vb_offer offer;
    std::string host;
    uint16_t port;
};

HWND g_hwnd = nullptr;
HWND g_log = nullptr;
HFONT g_font = nullptr;
HFONT g_code = nullptr;
int g_dpi = 96;
bool g_closing = false;
bool g_pairing = false;
bool g_paired = false;
bool g_busy = false;
bool g_connecting = false;
session_control g_session;
COLORREF g_status_color = RGB(95, 95, 95);
bool g_auto = false;
std::wstring auto_path() { return state_dir() + L"\\auto-connect.txt"; }

std::wstring endpoint(const std::string& host, uint16_t port) {
    return utf8_to_wide(host + (port == kDefaultPort ? "" : ":" + std::to_string(port)));
}

int px(int value) {
    return MulDiv(value, g_dpi, 96);
}

void append_log(const std::wstring& line) {
    if (!g_log) return;
    if (GetWindowTextLengthW(g_log) > 24000) SetWindowTextW(g_log, L"");
    int len = GetWindowTextLengthW(g_log);
    SendMessageW(g_log, EM_SETSEL, static_cast<WPARAM>(len), static_cast<LPARAM>(len));
    std::wstring text = line + L"\r\n";
    SendMessageW(g_log, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(text.c_str()));
    SendMessageW(g_log, EM_SCROLLCARET, 0, 0);
}

void post_log(const std::string& text) {
    log_line(text);
    auto* w = new std::wstring(utf8_to_wide(text));
    if (g_hwnd) PostMessageW(g_hwnd, WM_VB_LOG, 0, reinterpret_cast<LPARAM>(w));
    else delete w;
}

void set_text(int id, const std::wstring& text) {
    SetDlgItemTextW(g_hwnd, id, text.c_str());
}

void set_status(const std::wstring& text, COLORREF color = RGB(95, 95, 95)) {
    g_status_color = color;
    set_text(IDC_STATUS, text);
}

void post_text(int id, const std::wstring& text) {
    auto* w = new std::wstring(text);
    if (g_hwnd) PostMessageW(g_hwnd, WM_VB_TEXT, static_cast<WPARAM>(id), reinterpret_cast<LPARAM>(w));
    else delete w;
}

void post_status(const std::wstring& text) {
    post_text(IDC_STATUS, text);
}

void post_access(const std::wstring& address, const json& state) {
    const std::string mode = state.value("state", "authenticated");
    const bool full = mode == "interactive", view = mode == "read_only";
    const auto color = full ? RGB(176, 55, 24) : view ? RGB(0, 104, 164) : RGB(0, 115, 68);
    auto* text = new std::wstring(address + (full ? L" - Full access" : view ? L" - Read-only" : L" - Connected, no access"));
    PostMessageW(g_hwnd, WM_VB_ACCESS, color, reinterpret_cast<LPARAM>(text));
}

const char* control_name(const std::string& cmd) {
    if (cmd == "input.mouse_move") return "Move pointer";
    if (cmd == "input.mouse_click") return "Click";
    if (cmd == "input.mouse_drag") return "Drag";
    if (cmd == "input.mouse_scroll") return "Scroll";
    if (cmd == "input.key_type") return "Type text";
    if (cmd == "input.key_press") return "Press key";
    if (cmd == "window.focus") return "Focus window";
    if (cmd == "window.control") return "Adjust window";
    return "Other action";
}

bool read_address(std::string& host, uint16_t& port) {
    wchar_t buf[256]{};
    GetDlgItemTextW(g_hwnd, IDC_ADDR, buf, ARRAYSIZE(buf));
    std::string text = wide_to_utf8(buf);
    // Accept "host:port" or plain host (default port 48622).
    port = kDefaultPort;
    host = text;
    size_t colon = text.rfind(':');
    if (colon != std::string::npos) {
        host = text.substr(0, colon);
        std::string p = text.substr(colon + 1);
        try {
            size_t used = 0;
            int v = std::stoi(p, &used);
            if (used != p.size()) throw std::exception();
            if (v <= 0 || v > 65535) throw std::exception();
            port = static_cast<uint16_t>(v);
        } catch (...) {
            MessageBoxW(g_hwnd, L"Port must be between 1 and 65535.", L"Invalid address", MB_OK | MB_ICONWARNING);
            return false;
        }
    }
    if (host.empty() || host.find_first_of("|: \t\r\n") != std::string::npos) {
        MessageBoxW(g_hwnd, L"Enter a server IP or host name, optionally followed by :port.", L"Invalid address", MB_OK | MB_ICONWARNING);
        return false;
    }
    return true;
}

void disable_auto_connect() {
    if (file_exists(auto_path()) && !DeleteFileW(auto_path().c_str()))
        throw std::runtime_error("Cannot remove the saved connection setting.");
    g_auto = false;
}

void update_controls() {
    auto enable = [](int id, bool on) { EnableWindow(GetDlgItem(g_hwnd, id), on); };
    enable(IDC_ADDR, !g_busy);
    const bool active = g_connecting || g_pairing;
    enable(IDC_CONNECT, (active && !g_session.stop.load()) || (g_paired && !g_busy));
    enable(IDC_PAIR, !g_busy);
    set_text(IDC_PAIR, g_paired ? L"&Unpair..." : L"&Pair");
    set_text(IDC_CONNECT, g_pairing ? L"&Cancel" : g_connecting ? L"&Disconnect" : L"&Connect");
    CheckMenuItem(GetMenu(g_hwnd), IDC_AUTO, MF_BYCOMMAND | (g_auto ? MF_CHECKED : MF_UNCHECKED));
    EnableMenuItem(GetMenu(g_hwnd), IDC_AUTO, g_paired ? MF_ENABLED : MF_GRAYED);
    for (UINT id : {IDC_SELF, IDC_ADDROOT}) EnableMenuItem(GetMenu(g_hwnd), id, g_busy ? MF_GRAYED : MF_ENABLED);

    // Disabling the focused button would leave the keyboard without a target.
    HWND focus = GetFocus();
    if (GetActiveWindow() != g_hwnd || (focus && focus != g_hwnd && IsWindowEnabled(focus))) return;
    for (int id : {IDC_CONNECT, IDC_PAIR}) {
        HWND button = GetDlgItem(g_hwnd, id);
        if (IsWindowEnabled(button)) { SetFocus(button); break; }
    }
}

void worker_selfcheck() {
    try {
        json r = run_selfcheck();
        bool ok = r.value("ok", false);
        std::string summary;
        for (const auto& c : r["checks"]) {
            summary += std::string(c.value("ok", false) ? "[PASS] " : "[FAIL] ") + c.value("name", "") + " - " +
                       c.value("detail", "") + "\n";
        }
        auto* m = new done_msg{IDC_SELF, ok, utf8_to_wide(summary)};
        PostMessageW(g_hwnd, WM_VB_DONE, 0, reinterpret_cast<LPARAM>(m));
    } catch (const std::exception& e) {
        auto* m = new done_msg{IDC_SELF, false, utf8_to_wide(e.what())};
        PostMessageW(g_hwnd, WM_VB_DONE, 0, reinterpret_cast<LPARAM>(m));
    }
}

void worker_offer(std::string host, uint16_t port) {
    try {
        vb_offer offer = perform_offer(host, port);
        auto* m = new offer_msg{std::move(offer), host, port};
        PostMessageW(g_hwnd, WM_VB_OFFER, 0, reinterpret_cast<LPARAM>(m));
    } catch (const std::exception& e) {
        auto* m = new done_msg{IDC_PAIR, false, utf8_to_wide(std::string("Pairing offer failed: ") + e.what())};
        PostMessageW(g_hwnd, WM_VB_DONE, 0, reinterpret_cast<LPARAM>(m));
    }
}

void worker_enroll(vb_offer offer, std::string host, uint16_t port) {
    try {
        perform_enroll(host, port, offer, [](const std::string& fp) {
            post_status(L"Check the code on the console and click Allow within 2 minutes.");
            post_text(IDC_CODE, utf8_to_wide(fp.substr(0, 17)));
            post_log("Device public key SHA-256:\r\n" + fp);
        }, &g_session.stop);
        auto* m = new done_msg{IDC_PAIR, true, L"Paired. Connecting..."};
        PostMessageW(g_hwnd, WM_VB_DONE, 0, reinterpret_cast<LPARAM>(m));
    } catch (const std::exception& e) {
        auto* m = new done_msg{IDC_PAIR, false, utf8_to_wide(std::string("Pairing or connection failed: ") + e.what())};
        PostMessageW(g_hwnd, WM_VB_DONE, 0, reinterpret_cast<LPARAM>(m));
    }
}

void worker_connect(std::string host, uint16_t port) {
    vb_identity id;
    std::string err;
    if (!load_identity(id, err)) {
        std::string msg = err.empty() ? "Pair with the console first." : err;
        auto* m = new done_msg{IDC_CONNECT, false, utf8_to_wide(msg)};
        PostMessageW(g_hwnd, WM_VB_DONE, 0, reinterpret_cast<LPARAM>(m));
        return;
    }
    int attempt = 0;
    std::string fatal_reason;
    while (!g_session.stop.load()) {
        session_event on_event = [&attempt, address = endpoint(host, port)](const std::string& event, const json& data) {
            if (event == "connected") {
                attempt = 0;
                std::string text = "Connected: " + data.value("tls", "?") + " / " + data.value("alpn", "?") + " / " +
                                   data.value("cipher", "?") + ", session " + data.value("session_id", "?");
                post_log(text);
                post_access(address, data.at("state"));
            } else if (event == "state") {
                post_access(address, data);
                post_log("Access: " + data.value("state", "?") + ", grant_epoch=" +
                         std::to_string(data.value("grant_epoch", 0)));
            } else if (event == "control") {
                post_log(std::string("MCP: ") + control_name(data.value("cmd", "")));
            } else if (event == "closed" || event == "rejected") {
                post_log("Session ended: " + data.value("reason", "?"));
            }
        };
        try {
            session_result r = run_business_session(host, port, id, 0, &g_session, on_event);
            if (g_session.stop.load()) {
                auto* m = new done_msg{IDC_CONNECT, true, L"Sharing stopped"};
                PostMessageW(g_hwnd, WM_VB_DONE, 0, reinterpret_cast<LPARAM>(m));
                return;
            }
            fatal_reason = r.reason;
            if (fatal_reason == "SESSION_CLOSED_BY_USER") {
                auto* m = new done_msg{IDC_CONNECT, true, L"Console disconnected"};
                PostMessageW(g_hwnd, WM_VB_DONE, 0, reinterpret_cast<LPARAM>(m));
                return;
            }
        } catch (const vb_error& e) {
            fatal_reason = e.code;
            post_log(std::string("Connection lost: ") + e.code + " " + e.what());
        } catch (const std::exception& e) {
            fatal_reason = "DISCONNECTED";
            post_log(std::string("Connection lost: ") + e.what());
        }

        if (fatal_reason == "IDENTITY_MISMATCH" || fatal_reason == "REVOKED" || fatal_reason == "PAIRING_CLOSED" ||
            fatal_reason == "PAIRING_MODE" || fatal_reason == "TLS_ALERT" || fatal_reason == "VERSION_MISMATCH" ||
            fatal_reason == "NO_IDENTITY" || fatal_reason == "AUTH_FAILED") {
            auto* m = new done_msg{IDC_CONNECT, false, utf8_to_wide("Connection refused: " + fatal_reason + " (no automatic retry)")};
            PostMessageW(g_hwnd, WM_VB_DONE, 0, reinterpret_cast<LPARAM>(m));
            return;
        }
        if (g_session.stop.load()) break;

        attempt++;
        if (attempt > 5) {
            auto* m = new done_msg{IDC_CONNECT, false, L"Five reconnect attempts failed"};
            PostMessageW(g_hwnd, WM_VB_DONE, 0, reinterpret_cast<LPARAM>(m));
            return;
        }
        static const int delays[] = {1, 2, 4, 8, 15};
        int seconds = delays[attempt - 1];
        post_log("Connection lost (" + fatal_reason + "). Retrying in " + std::to_string(seconds) + " seconds (" + std::to_string(attempt) + "/5)");
        post_status(L"Connection lost. Reconnecting...");
        for (int i = 0; i < seconds * 10 && !g_session.stop.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
    auto* m = new done_msg{IDC_CONNECT, true, L"Sharing stopped"};
    PostMessageW(g_hwnd, WM_VB_DONE, 0, reinterpret_cast<LPARAM>(m));
}

void start_worker(std::function<void()> fn) {
    g_busy = true;
    update_controls();
    std::thread([fn = std::move(fn)]() { fn(); }).detach();
}

void refresh_identity() {
    vb_identity id;
    std::string err;
    g_paired = load_identity(id, err);
    // Fill the address once; keep whatever the user typed after that.
    if (!GetWindowTextLengthW(GetDlgItem(g_hwnd, IDC_ADDR))) {
        auto address = g_paired ? endpoint(id.console_host, id.console_port) : utf8_to_wide(VB_TARGET_ADDRESS);
        if (g_paired && file_exists(auto_path())) {
            try {
                address = utf8_to_wide(read_file_utf8(auto_path()));
                g_auto = true;
            } catch (const std::exception& e) { append_log(utf8_to_wide(e.what())); }
        }
        if (address.size() > 6 && address.substr(address.size() - 6) == L":48622") address.resize(address.size() - 6);
        set_text(IDC_ADDR, address);
    }
    if (g_paired) {
        set_status(L"Paired - disconnected", RGB(0, 92, 156));
    } else {
        set_status(err.empty() ? L"Not paired" : L"Cannot read pairing data. See the log.");
        if (!err.empty()) append_log(utf8_to_wide(err));
    }
    set_text(IDC_CODE, kCodeIdle);
    update_controls();
}

HWND widget(int id, const wchar_t* cls, const wchar_t* label, int x, int y, int w, int h, DWORD flags = 0, HFONT font = nullptr) {
    DWORD ex = lstrcmpiW(cls, L"EDIT") == 0 ? WS_EX_CLIENTEDGE : 0;
    HWND child = CreateWindowExW(ex, cls, label, WS_CHILD | WS_VISIBLE | flags, px(x), px(y), px(w), px(h), g_hwnd,
                                 reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), nullptr, nullptr);
    SendMessageW(child, WM_SETFONT, reinterpret_cast<WPARAM>(font ? font : g_font), TRUE);
    return child;
}

void create_controls() {
    HDC dc = GetDC(g_hwnd);
    g_dpi = GetDeviceCaps(dc, LOGPIXELSY);
    ReleaseDC(g_hwnd, dc);

    NONCLIENTMETRICSW metrics{};
    metrics.cbSize = sizeof(metrics);
    SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(metrics), &metrics, 0);
    g_font = CreateFontIndirectW(&metrics.lfMessageFont);
    g_code = CreateFontW(-px(24), 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                         CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");

    HMENU tools = CreatePopupMenu();
    AppendMenuW(tools, MF_STRING, IDC_AUTO, L"&Connect on launch");
    AppendMenuW(tools, MF_STRING, IDC_SELF, L"Run &self-check");
    AppendMenuW(tools, MF_STRING, IDC_ADDROOT, L"Share a read-only &folder...");
    AppendMenuW(tools, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(tools, MF_STRING, IDC_EXIT, L"E&xit");
    HMENU menu = CreateMenu();
    AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(tools), L"&Tools");
    AppendMenuW(menu, MF_STRING, IDC_ABOUT, L"&About");
    SetMenu(g_hwnd, menu);

    widget(-1, L"BUTTON", L"Server console", 12, 8, 456, 118, BS_GROUPBOX);
    widget(-1, L"STATIC", L"&Address:", 26, 35, 64, 18);
    widget(IDC_ADDR, L"EDIT", L"", 92, 31, 240, 24, WS_TABSTOP | ES_AUTOHSCROLL);
    widget(IDC_KEEP_AWAKE, L"BUTTON", L"&Keep awake", 346, 31, 112, 24, WS_TABSTOP | BS_AUTOCHECKBOX);
    widget(-1, L"STATIC", L"Status:", 26, 66, 64, 18);
    widget(IDC_STATUS, L"STATIC", L"", 92, 66, 366, 18, SS_NOPREFIX);
    widget(IDC_PAIR, L"BUTTON", L"&Pair", 26, 90, 210, 26, WS_TABSTOP);
    widget(IDC_CONNECT, L"BUTTON", L"&Connect", 248, 90, 210, 26, WS_TABSTOP);

    widget(-1, L"BUTTON", L"Device code (compare with the console)", 12, 134, 456, 62, BS_GROUPBOX);
    widget(IDC_CODE, L"STATIC", kCodeIdle, 24, 156, 432, 32, SS_CENTER | SS_CENTERIMAGE | SS_NOPREFIX, g_code);

    widget(-1, L"BUTTON", L"Activity log", 12, 204, 456, 134, BS_GROUPBOX);
    g_log = widget(IDC_LOG, L"EDIT", L"", 24, 226, 432, 100, WS_TABSTOP | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL);
}

std::wstring failure_text(int action, const std::wstring& detail) {
    auto has = [&](const wchar_t* part) { return detail.find(part) != std::wstring::npos; };
    if (action == IDC_PAIR && g_session.stop.load()) return L"Pairing canceled";
    if (has(L"REVOKED")) return L"Pairing revoked. Unpair here, then pair again.";
    if (has(L"approval timed out")) return L"Approval timed out. Pair again.";
    if (has(L"REJECTED_BY_USER")) return L"Console declined pairing";
    if (has(L"PAIRING_BUSY")) return L"Another request is pending. Try again later.";
    if (has(L"PAIRING_CLOSED")) return L"Console is not accepting pairing requests";
    return L"Connection failed. Check the console and log.";
}

void begin_pairing() {
    std::string host;
    uint16_t port;
    if (!read_address(host, port)) return;
    g_pairing = true;
    g_session.stop.store(false);
    set_text(IDC_CODE, L"");
    set_status(L"Requesting pairing...");
    append_log(L"Pairing started.");
    start_worker([host, port]() { worker_offer(host, port); });
}

void begin_connect() {
    std::string host;
    uint16_t port;
    if (!read_address(host, port)) return;
    if (g_auto) {
        try { write_file_utf8_atomic(auto_path(), wide_to_utf8(endpoint(host, port))); }
        catch (const std::exception& e) { append_log(utf8_to_wide(e.what())); }
    }
    set_status(L"Connecting...", RGB(0, 92, 156));
    append_log(L"Connecting to the console.");
    g_connecting = true;
    g_session.stop.store(false);
    start_worker([host, port]() { worker_connect(host, port); });
}

void add_shared_folder() {
    BROWSEINFOW bi{};
    bi.hwndOwner = g_hwnd;
    bi.lpszTitle = L"Select a folder to share as read-only";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
    if (!pidl) return;
    wchar_t path[MAX_PATH]{};
    if (SHGetPathFromIDListW(pidl, path)) {
        json out;
        if (files_add_root(path, out) && out.value("ok", false))
            append_log(L"Shared read-only folder: " + utf8_to_wide(out.value("path", "")));
        else
            append_log(L"Cannot share folder: " + utf8_to_wide(out.value("error", "unknown")));
    }
    CoTaskMemFree(pidl);
}

void unpair() {
    if (MessageBoxW(g_hwnd, L"Unpairing deletes the local private key, certificate and pairing record.\r\nContinue?", L"Unpair",
                    MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
        return;
    try {
        disable_auto_connect();
        clear_identity();
    } catch (const std::exception& e) {
        MessageBoxW(g_hwnd, utf8_to_wide(e.what()).c_str(), L"Cannot unpair", MB_ICONERROR);
        return;
    }
    append_log(L"Local identity removed. Revoke the old device on the console.");
    refresh_identity();
}

LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CTLCOLORSTATIC:
            if (GetDlgCtrlID(reinterpret_cast<HWND>(lp)) == IDC_STATUS) {
                auto dc = reinterpret_cast<HDC>(wp);
                SetTextColor(dc, g_status_color);
                SetBkColor(dc, GetSysColor(COLOR_BTNFACE));
                return reinterpret_cast<LRESULT>(GetSysColorBrush(COLOR_BTNFACE));
            }
            return DefWindowProcW(hwnd, msg, wp, lp);
        case WM_VB_ACCESS: {
            std::unique_ptr<std::wstring> text(reinterpret_cast<std::wstring*>(lp));
            if (!g_session.stop.load()) set_status(*text, static_cast<COLORREF>(wp));
            return 0;
        }
        case WM_CREATE:
            g_hwnd = hwnd;
            create_controls();
            refresh_identity();
            append_log(L"NT6Bridge " + utf8_to_wide(VB_VERSION) + L". Use only on computers you own or have permission to access.");
            return 0;
        case WM_VB_LOG: {
            std::unique_ptr<std::wstring> text(reinterpret_cast<std::wstring*>(lp));
            append_log(*text);
            return 0;
        }
        case WM_VB_TEXT: {
            std::unique_ptr<std::wstring> text(reinterpret_cast<std::wstring*>(lp));
            if (wp != IDC_STATUS) set_text(static_cast<int>(wp), *text);
            else if (!g_session.stop.load()) set_status(*text, RGB(0, 92, 156));
            return 0;
        }
        case WM_VB_OFFER: {
            std::unique_ptr<offer_msg> m(reinterpret_cast<offer_msg*>(lp));
            if (g_closing) { DestroyWindow(hwnd); return 0; }
            const std::string pin = VB_CA_PIN;
            const std::string actual = format_fingerprint(m->offer.ca_sha256);
            bool verified = !pin.empty() && actual == format_fingerprint(pin);
            if (pin.empty() && !g_session.stop.load()) {
                std::wstring question = L"Compare this fingerprint with the console. Continue only if they match exactly.\r\n\r\n" + utf8_to_wide(actual);
                verified = MessageBoxW(hwnd, question.c_str(), L"Verify console", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) == IDYES;
            }
            if (!verified || g_session.stop.load()) {
                g_pairing = g_busy = false;
                refresh_identity();
                set_status(g_session.stop.load() || pin.empty() ? L"Pairing canceled" : L"Certificate mismatch. Pairing stopped. Check the address.");
                return 0;
            }
            start_worker([offer = std::move(m->offer), host = m->host, port = m->port]() { worker_enroll(offer, host, port); });
            return 0;
        }
        case WM_VB_DONE: {
            std::unique_ptr<done_msg> m(reinterpret_cast<done_msg*>(lp));
            append_log(m->text);
            if (g_closing) { DestroyWindow(hwnd); return 0; }
            g_busy = false;
            if (m->action == IDC_PAIR || m->action == IDC_CONNECT) {
                g_pairing = g_connecting = false;
                refresh_identity();
                if (!m->ok) set_status(failure_text(m->action, m->text), RGB(176, 55, 24));
                else if (m->action == IDC_PAIR && g_paired && !g_session.stop.load()) begin_connect();
            } else {
                set_status(m->ok ? L"Self-check passed" : L"Self-check failed. See the log.");
                update_controls();
            }
            return 0;
        }
        case WM_COMMAND:
            switch (LOWORD(wp)) {
                case IDC_KEEP_AWAKE: {
                    if (HIWORD(wp) != BN_CLICKED) break;
                    const bool awake = IsDlgButtonChecked(hwnd, IDC_KEEP_AWAKE) == BST_CHECKED;
                    // Keep the request on the UI thread across session reconnects.
                    if (!SetThreadExecutionState(ES_CONTINUOUS | (awake ? ES_SYSTEM_REQUIRED : 0))) {
                        CheckDlgButton(hwnd, IDC_KEEP_AWAKE, awake ? BST_UNCHECKED : BST_CHECKED);
                        MessageBoxW(hwnd, L"Windows could not change the sleep request.", L"Keep awake", MB_ICONWARNING);
                    }
                    break;
                }
                case IDC_CONNECT:
                    if (g_connecting || g_pairing) {
                        g_session.stop.store(true);
                        set_status(L"Disconnecting...");
                        update_controls();
                    } else if (!g_busy && g_paired) begin_connect();
                    break;
                case IDC_PAIR:
                    if (!g_busy) {
                        if (g_paired) unpair();
                        else begin_pairing();
                    }
                    break;
                case IDC_ABOUT:
                    MessageBoxW(hwnd, (L"NT6Bridge Agent " + utf8_to_wide(VB_VERSION) +
                        (sizeof(void*) == 8 ? L" (x64)" : L" (x86)")).c_str(), L"About NT6Bridge", MB_OK | MB_ICONINFORMATION);
                    break;
                case IDC_AUTO:
                    if (!g_paired) break;
                    try {
                        if (g_auto) disable_auto_connect();
                        else {
                            std::string host;
                            uint16_t port;
                            if (!read_address(host, port)) break;
                            write_file_utf8_atomic(auto_path(), wide_to_utf8(endpoint(host, port)));
                            g_auto = true;
                        }
                        update_controls();
                    } catch (const std::exception& e) {
                        MessageBoxW(hwnd, utf8_to_wide(e.what()).c_str(), L"Connect on launch", MB_ICONWARNING);
                    }
                    break;
                case IDC_SELF:
                    if (!g_busy) start_worker([]() { worker_selfcheck(); });
                    break;
                case IDC_ADDROOT:
                    if (!g_busy) add_shared_folder();
                    break;
                case IDC_EXIT:
                    SendMessageW(hwnd, WM_CLOSE, 0, 0);
                    break;
            }
            return 0;
        case WM_CLOSE:
            g_session.stop.store(true);
            if (g_busy) {
                g_closing = true;
                set_status(L"Closing...");
                return 0;
            }
            DestroyWindow(hwnd);
            return 0;
        case WM_DESTROY:
            SetThreadExecutionState(ES_CONTINUOUS);
            PostQuitMessage(0);
            return 0;
        default:
            return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

}  // namespace

int run_gui(HINSTANCE instance, int show_cmd) {
    ensure_directories(state_dir() + L"\\logs");
    log_sink().open(state_dir() + L"\\logs");

    INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&controls);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = instance;
    wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"NT6BridgeAgentWindow";
    if (!RegisterClassExW(&wc)) return 1;

    HDC dc = GetDC(nullptr);
    g_dpi = GetDeviceCaps(dc, LOGPIXELSY);
    ReleaseDC(nullptr, dc);
    RECT area{0, 0, px(480), px(348)};
    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    AdjustWindowRect(&area, style, TRUE);
    int width = area.right - area.left, height = area.bottom - area.top;
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"NT6Bridge Agent", style,
                                (GetSystemMetrics(SM_CXSCREEN) - width) / 2, (GetSystemMetrics(SM_CYSCREEN) - height) / 2,
                                width, height, nullptr, nullptr, instance, nullptr);
    if (!hwnd) return 1;
    ShowWindow(hwnd, show_cmd);
    UpdateWindow(hwnd);
    if (g_paired && g_auto) begin_connect();

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (IsDialogMessageW(hwnd, &msg)) continue;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    DeleteObject(g_font);
    DeleteObject(g_code);
    return 0;
}
