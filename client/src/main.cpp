#include "common.h"
#include "gui.h"
#include "core.h"
#include "files.h"
#include "state.h"

#include <cstdio>
#include <mbedtls/build_info.h>
#include <psa/crypto.h>
#include <psa/crypto_extra.h>
#include <objidl.h>
#include <propidl.h>
#include <gdiplus.h>
#include <shellapi.h>

namespace {

struct options {
    bool selfcheck = false;
    bool pair_test = false;
    bool connect_only = false;
    bool show_version = false;
    std::string report_path;
    std::string console;
    std::string expect_sha256;
    int hold_seconds = 2;
    std::string add_root;
};

void print_usage() {
    std::printf(
        "NT6Bridge Agent %s (VB/1)\n"
        "Usage:\n"
        "  vb-agent.exe                         Start the visible agent window (normal use)\n"
        "  vb-agent.exe --selfcheck --report <path>\n"
        "  vb-agent.exe --pair-test --console <ip:port> [--expect-sha256 <hex>] --report <path>\n"
        "  vb-agent.exe --version\n"
        "\n"
        "The command-line modes exist for compatibility testing; normal use is the graphical window.\n",
        VB_VERSION);
}

options parse_args(int argc, wchar_t** argv) {
    options opt;
    for (int i = 1; i < argc; ++i) {
        std::string a = wide_to_utf8(argv[i]);
        auto next = [&](const char* name) -> std::string {
            if (i + 1 >= argc) throw vb_error("bad_arguments", std::string(name) + " requires a value");
            return wide_to_utf8(argv[++i]);
        };
        if (a == "--selfcheck") opt.selfcheck = true;
        else if (a == "--pair-test") opt.pair_test = true;
        else if (a == "--connect-only") opt.connect_only = true;
        else if (a == "--version" || a == "-V") opt.show_version = true;
        else if (a == "--report") opt.report_path = next("--report");
        else if (a == "--console") opt.console = next("--console");
        else if (a == "--expect-sha256") opt.expect_sha256 = next("--expect-sha256");
        else if (a == "--add-root") opt.add_root = next("--add-root");
        else if (a == "--hold-seconds") {
            std::string v = next("--hold-seconds");
            try {
                opt.hold_seconds = std::stoi(v);
            } catch (...) {
                throw vb_error("bad_arguments", "--hold-seconds must be an integer");
            }
            if (opt.hold_seconds < 0 || opt.hold_seconds > 86400) throw vb_error("bad_arguments", "--hold-seconds must be 0..86400");
        }
        else if (a == "--help" || a == "-h") {
            print_usage();
            std::exit(0);
        } else {
            throw vb_error("bad_arguments", "unknown argument: " + a);
        }
    }
    return opt;
}

bool parse_console(const std::string& text, std::string& host, uint16_t& port) {
    std::string h = text;
    port = 48622;
    size_t colon = text.rfind(':');
    if (colon != std::string::npos) {
        h = text.substr(0, colon);
        try {
            int v = std::stoi(text.substr(colon + 1));
            if (v <= 0 || v > 65535) return false;
            port = static_cast<uint16_t>(v);
        } catch (...) {
            return false;
        }
    }
    if (h.empty()) return false;
    host = h;
    return true;
}

void write_report(const std::string& path, const json& report) {
    try {
        std::wstring w = utf8_to_wide(path);
        ensure_directories(state_dir());
        write_file_utf8_atomic(w, report.dump(2) + "\n");
    } catch (const std::exception& e) {
        std::fprintf(stderr, "failed to write report: %s\n", e.what());
    }
}

}  // namespace

int vb_main(int argc, wchar_t** argv) {
    SetConsoleOutputCP(CP_UTF8);
    SetProcessDPIAware();

    options opt;
    try {
        opt = parse_args(argc, argv);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "argument error: %s\n", e.what());
        print_usage();
        return 2;
    }
    if (opt.show_version) {
        std::printf("vb-agent %s (%s) Mbed TLS %s, TLS 1.3 only, VB/1\n", VB_VERSION, sizeof(void*) == 8 ? "x64" : "x86",
                    MBEDTLS_VERSION_STRING);
        return 0;
    }

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }
    if (psa_crypto_init() != PSA_SUCCESS) {
        std::fprintf(stderr, "psa_crypto_init failed\n");
        WSACleanup();
        return 1;
    }

    Gdiplus::GdiplusStartupInput gdi_input;
    ULONG_PTR gdi_token = 0;
    if (Gdiplus::GdiplusStartup(&gdi_token, &gdi_input, nullptr) != Gdiplus::Ok) {
        std::fprintf(stderr, "GdiplusStartup failed\n");
        mbedtls_psa_crypto_free();
        WSACleanup();
        return 1;
    }

    ensure_directories(state_dir() + L"\\logs");
    log_sink().open(state_dir() + L"\\logs");
    files_init();
    log_line(std::string("agent starting, version ") + VB_VERSION + (sizeof(void*) == 8 ? " x64" : " x86"));

    if (!opt.add_root.empty()) {
        json out;
        bool ok = files_add_root(utf8_to_wide(opt.add_root), out);
        std::printf("%s\n", out.dump(2).c_str());
        if (!opt.report_path.empty()) write_report(opt.report_path, out);
        mbedtls_psa_crypto_free();
        WSACleanup();
        return ok ? 0 : 1;
    }

    int rc = 0;
    if (opt.selfcheck || opt.pair_test || opt.connect_only) {
        try {
            json report;
            if (opt.connect_only) {
                vb_identity id;
                std::string err;
                if (!load_identity(id, err)) throw vb_error("NO_IDENTITY", err.empty() ? "no identity; pair first" : err);
                std::string host = opt.console.empty() ? id.console_host : opt.console;
                uint16_t port = id.console_port;
                if (!opt.console.empty()) {
                    if (!parse_console(opt.console, host, port)) throw vb_error("bad_arguments", "invalid --console value");
                }
                report["identity"] = json{{"device_id", id.device_id}};
                session_result r = run_business_session(host, port, id, opt.hold_seconds, nullptr, nullptr);
                report["business"] = json{{"tls_version", r.tls_version},
                                          {"alpn", r.alpn},
                                          {"cipher", r.cipher},
                                          {"session_id", r.session_id},
                                          {"reason", r.reason},
                                          {"pings_sent", r.pings_sent},
                                          {"frames_received", r.frames_received},
                                          {"state", r.state}};
                report["ok"] = r.connected && (r.reason == "OK" || r.reason == "STOPPED");
                if (!r.connected) throw vb_error(r.reason.empty() ? "OFFLINE" : r.reason, "business session failed: " + r.reason);
                if (!report["ok"].get<bool>()) throw vb_error(r.reason, "business session ended: " + r.reason);
            } else if (opt.pair_test) {
                if (opt.console.empty()) throw vb_error("bad_arguments", "--pair-test requires --console <ip:port>");
                std::string host;
                uint16_t port = 0;
                if (!parse_console(opt.console, host, port)) throw vb_error("bad_arguments", "invalid --console value");
                report = run_pair_test(host, port, opt.expect_sha256);
            } else {
                report = run_selfcheck();
            }
            if (!opt.report_path.empty()) write_report(opt.report_path, report);
            std::string text = report.dump(2);
            std::printf("%s\n", text.c_str());
            rc = report.value("ok", false) ? 0 : 1;
        } catch (const vb_error& e) {
            std::fprintf(stderr, "error [%s]: %s\n", e.code.c_str(), e.what());
            if (!opt.report_path.empty()) write_report(opt.report_path, json{{"ok", false}, {"code", e.code}, {"error", e.what()}});
            rc = 1;
        } catch (const std::exception& e) {
            std::fprintf(stderr, "error: %s\n", e.what());
            if (!opt.report_path.empty()) write_report(opt.report_path, json{{"ok", false}, {"error", e.what()}});
            rc = 1;
        }
        mbedtls_psa_crypto_free();
        WSACleanup();
        return rc;
    }

    HINSTANCE instance = GetModuleHandleW(nullptr);
    rc = run_gui(instance, SW_SHOWNORMAL);
    mbedtls_psa_crypto_free();
    WSACleanup();
    return rc;
}

int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return 1;
    // When launched from a terminal for compatibility testing, reconnect stdio so reports are visible.
    if (argc > 1 && AttachConsole(ATTACH_PARENT_PROCESS)) {
        freopen("CONOUT$", "w", stdout);
        freopen("CONOUT$", "w", stderr);
        freopen("CONIN$", "r", stdin);
    }
    int rc = vb_main(argc, argv);
    LocalFree(argv);
    return rc;
}
