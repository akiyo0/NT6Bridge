#include "core.h"

#include "commands.h"
#include "files.h"
#include "input.h"
#include "tls13.h"

#include <algorithm>
#include <set>
#include <cstdio>
#include <vector>

#include <mbedtls/build_info.h>
#include <mbedtls/error.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

namespace {

constexpr uint32_t kTcpTimeoutMs = 5000;
constexpr uint32_t kTlsTimeoutMs = 10000;
constexpr uint32_t kApprovalTimeoutMs = 120000;

void require_hex32(const json& header, const char* field) {
    auto it = header.find(field);
    if (it == header.end() || !it->is_string()) throw vb_error("PROTOCOL_ERROR", std::string("missing string field ") + field);
    const std::string& v = it->get_ref<const std::string&>();
    if (v.size() != 32 || v.find_first_not_of("0123456789abcdef") != std::string::npos) {
        throw vb_error("PROTOCOL_ERROR", std::string("field ") + field + " must be 32 lowercase hex characters");
    }
}

bool all_zero(const std::vector<uint8_t>& v) {
    return std::all_of(v.begin(), v.end(), [](uint8_t b) { return b == 0; });
}

std::string os_version_string(DWORD& major, DWORD& minor, DWORD& build, std::string& sp) {
    OSVERSIONINFOW vi{};
    vi.dwOSVersionInfoSize = sizeof(vi);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll) {
        using fn_t = LONG(WINAPI*)(OSVERSIONINFOW*);
        auto fn = reinterpret_cast<fn_t>(reinterpret_cast<void*>(GetProcAddress(ntdll, "RtlGetVersion")));
        if (fn) fn(&vi);
    }
    major = vi.dwMajorVersion;
    minor = vi.dwMinorVersion;
    build = vi.dwBuildNumber;
    sp = wide_to_utf8(vi.szCSDVersion);
    std::string name = "Windows";
    if (major == 6 && minor == 0) name = "Windows Vista";
    else if (major == 6 && minor == 1) name = "Windows 7";
    else if (major == 6 && minor == 2) name = "Windows 8";
    else if (major == 6 && minor == 3) name = "Windows 8.1";
    else if (major == 10) name = build >= 22000 ? "Windows 11" : "Windows 10";
    char buf[128];
    std::snprintf(buf, sizeof(buf), " %lu.%lu.%lu", major, minor, build);
    return name + buf;
}

std::string desktop_name() {
    HWINSTA winsta = GetProcessWindowStation();
    std::wstring station, desk;
    if (winsta) {
        wchar_t buf[256]{};
        DWORD needed = 0;
        if (GetUserObjectInformationW(winsta, UOI_NAME, buf, sizeof(buf), &needed)) station = buf;
    }
    HDESK d = GetThreadDesktop(GetCurrentThreadId());
    if (d) {
        wchar_t buf[256]{};
        DWORD needed = 0;
        if (GetUserObjectInformationW(d, UOI_NAME, buf, sizeof(buf), &needed)) desk = buf;
    }
    return wide_to_utf8(station) + "\\" + wide_to_utf8(desk);
}

}  // namespace

std::string format_fingerprint(const std::string& hex) {
    std::string out;
    for (size_t i = 0; i < hex.size(); i += 8) {
        if (!out.empty()) out += " ";
        out += hex.substr(i, 8);
    }
    for (auto& c : out) c = static_cast<char>(toupper(static_cast<unsigned char>(c)));
    return out;
}

vb_offer perform_offer(const std::string& host, uint16_t port) {
    log_line("pair: stage A (vb-offer/1) connecting to " + host + ":" + std::to_string(port));
    tls_conn c;
    c.connect_tcp(host, port, kTcpTimeoutMs);
    c.handshake(VB_ALPN_OFFER, vb_verify::none, {}, {}, {}, kTlsTimeoutMs);
    log_line("pair: TLS " + c.tls_version() + ", ALPN " + c.alpn() + ", cipher " + c.cipher());

    json header;
    std::vector<uint8_t> body;
    if (!c.recv_frame(header, body)) throw vb_error("PAIRING_CLOSED", "console closed before pair.offer; the pairing window may be closed");
    std::string offer_kind = frame_kind(header);
    if (offer_kind == "close") {
        std::string reason = header.value("reason", "PAIRING_CLOSED");
        throw vb_error(reason, "console closed the pairing connection: " + reason);
    }
    if (offer_kind != "pair.offer") throw vb_error("PROTOCOL_ERROR", "expected pair.offer, got " + offer_kind);
    require_hex32(header, "pair_id");
    if (body.empty()) throw vb_error("PROTOCOL_ERROR", "pair.offer did not contain a CA certificate");
    if (body.size() > VB_PAIRING_MAX_BODY) throw vb_error("PROTOCOL_ERROR", "pair.offer body too large");

    mbedtls_x509_crt ca;
    mbedtls_x509_crt_init(&ca);
    int rc = mbedtls_x509_crt_parse_der(&ca, body.data(), body.size());
    mbedtls_x509_crt_free(&ca);
    if (rc != 0) throw vb_error("CERT_INVALID", "console CA certificate could not be parsed");

    vb_offer offer;
    offer.pair_id = header["pair_id"].get<std::string>();
    offer.ca_der = body;
    offer.ca_sha256 = sha256_hex(body.data(), body.size());
    save_candidate_ca(offer.ca_der);
    c.send_frame(json{{"v", 1}, {"kind", "close"}, {"reason", "offer_received"}}, nullptr, 0);
    c.close();
    log_line("pair: candidate CA sha256 " + offer.ca_sha256);
    return offer;
}

vb_identity perform_enroll(const std::string& host, uint16_t port, const vb_offer& offer,
                           const std::function<void(const std::string&)>& on_pending,
                           const std::atomic<bool>* cancel) {
    log_line("pair: stage B (vb-enroll/1) generating device key and CSR");
    mbedtls_pk_context pk;
    std::string err;
    if (generate_device_key(pk, err) != 0) throw vb_error("KEY_GENERATION_FAILED", err);
    std::vector<uint8_t> csr;
    std::string key_pem;
    std::string spki_hex;
    try {
        csr = build_csr_der(pk);
        key_pem = pk_to_pem(pk);
        auto spki = pk_public_spki_der(pk);
        spki_hex = sha256_hex(spki.data(), spki.size());
    } catch (...) {
        mbedtls_pk_free(&pk);
        throw;
    }
    log_line("pair: device public key sha256 " + spki_hex);

    tls_conn c;
    c.connect_tcp(host, port, kTcpTimeoutMs);
    c.handshake(VB_ALPN_ENROLL, vb_verify::required, offer.ca_der, {}, {}, kTlsTimeoutMs);
    log_line("pair: verified console identity; TLS " + c.tls_version() + " cipher " + c.cipher());

    c.send_frame(json{{"v", 1}, {"kind", "pair.request"}, {"pair_id", offer.pair_id}}, csr.data(), csr.size());
    json header;
    std::vector<uint8_t> body;
    try {
        if (on_pending) on_pending(format_fingerprint(spki_hex));
        const auto deadline = GetTickCount64() + kApprovalTimeoutMs;
        for (;;) {
            if (cancel && cancel->load()) throw vb_error("CANCELLED", "Pairing canceled");
            try {
                if (!c.recv_frame(header, body, cancel ? 1000 : kApprovalTimeoutMs))
                    throw vb_error("PAIRING_CLOSED", "Pairing ended. Click Pair again on the device.");
                break;
            } catch (const vb_error& e) {
                if (!cancel || e.code != "TIMEOUT" || GetTickCount64() >= deadline) throw;
            }
        }
    } catch (const vb_error& e) {
        mbedtls_pk_free(&pk);
        if (e.code == "TIMEOUT") {
            throw vb_error("TIMEOUT", "Console approval timed out. Click Pair again.");
        }
        throw;
    }
    std::string kind = frame_kind(header);
    if (kind == "close") {
        mbedtls_pk_free(&pk);
        std::string reason = header.value("reason", "PAIRING_CLOSED");
        throw vb_error(reason, "console closed the enrollment connection: " + reason);
    }
    if (kind == "pair.denied") {
        mbedtls_pk_free(&pk);
        std::string reason = header.value("reason", "denied");
        throw vb_error("PAIR_DENIED", "console denied the enrollment request: " + reason);
    }
    if (kind != "pair.issued") {
        mbedtls_pk_free(&pk);
        throw vb_error("PROTOCOL_ERROR", "expected pair.issued, got " + kind);
    }
    require_hex32(header, "pair_id");
    if (header["pair_id"].get<std::string>() != offer.pair_id) {
        mbedtls_pk_free(&pk);
        throw vb_error("PROTOCOL_ERROR", "pair.issued returned a different pair_id");
    }
    if (!header.contains("device_id") || !header["device_id"].is_string()) {
        mbedtls_pk_free(&pk);
        throw vb_error("PROTOCOL_ERROR", "pair.issued is missing device_id");
    }
    if (body.empty() || body.size() > VB_PAIRING_MAX_BODY) {
        mbedtls_pk_free(&pk);
        throw vb_error("PROTOCOL_ERROR", "pair.issued returned an invalid certificate body");
    }
    std::string cert_pem = cert_der_to_pem(body);
    bool match = verify_client_cert(cert_pem, pk, err);
    mbedtls_pk_free(&pk);
    if (!match) throw vb_error("IDENTITY_MISMATCH", err);
    c.send_frame(json{{"v", 1}, {"kind", "close"}, {"reason", "enrolled"}}, nullptr, 0);
    c.close();

    vb_identity id;
    id.device_id = header["device_id"].get<std::string>();
    id.ca_der = offer.ca_der;
    id.client_cert_pem = cert_pem;
    id.private_key_pem = key_pem;
    id.console_host = host;
    id.console_port = port;
    id.issued_at = iso_now_utc();
    save_identity(id);
    SecureZeroMemory(key_pem.data(), key_pem.size());
    log_line("pair: enrolled device_id " + id.device_id);
    return id;
}

session_result run_business_session(const std::string& host, uint16_t port, const vb_identity& id, int hold_seconds,
                                    session_control* control, const session_event& event) {
    session_result result;
    tls_conn c;
    auto apply_state = [&](const json& state) {
        result.state = state;
        result.grant_epoch = state.value("grant_epoch", 0);
        result.granted.clear();
        if (state.contains("granted") && state["granted"].is_array()) {
            for (const auto& g : state["granted"]) {
                if (g.is_string()) result.granted.insert(g.get<std::string>());
            }
        }
    };
    auto allowed = [&](const std::string& cmd) {
        std::string cap;
        if (cmd.rfind("sys.", 0) == 0 || cmd.rfind("proc.", 0) == 0 || cmd == "service.list") cap = "metrics.read";
        else if (cmd == "desktop.view" || cmd == "desktop.monitors" || cmd == "desktop.screenshot" || cmd == "desktop.wait_change" ||
                 cmd == "window.list" || cmd == "input.cursor_pos") cap = "desktop.view";
        else if (cmd == "desktop.control" || cmd == "window.focus" || cmd == "window.control" || cmd.rfind("input.", 0) == 0) cap = "desktop.control";
        else if (cmd == "file.roots" || cmd == "file.list" || cmd == "file.stat" || cmd == "file.search" || cmd == "file.read_text") cap = "files.read";
        else if (cmd == "file.open_read" || cmd == "file.read_chunk" || cmd == "file.close_read") cap = "files.export";
        else return false;
        return result.granted.count(cap) > 0;
    };
    auto emit = [&](const std::string& name, const json& data) {
        if (!event) return;
        try {
            event(name, data);
        } catch (...) {
            /* a UI or logging callback must not break the session */
        }
    };
    auto finish = [&](const std::string& reason) {
        result.reason = reason;
        emit("closed", json{{"reason", reason}, {"session_id", result.session_id}});
        c.shutdown_socket();
        c.close();
        return result;
    };

    log_line("business: connecting to " + host + ":" + std::to_string(port) + " as " + id.device_id);
    c.connect_tcp(host, port, kTcpTimeoutMs);
    c.handshake(VB_ALPN_BUSINESS, vb_verify::required, id.ca_der, id.client_cert_pem, id.private_key_pem, kTlsTimeoutMs);
    result.tls_version = c.tls_version();
    result.cipher = c.cipher();
    result.alpn = c.alpn();
    if (control && control->stop.load()) return finish("STOPPED");
    log_line("business: TLS " + result.tls_version + ", ALPN " + result.alpn + ", cipher " + result.cipher);

    DWORD major, minor, build;
    std::string service_pack;
    const auto os = os_version_string(major, minor, build, service_pack);
    json hello{
        {"v", 1},
        {"kind", "hello"},
        {"device_id", id.device_id},
        {"agent_version", VB_VERSION},
        {"os", os},
        {"minor_max", 0},
        {"supported", json::array({"metrics.read", "process.observe", "desktop.view", "desktop.control", "files.read", "files.export"})},
        {"recv_limit", json{{"header", VB_FRAME_MAX_HEADER}, {"body", VB_FRAME_MAX_BODY}}},
    };
    c.send_frame(hello, nullptr, 0);

    json header;
    std::vector<uint8_t> body;
    for (;;) {
        if (!c.recv_frame(header, body)) return finish("OFFLINE");
        std::string kind = frame_kind(header);
        if (kind == "close") {
            std::string reason = header.value("reason", "SESSION_CLOSED");
            result.reason = reason;
            emit("rejected", json{{"reason", reason}});
            c.close();
            return result;
        }
        if (kind != "welcome") throw vb_error("PROTOCOL_ERROR", "expected welcome, got " + kind);
        require_hex32(header, "session_id");
        result.welcome = header;
        result.session_id = header["session_id"].get<std::string>();
        int minor = header.value("minor", -1);
        if (minor != 0) return finish("VERSION_MISMATCH");
        break;
    }
    log_line("business: session " + result.session_id + " (VB/1 minor 0)");

    // Wait for the initial state frame before reporting a usable session.
    while (result.state.is_null()) {
        if (!c.recv_frame(header, body, 10000)) return finish("OFFLINE");
        std::string kind = frame_kind(header);
        if (kind == "state") {
            apply_state(header);
            emit("state", header);
            continue;
        }
        if (kind == "close") {
            std::string reason = header.value("reason", "SESSION_CLOSED");
            result.reason = reason;
            emit("rejected", json{{"reason", reason}});
            c.close();
            return result;
        }
        if (kind == "ping") {
            c.send_frame(json{{"v", 1}, {"kind", "pong"}, {"session_id", result.session_id}, {"seq", header.value("seq", 0)}}, nullptr, 0);
            continue;
        }
        throw vb_error("PROTOCOL_ERROR", "unexpected frame before state: " + kind);
    }

    int64_t seq = 1;
    c.send_frame(json{{"v", 1}, {"kind", "ping"}, {"session_id", result.session_id}, {"seq", seq}}, nullptr, 0);
    result.pings_sent++;
    uint64_t pong_deadline = GetTickCount64() + 15000;
    for (;;) {
        if (!c.recv_frame(header, body)) return finish("OFFLINE");
        std::string kind = frame_kind(header);
        result.frames_received++;
        if (kind == "pong") {
            if (header.value("seq", 0) != seq) throw vb_error("PROTOCOL_ERROR", "pong returned a different sequence number");
            break;
        }
        if (kind == "state") {
            apply_state(header);
            emit("state", header);
            continue;
        }
        if (kind == "close") {
            std::string reason = header.value("reason", "SESSION_CLOSED");
            result.reason = reason;
            emit("rejected", json{{"reason", reason}});
            c.close();
            return result;
        }
        if (kind == "ping") {
            c.send_frame(json{{"v", 1}, {"kind", "pong"}, {"session_id", result.session_id}, {"seq", header.value("seq", 0)}}, nullptr, 0);
            continue;
        }
        throw vb_error("PROTOCOL_ERROR", "unexpected frame during ping: " + kind);
    }
    if (GetTickCount64() > pong_deadline) return finish("TIMEOUT");

    result.connected = true;
    emit("connected", json{{"session_id", result.session_id},
                           {"tls", result.tls_version},
                           {"alpn", result.alpn},
                           {"cipher", result.cipher},
                           {"state", result.state}});
    log_line("business: session " + result.session_id + " connected");

    uint64_t started = GetTickCount64();
    uint64_t last_rx = started;
    uint64_t last_ping = started;
    for (;;) {
        if (control && control->stop.load()) return finish("STOPPED");
        if (hold_seconds > 0 && GetTickCount64() - started >= static_cast<uint64_t>(hold_seconds) * 1000ULL) {
            c.send_frame(json{{"v", 1}, {"kind", "close"}, {"session_id", result.session_id}, {"reason", "hold_expired"}}, nullptr, 0);
            return finish("OK");
        }
        try {
            if (!c.recv_frame(header, body, 1000)) return finish("DISCONNECTED");
        } catch (const vb_error& e) {
            if (e.code == "TIMEOUT") {
                uint64_t now = GetTickCount64();
                if (now - last_rx >= 45000) return finish("OFFLINE");
                if (now - last_ping >= 15000) {
                    seq++;
                    c.send_frame(json{{"v", 1}, {"kind", "ping"}, {"session_id", result.session_id}, {"seq", seq}}, nullptr, 0);
                    result.pings_sent++;
                    last_ping = now;
                }
                continue;
            }
            if (e.code == "NETWORK_ERROR") return finish("DISCONNECTED");
            throw;
        }
        if (control && control->stop.load()) return finish("STOPPED");
        std::string kind = frame_kind(header);
        result.frames_received++;
        last_rx = GetTickCount64();
        if (kind == "req") {
            std::string rid = header.value("id", "");
            std::string scmd = header.value("cmd", "");
            json sparams = header.contains("params") && header["params"].is_object() ? header["params"] : json::object();
            auto respond = [&](bool ok, const json& value, const json& error) {
                json h{{"v", 1}, {"kind", "res"}, {"session_id", result.session_id}, {"id", rid}, {"ok", ok}};
                if (ok) h["result"] = value;
                else h["error"] = error;
                c.send_frame(h, nullptr, 0);
            };
            if (header.value("session_id", "") != result.session_id) {
                respond(false, json::object(), json{{"code", "PROTOCOL_ERROR"}, {"message", "session_id mismatch"}, {"effect", "none"}});
                continue;
            }
            if (header.value("grant_epoch", -1) != result.grant_epoch) {
                respond(false, json::object(), json{{"code", "STALE_GRANT"}, {"message", "grant_epoch changed"}, {"retryable", false}, {"effect", "none"}});
                continue;
            }
            if (!allowed(scmd)) {
                respond(false, json::object(), json{{"code", "PERMISSION_DENIED"}, {"message", "capability not granted"}, {"retryable", false}, {"effect", "none"}});
                continue;
            }
            try {
                if (observation_is_screenshot(scmd)) {
                    observation_image img = observation_capture(sparams);
                    const size_t kChunk = 200 * 1024;
                    size_t offset = 0;
                    int seq_out = 0;
                    while (offset < img.bytes.size()) {
                        size_t n = std::min(kChunk, img.bytes.size() - offset);
                        json ch{{"v", 1}, {"kind", "chunk"}, {"session_id", result.session_id}, {"id", rid},
                                {"seq", seq_out}, {"offset", offset}, {"total_bytes", img.bytes.size()}};
                        c.send_frame(ch, img.bytes.data() + offset, n);
                        offset += n;
                        ++seq_out;
                    }
                    json meta = img.meta;
                    meta["total_bytes"] = img.bytes.size();
                    meta["sha256"] = sha256_hex(img.bytes.data(), img.bytes.size());
                    meta["chunks"] = seq_out;
                    respond(true, meta, json::object());
                } else if (scmd == "input.cursor_pos" || scmd == "desktop.wait_change" || scmd.rfind("input.", 0) == 0 ||
                           scmd == "window.focus" || scmd == "window.control") {
                    if (scmd != "input.cursor_pos" && scmd != "desktop.wait_change") emit("control", json{{"cmd", scmd}});
                    respond(true, input_dispatch(scmd, sparams), json::object());
                } else if (is_file_command(scmd)) {
                    binary_reply br;
                    if (file_binary_dispatch(scmd, sparams, br)) {
                        json h{{"v", 1}, {"kind", "res"}, {"session_id", result.session_id}, {"id", rid}, {"ok", true}, {"result", br.meta}};
                        c.send_frame(h, br.body.data(), br.body.size());
                    } else {
                        respond(true, file_dispatch(scmd, sparams), json::object());
                    }
                } else {
                    respond(true, observation_dispatch(scmd, sparams), json::object());
                }
            } catch (const vb_error& e) {
                respond(false, json::object(), json{{"code", e.code}, {"message", e.what()}, {"retryable", false}, {"effect", "none"}});
            } catch (const std::exception& e) {
                respond(false, json::object(), json{{"code", "INTERNAL_ERROR"}, {"message", e.what()}, {"effect", "unknown"}});
            }
            continue;
        }
        if (kind == "pong") {
            continue;
        }
        if (kind == "state") {
            apply_state(header);
            emit("state", header);
            continue;
        }
        if (kind == "ping") {
            c.send_frame(json{{"v", 1}, {"kind", "pong"}, {"session_id", result.session_id}, {"seq", header.value("seq", 0)}}, nullptr, 0);
            continue;
        }
        if (kind == "close") {
            std::string reason = header.value("reason", "SESSION_CLOSED");
            result.reason = reason;
            emit("closed", json{{"reason", reason}, {"session_id", result.session_id}});
            c.close();
            return result;
        }
        throw vb_error("PROTOCOL_ERROR", "unexpected frame in session: " + kind);
    }
}

json perform_business(const std::string& host, uint16_t port, const vb_identity& id) {
    session_result r = run_business_session(host, port, id, 1, nullptr, nullptr);
    if (!r.connected || r.reason != "OK") {
        throw vb_error(r.reason.empty() ? "OFFLINE" : r.reason,
                       "business session did not complete: " + (r.reason.empty() ? "unknown" : r.reason));
    }
    return json{
        {"tls_version", r.tls_version},
        {"alpn", r.alpn},
        {"cipher", r.cipher},
        {"session_id", r.session_id},
        {"minor", r.welcome.value("minor", 0)},
        {"state", r.state},
        {"round_trip", "ping/pong ok"},
    };
}

json run_selfcheck() {
    json checks = json::array();
    auto add = [&](const std::string& name, bool ok, const std::string& detail) {
        checks.push_back({{"name", name}, {"ok", ok}, {"detail", detail}});
        log_line(std::string("selfcheck: ") + (ok ? "PASS " : "FAIL ") + name + " - " + detail);
    };

    DWORD major = 0, minor = 0, build = 0;
    std::string sp;
    std::string os = os_version_string(major, minor, build, sp);
    bool os_ok = (major == 6 && (minor == 0 || minor == 1)) || major >= 10;
    add("os", os_ok, os + (sp.empty() ? "" : " " + sp) + (major == 6 && minor == 0 ? " (Vista requires SP2 for BCryptGenRandom)" : ""));

    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    BOOL wow = FALSE;
    IsWow64Process(GetCurrentProcess(), &wow);
    add("architecture", true, std::string(sizeof(void*) == 8 ? "agent x64" : "agent x86") + ", system " +
                                     (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64 ? "x64" : "x86") +
                                     (wow ? ", running under WOW64" : ""));

    DWORD session = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &session);
    std::string desk = desktop_name();
    add("interactive_session", session != 0, "session " + std::to_string(session) + ", desktop " + desk);

    bool dir_ok = ensure_directories(state_dir());
    add("state_directory", dir_ok, wide_to_utf8(state_dir()) + (dir_ok ? "" : " cannot be created"));

    std::vector<uint8_t> random(64);
    psa_status_t st = psa_generate_random(random.data(), random.size());
    bool entropy_ok = st == PSA_SUCCESS && !all_zero(random);
    add("entropy", entropy_ok, entropy_ok ? "psa_generate_random produced 64 non-zero bytes (BCryptGenRandom)" : "random source failed");

    bool dpapi_ok = false;
    std::string dpapi_detail = "DPAPI round-trip failed";
    if (entropy_ok) {
        try {
            auto prot = dpapi_protect(random.data(), random.size());
            auto plain = dpapi_unprotect(prot.data(), prot.size());
            dpapi_ok = plain == random;
            dpapi_detail = dpapi_ok ? "CryptProtectData/CryptUnprotectData round-trip ok (" + std::to_string(prot.size()) + " bytes)"
                                    : "DPAPI returned different plaintext";
        } catch (const std::exception& e) {
            dpapi_detail = e.what();
        }
    }
    add("dpapi", dpapi_ok, dpapi_detail);

    SYSTEMTIME now{};
    GetSystemTime(&now);
    bool clock_ok = now.wYear >= 2024 && now.wYear <= 2100;
    char clock[64];
    std::snprintf(clock, sizeof(clock), "%04u-%02u-%02uT%02u:%02u:%02uZ", now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute,
                  now.wSecond);
    add("clock", clock_ok, clock);

    add("mbedtls", true, std::string(MBEDTLS_VERSION_STRING_FULL));
    add("tls_policy", true, "TLS 1.3 only, ephemeral ECDHE secp256r1, ECDSA P-256/SHA-256, no PSK/tickets/0-RTT");
    add("frame_limits", true, "header 1..65536, body 0..262144, pairing body <=16384");

    bool identity_ok = false;
    std::string identity_detail = "no identity yet (pair with the Win10 console)";
    vb_identity id;
    std::string err;
    if (load_identity(id, err)) {
        identity_ok = true;
        identity_detail = "device_id " + id.device_id + ", console " + id.console_host + ":" + std::to_string(id.console_port);
    } else if (!err.empty()) {
        identity_detail = err;
    }
    add("identity", identity_ok || err.empty(), identity_detail);

    bool all = std::all_of(checks.begin(), checks.end(), [](const json& c) { return c.value("ok", false); });
    return json{{"ok", all}, {"checks", checks}, {"at", iso_now_utc()}, {"agent_version", VB_VERSION}};
}

json run_pair_test(const std::string& host, uint16_t port, const std::string& expect_fp) {
    json report;
    report["selfcheck"] = run_selfcheck();
    if (!report["selfcheck"].value("ok", false)) {
        report["ok"] = false;
        report["error"] = "self-check failed";
        return report;
    }
    vb_offer offer = perform_offer(host, port);
    report["offer"] = json{{"pair_id", offer.pair_id}, {"ca_sha256", offer.ca_sha256}};
    std::string expect = expect_fp;
    std::transform(expect.begin(), expect.end(), expect.begin(), [](unsigned char c) { return static_cast<char>(tolower(c)); });
    expect.erase(std::remove_if(expect.begin(), expect.end(), [](char c) { return c == ' ' || c == ':'; }), expect.end());
    if (!expect.empty() && expect != offer.ca_sha256) {
        report["ok"] = false;
        report["code"] = "IDENTITY_MISMATCH";
        report["error"] = "console CA fingerprint mismatch (expected " + expect + ", got " + offer.ca_sha256 + ")";
        return report;
    }
    vb_identity id = perform_enroll(host, port, offer, {}, nullptr);
    report["identity"] = json{{"device_id", id.device_id}, {"ca_sha256", sha256_hex(id.ca_der.data(), id.ca_der.size())}};
    report["business"] = perform_business(host, port, id);
    report["ok"] = true;
    return report;
}
