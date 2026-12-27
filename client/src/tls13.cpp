#include "tls13.h"

#include <algorithm>
#include <cstring>
#include <cctype>
#include <set>
#include <vector>

#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <ws2tcpip.h>

namespace {

int64_t now_ms() {
    return static_cast<int64_t>(GetTickCount64());
}

int bio_send(void* ctx, const unsigned char* buf, size_t len) {
    SOCKET s = *static_cast<SOCKET*>(ctx);
    int chunk = static_cast<int>(std::min<size_t>(len, 1u << 20));
    int n = send(s, reinterpret_cast<const char*>(buf), chunk, 0);
    if (n == SOCKET_ERROR) {
        int e = WSAGetLastError();
        if (e == WSAEWOULDBLOCK || e == WSAETIMEDOUT) return MBEDTLS_ERR_SSL_WANT_WRITE;
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    return n;
}

int bio_recv(void* ctx, unsigned char* buf, size_t len) {
    SOCKET s = *static_cast<SOCKET*>(ctx);
    int chunk = static_cast<int>(std::min<size_t>(len, 1u << 20));
    int n = recv(s, reinterpret_cast<char*>(buf), chunk, 0);
    if (n == SOCKET_ERROR) {
        int e = WSAGetLastError();
        if (e == WSAEWOULDBLOCK || e == WSAETIMEDOUT) return MBEDTLS_ERR_SSL_WANT_READ;
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
    if (n == 0) return MBEDTLS_ERR_NET_CONN_RESET;
    return n;
}

std::string mbed_err(int rc) {
    char buf[160]{};
    mbedtls_strerror(rc, buf, sizeof(buf));
    return std::string(buf) + " (" + std::to_string(rc) + ")";
}

void set_timeouts(SOCKET s, uint32_t ms) {
    DWORD v = ms;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&v), sizeof(v));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&v), sizeof(v));
}

uint32_t be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3];
}

void put_be32(uint8_t* p, uint32_t v) {
    p[0] = uint8_t(v >> 24);
    p[1] = uint8_t(v >> 16);
    p[2] = uint8_t(v >> 8);
    p[3] = uint8_t(v);
}

struct dup_state {
    std::vector<std::set<std::string>> keys;
};

bool parse_callback(int depth, json::parse_event_t event, json& parsed, void* user) {
    auto* st = static_cast<dup_state*>(user);
    if (depth > 16) throw vb_error("protocol_error", "JSON header nesting exceeds 16 levels");
    if (event == json::parse_event_t::object_start) {
        st->keys.emplace_back();
    } else if (event == json::parse_event_t::object_end) {
        if (!st->keys.empty()) st->keys.pop_back();
    } else if (event == json::parse_event_t::key) {
        if (!st->keys.empty()) {
            const std::string& k = parsed.get_ref<const std::string&>();
            if (!st->keys.back().insert(k).second) throw vb_error("protocol_error", "JSON header contains a duplicate key: " + k);
        }
    }
    return true;
}

}  // namespace

tls_conn::~tls_conn() {
    reset();
}

void tls_conn::reset() {
    inbuf_.clear();
    alpn_chosen_.clear();
    if (ssl_ready_) {
        mbedtls_ssl_free(&ssl_);
        ssl_ready_ = false;
    }
    if (conf_ready_) {
        mbedtls_ssl_config_free(&conf_);
        conf_ready_ = false;
    }
    if (cli_ready_) {
        mbedtls_x509_crt_free(&cli_);
        cli_ready_ = false;
    }
    if (ca_ready_) {
        mbedtls_x509_crt_free(&ca_);
        ca_ready_ = false;
    }
    if (key_ready_) {
        mbedtls_pk_free(&key_);
        key_ready_ = false;
    }
    if (fd_ != INVALID_SOCKET) {
        closesocket(fd_);
        fd_ = INVALID_SOCKET;
    }
}

void tls_conn::connect_tcp(const std::string& host, uint16_t port, uint32_t timeout_ms) {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    addrinfo* res = nullptr;
    std::string portstr = std::to_string(port);
    int gai = getaddrinfo(host.c_str(), portstr.c_str(), &hints, &res);
    if (gai != 0 || !res) throw vb_error("CONNECT_TIMEOUT", "cannot resolve " + host + " (" + std::to_string(gai) + ")");

    SOCKET s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s == INVALID_SOCKET) {
        freeaddrinfo(res);
        throw_win32("CONNECT_FAILED", "socket() failed");
    }
    u_long nonblock = 1;
    ioctlsocket(s, FIONBIO, &nonblock);
    int rc = connect(s, res->ai_addr, static_cast<int>(res->ai_addrlen));
    if (rc == SOCKET_ERROR && WSAGetLastError() != WSAEWOULDBLOCK) {
        int e = WSAGetLastError();
        closesocket(s);
        freeaddrinfo(res);
        throw vb_error("CONNECT_FAILED", "connect failed: " + win_error_message(e));
    }
    fd_set wf, ef;
    FD_ZERO(&wf);
    FD_ZERO(&ef);
    FD_SET(s, &wf);
    FD_SET(s, &ef);
    timeval tv{};
    tv.tv_sec = static_cast<long>(timeout_ms / 1000);
    tv.tv_usec = static_cast<long>((timeout_ms % 1000) * 1000);
    int sel = select(0, nullptr, &wf, &ef, &tv);
    int so_error = 0;
    int slen = sizeof(so_error);
    if (sel > 0) getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_error), &slen);
    freeaddrinfo(res);
    if (sel <= 0 || so_error != 0) {
        closesocket(s);
        throw vb_error("CONNECT_TIMEOUT", "TCP connection to " + host + ":" + portstr + " failed or timed out");
    }
    nonblock = 0;
    ioctlsocket(s, FIONBIO, &nonblock);
    set_timeouts(s, 1000);
    fd_ = s;
}

void tls_conn::handshake(const std::string& alpn, vb_verify verify, const std::vector<uint8_t>& ca_der,
                         const std::string& client_cert_pem, const std::string& client_key_pem, uint32_t timeout_ms) {
    mbedtls_ssl_init(&ssl_);
    ssl_ready_ = true;
    mbedtls_ssl_config_init(&conf_);
    conf_ready_ = true;

    int rc = mbedtls_ssl_config_defaults(&conf_, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc != 0) throw vb_error("TLS_CONFIG_FAILED", "mbedtls_ssl_config_defaults failed: " + mbed_err(rc));

    mbedtls_ssl_conf_min_tls_version(&conf_, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_max_tls_version(&conf_, MBEDTLS_SSL_VERSION_TLS1_3);

    static const int suites[] = {
        MBEDTLS_TLS1_3_AES_128_GCM_SHA256,
        MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256,
        0,
    };
    mbedtls_ssl_conf_ciphersuites(&conf_, suites);

    static const uint16_t groups[] = {
        MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1,
        0,
    };
    mbedtls_ssl_conf_groups(&conf_, groups);

    std::string controller_name = VB_CONTROLLER_NAME;
    if (verify == vb_verify::required) {
        if (ca_der.empty()) throw vb_error("TLS_CONFIG_FAILED", "CA certificate is required for verified connections");
        mbedtls_x509_crt_init(&ca_);
        ca_ready_ = true;
        rc = mbedtls_x509_crt_parse_der(&ca_, ca_der.data(), ca_der.size());
        if (rc != 0) throw vb_error("CERT_INVALID", "CA certificate could not be parsed: " + mbed_err(rc));
        // Console certificates use controller.<CA organization>.invalid.
        // Derive the label from the pinned CA only, never from the peer.
        char subject[512]{};
        if (mbedtls_x509_dn_gets(subject, sizeof(subject), &ca_.subject) > 0) {
            std::string dn(subject);
            auto pos = dn.find(", O=");
            if (pos != std::string::npos) {
                auto org = dn.substr(pos + 4);
                if (dn == "CN=" + org + " Console CA, O=" + org && !org.empty() && org.size() <= 63 &&
                    org.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") == std::string::npos) {
                    for (char& ch : org) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                    controller_name = "controller." + org + ".invalid";
                }
            }
        }
        mbedtls_ssl_conf_ca_chain(&conf_, &ca_, nullptr);
        mbedtls_ssl_conf_authmode(&conf_, MBEDTLS_SSL_VERIFY_REQUIRED);
    } else {
        mbedtls_ssl_conf_authmode(&conf_, MBEDTLS_SSL_VERIFY_NONE);
    }

    if (!client_cert_pem.empty() || !client_key_pem.empty()) {
        mbedtls_x509_crt_init(&cli_);
        cli_ready_ = true;
        rc = mbedtls_x509_crt_parse(&cli_, reinterpret_cast<const unsigned char*>(client_cert_pem.c_str()),
                                    client_cert_pem.size() + 1);
        if (rc != 0) throw vb_error("CERT_INVALID", "client certificate could not be parsed: " + mbed_err(rc));
        mbedtls_pk_init(&key_);
        key_ready_ = true;
        rc = mbedtls_pk_parse_key(&key_, reinterpret_cast<const unsigned char*>(client_key_pem.c_str()),
                                  client_key_pem.size() + 1, nullptr, 0);
        if (rc != 0) throw vb_error("KEY_INVALID", "client private key could not be parsed: " + mbed_err(rc));
        rc = mbedtls_ssl_conf_own_cert(&conf_, &cli_, &key_);
        if (rc != 0) throw vb_error("TLS_CONFIG_FAILED", "mbedtls_ssl_conf_own_cert failed: " + mbed_err(rc));
    }

    const char* alpn_list[] = {alpn.c_str(), nullptr};
    rc = mbedtls_ssl_conf_alpn_protocols(&conf_, alpn_list);
    if (rc != 0) throw vb_error("TLS_CONFIG_FAILED", "mbedtls_ssl_conf_alpn_protocols failed: " + mbed_err(rc));

    rc = mbedtls_ssl_setup(&ssl_, &conf_);
    if (rc != 0) throw vb_error("TLS_CONFIG_FAILED", "mbedtls_ssl_setup failed: " + mbed_err(rc));
    rc = mbedtls_ssl_set_hostname(&ssl_, controller_name.c_str());
    if (rc != 0) throw vb_error("TLS_CONFIG_FAILED", "mbedtls_ssl_set_hostname failed: " + mbed_err(rc));
    mbedtls_ssl_set_bio(&ssl_, &fd_, bio_send, bio_recv, nullptr);

    int64_t deadline = now_ms() + timeout_ms;
    for (;;) {
        rc = mbedtls_ssl_handshake(&ssl_);
        if (rc == 0) break;
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (now_ms() >= deadline) throw vb_error("CONNECT_TIMEOUT", "TLS 1.3 handshake timed out");
            continue;
        }
        uint32_t verify_flags = mbedtls_ssl_get_verify_result(&ssl_);
        if (verify == vb_verify::required &&
            (rc == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED || rc == MBEDTLS_ERR_SSL_BAD_CERTIFICATE)) {
            char info[256]{};
            mbedtls_x509_crt_verify_info(info, sizeof(info), "", verify_flags);
            throw vb_error("IDENTITY_MISMATCH", std::string("server certificate verification failed: ") + info);
        }
        if (rc == MBEDTLS_ERR_SSL_VERSION_MISMATCH) {
            throw vb_error("VERSION_MISMATCH", "peer does not support TLS 1.3 (TLS 1.2 fallback is disabled)");
        }
        if (rc == MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE) {
            throw vb_error("TLS_ALERT", "TLS 1.3 handshake was rejected by the peer; TLS 1.2 fallback is disabled (" + mbed_err(rc) + ")");
        }
        throw vb_error("TLS_HANDSHAKE_FAILED", "TLS 1.3 handshake failed: " + mbed_err(rc));
    }

    if (mbedtls_ssl_get_version_number(&ssl_) != MBEDTLS_SSL_VERSION_TLS1_3) {
        throw vb_error("VERSION_MISMATCH", "server did not negotiate TLS 1.3");
    }
    const char* negotiated = mbedtls_ssl_get_alpn_protocol(&ssl_);
    if (!negotiated || alpn != negotiated) {
        throw vb_error("ALPN_MISMATCH", "server did not negotiate ALPN " + alpn);
    }
    alpn_chosen_ = negotiated;
    if (verify == vb_verify::required) {
        uint32_t flags = mbedtls_ssl_get_verify_result(&ssl_);
        if (flags != 0) throw vb_error("IDENTITY_MISMATCH", "server certificate is not trusted");
    }
}

void tls_conn::send_frame(const json& header, const uint8_t* body, size_t body_len) {
    if (body_len > VB_FRAME_MAX_BODY) throw vb_error("TOO_LARGE", "binary body exceeds 262144 bytes");
    std::string text = header.dump();
    if (text.empty() || text.size() > VB_FRAME_MAX_HEADER) throw vb_error("TOO_LARGE", "JSON header exceeds 65536 bytes");
    uint8_t prefix[8];
    put_be32(prefix, static_cast<uint32_t>(text.size()));
    put_be32(prefix + 4, static_cast<uint32_t>(body_len));
    auto write_all = [&](const uint8_t* data, size_t len) {
        size_t off = 0;
        int64_t deadline = now_ms() + 15000;
        while (off < len) {
            int n = mbedtls_ssl_write(&ssl_, data + off, len - off);
            if (n > 0) {
                off += static_cast<size_t>(n);
                continue;
            }
            if (n == MBEDTLS_ERR_SSL_WANT_WRITE || n == MBEDTLS_ERR_SSL_WANT_READ) {
                if (now_ms() >= deadline) throw vb_error("TIMEOUT", "frame write timed out");
                continue;
            }
            throw vb_error("NETWORK_ERROR", "TLS write failed: " + mbed_err(n));
        }
    };
    write_all(prefix, sizeof(prefix));
    write_all(reinterpret_cast<const uint8_t*>(text.data()), text.size());
    if (body_len) write_all(body, body_len);
}

bool tls_conn::recv_frame(json& header, std::vector<uint8_t>& body, uint32_t timeout_ms) {
    int64_t deadline = now_ms() + timeout_ms;
    for (;;) {
        if (inbuf_.size() >= 8) {
            uint32_t hlen = be32(inbuf_.data());
            uint32_t blen = be32(inbuf_.data() + 4);
            if (hlen < 1 || hlen > VB_FRAME_MAX_HEADER) throw vb_error("PROTOCOL_ERROR", "invalid JSON header length");
            if (blen > VB_FRAME_MAX_BODY) throw vb_error("PROTOCOL_ERROR", "invalid binary body length");
            size_t total = 8 + static_cast<size_t>(hlen) + blen;
            if (inbuf_.size() >= total) {
                std::string text(reinterpret_cast<const char*>(inbuf_.data() + 8), hlen);
                body.assign(inbuf_.begin() + 8 + hlen, inbuf_.begin() + total);
                inbuf_.erase(inbuf_.begin(), inbuf_.begin() + total);
                header = parse_header_json(text);
                return true;
            }
        }
        if (now_ms() >= deadline) throw vb_error("TIMEOUT", "frame read timed out");
        uint8_t tmp[16384];
        int n = mbedtls_ssl_read(&ssl_, tmp, sizeof(tmp));
        if (n > 0) {
            inbuf_.insert(inbuf_.end(), tmp, tmp + n);
            continue;
        }
        if (n == 0 || n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
            if (inbuf_.empty()) return false;
            throw vb_error("PROTOCOL_ERROR", "connection closed inside a frame");
        }
        if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) {
            continue;  // socket timeout (1 s); the loop checks the overall deadline
        }
        throw vb_error("NETWORK_ERROR", "TLS read failed: " + mbed_err(n));
    }
}

void tls_conn::shutdown_socket() {
    if (fd_ != INVALID_SOCKET) shutdown(fd_, SD_BOTH);
}

void tls_conn::close() {
    if (ssl_ready_) mbedtls_ssl_close_notify(&ssl_);
    reset();
}

std::string tls_conn::tls_version() const {
    return ssl_ready_ ? (mbedtls_ssl_get_version(&ssl_) ? mbedtls_ssl_get_version(&ssl_) : "?") : "?";
}

std::string tls_conn::cipher() const {
    const char* c = ssl_ready_ ? mbedtls_ssl_get_ciphersuite(&ssl_) : nullptr;
    return c ? c : "?";
}

std::string tls_conn::alpn() const {
    if (!alpn_chosen_.empty()) return alpn_chosen_;
    const char* a = ssl_ready_ ? mbedtls_ssl_get_alpn_protocol(&ssl_) : nullptr;
    return a ? a : "?";
}

json parse_header_json(const std::string& text) {
    dup_state st;
    auto callback = [&st](int depth, json::parse_event_t event, json& parsed) -> bool {
        return parse_callback(depth, event, parsed, &st);
    };
    try {
        return json::parse(text.begin(), text.end(), callback, true);
    } catch (const vb_error&) {
        throw;
    } catch (const std::exception& e) {
        throw vb_error("PROTOCOL_ERROR", std::string("invalid JSON header: ") + e.what());
    }
}

std::string frame_kind(const json& header) {
    if (!header.is_object()) throw vb_error("PROTOCOL_ERROR", "frame header must be a JSON object");
    auto it = header.find("kind");
    if (it == header.end() || !it->is_string()) throw vb_error("PROTOCOL_ERROR", "frame header is missing string field 'kind'");
    if (!header.contains("v") || !header["v"].is_number_integer() || header["v"].get<int>() != 1) {
        throw vb_error("VERSION_MISMATCH", "unsupported frame version");
    }
    return it->get<std::string>();
}
