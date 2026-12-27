#pragma once

#include "common.h"

#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

enum class vb_verify { none, required };

class tls_conn {
public:
    tls_conn() = default;
    ~tls_conn();
    tls_conn(const tls_conn&) = delete;
    tls_conn& operator=(const tls_conn&) = delete;

    void connect_tcp(const std::string& host, uint16_t port, uint32_t timeout_ms);
    void handshake(const std::string& alpn, vb_verify verify, const std::vector<uint8_t>& ca_der,
                   const std::string& client_cert_pem, const std::string& client_key_pem, uint32_t timeout_ms);
    void send_frame(const json& header, const uint8_t* body, size_t body_len);
    bool recv_frame(json& header, std::vector<uint8_t>& body, uint32_t timeout_ms = 15000);
    void shutdown_socket();
    void close();

    std::string tls_version() const;
    std::string cipher() const;
    std::string alpn() const;

private:
    SOCKET fd_ = INVALID_SOCKET;
    mbedtls_ssl_context ssl_{};
    mbedtls_ssl_config conf_{};
    mbedtls_x509_crt ca_{};
    mbedtls_x509_crt cli_{};
    mbedtls_pk_context key_{};
    bool ssl_ready_ = false;
    bool conf_ready_ = false;
    bool ca_ready_ = false;
    bool cli_ready_ = false;
    bool key_ready_ = false;
    std::vector<uint8_t> inbuf_;
    std::string alpn_chosen_;

    void reset();
};

json parse_header_json(const std::string& text);
std::string frame_kind(const json& header);