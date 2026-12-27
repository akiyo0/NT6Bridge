#pragma once

#include "common.h"

#include <mbedtls/pk.h>

struct vb_identity {
    std::string device_id;
    std::vector<uint8_t> ca_der;
    std::string client_cert_pem;
    std::string private_key_pem;
    std::string console_host;
    uint16_t console_port = 0;
    std::string issued_at;

    bool valid() const {
        return !device_id.empty() && !ca_der.empty() && !client_cert_pem.empty() && !private_key_pem.empty();
    }
};

bool load_identity(vb_identity& out, std::string& error);
void save_identity(const vb_identity& id);
void clear_identity();
void save_candidate_ca(const std::vector<uint8_t>& ca_der);
bool load_candidate_ca(std::vector<uint8_t>& ca_der);
std::string identity_device_id();

int generate_device_key(mbedtls_pk_context& pk, std::string& error);
std::string pk_to_pem(const mbedtls_pk_context& pk);
std::vector<uint8_t> pk_public_spki_der(const mbedtls_pk_context& pk);
std::vector<uint8_t> build_csr_der(mbedtls_pk_context& pk);
bool verify_client_cert(const std::string& cert_pem, const mbedtls_pk_context& pk, std::string& error);
std::vector<uint8_t> cert_pem_to_der(const std::string& pem);
std::string cert_der_to_pem(const std::vector<uint8_t>& der);