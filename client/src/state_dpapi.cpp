#include "state.h"

#include <algorithm>
#include <cstring>

#include <mbedtls/x509_crt.h>
#include <mbedtls/x509_csr.h>
#include <psa/crypto.h>

namespace {

constexpr const char* kIdentityMagic = "VBM1";

std::wstring identity_path() {
    return state_dir() + L"\\identity.dat";
}

std::wstring candidate_path() {
    return state_dir() + L"\\candidate.json";
}

json identity_to_json(const vb_identity& id) {
    return json{
        {"version", 1},
        {"device_id", id.device_id},
        {"ca_der_b64", base64_encode(id.ca_der.data(), id.ca_der.size())},
        {"client_cert_pem", id.client_cert_pem},
        {"private_key_pem", id.private_key_pem},
        {"console_host", id.console_host},
        {"console_port", id.console_port},
        {"issued_at", id.issued_at},
    };
}

vb_identity identity_from_json(const json& j) {
    vb_identity id;
    id.device_id = j.value("device_id", "");
    std::string ca_b64 = j.value("ca_der_b64", "");
    if (!ca_b64.empty()) id.ca_der = base64_decode(ca_b64);
    id.client_cert_pem = j.value("client_cert_pem", "");
    id.private_key_pem = j.value("private_key_pem", "");
    id.console_host = j.value("console_host", "");
    int port = j.value("console_port", 0);
    id.console_port = (port > 0 && port <= 65535) ? static_cast<uint16_t>(port) : 0;
    id.issued_at = j.value("issued_at", "");
    return id;
}

}  // namespace

bool load_identity(vb_identity& out, std::string& error) {
    std::wstring path = identity_path();
    if (!file_exists(path)) return false;
    try {
        auto blob = read_file(path);
        if (blob.size() < 5 || std::string(reinterpret_cast<const char*>(blob.data()), 4) != kIdentityMagic) {
            throw vb_error("state_invalid", "identity container has an unknown format");
        }
        auto plain = dpapi_unprotect(blob.data() + 4, blob.size() - 4);
        json j = json::parse(std::string(plain.begin(), plain.end()));
        SecureZeroMemory(plain.data(), plain.size());
        out = identity_from_json(j);
        if (!out.valid()) throw vb_error("state_invalid", "identity record is incomplete; pair again");
        mbedtls_x509_crt crt;
        mbedtls_pk_context pk;
        mbedtls_x509_crt_init(&crt);
        mbedtls_pk_init(&pk);
        int rc = mbedtls_x509_crt_parse(&crt, reinterpret_cast<const unsigned char*>(out.client_cert_pem.c_str()),
                                        out.client_cert_pem.size() + 1);
        if (rc == 0) {
            rc = mbedtls_pk_parse_key(&pk, reinterpret_cast<const unsigned char*>(out.private_key_pem.c_str()),
                                      out.private_key_pem.size() + 1, nullptr, 0);
        }
        if (rc == 0) rc = mbedtls_pk_check_pair(&crt.pk, &pk);
        mbedtls_pk_free(&pk);
        mbedtls_x509_crt_free(&crt);
        if (rc != 0) throw vb_error("state_invalid", "stored key does not match the stored certificate; pair again");
        return true;
    } catch (const std::exception& e) {
        error = e.what();
        return false;
    }
}

void save_identity(const vb_identity& id) {
    ensure_directories(state_dir());
    std::string plain = identity_to_json(id).dump();
    auto prot = dpapi_protect(reinterpret_cast<const uint8_t*>(plain.data()), plain.size());
    std::vector<uint8_t> blob;
    blob.insert(blob.end(), kIdentityMagic, kIdentityMagic + 4);
    blob.insert(blob.end(), prot.begin(), prot.end());
    write_file_atomic(identity_path(), blob.data(), blob.size());
    SecureZeroMemory(plain.data(), plain.size());
}

void clear_identity() {
    delete_file(identity_path());
    delete_file(candidate_path());
}

void save_candidate_ca(const std::vector<uint8_t>& ca_der) {
    ensure_directories(state_dir());
    json j{{"ca_der_b64", base64_encode(ca_der.data(), ca_der.size())}, {"saved_at", iso_now_utc()}};
    write_file_utf8_atomic(candidate_path(), j.dump());
}

bool load_candidate_ca(std::vector<uint8_t>& ca_der) {
    if (!file_exists(candidate_path())) return false;
    try {
        json j = json::parse(read_file_utf8(candidate_path()));
        std::string b64 = j.value("ca_der_b64", "");
        if (b64.empty()) return false;
        ca_der = base64_decode(b64);
        return !ca_der.empty();
    } catch (...) {
        return false;
    }
}

std::string identity_device_id() {
    vb_identity id;
    std::string err;
    return load_identity(id, err) ? id.device_id : std::string();
}

int generate_device_key(mbedtls_pk_context& pk, std::string& error) {
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    psa_key_id_t key_id = 0;
    psa_status_t st = psa_generate_key(&attr, &key_id);
    psa_reset_key_attributes(&attr);
    if (st != PSA_SUCCESS) {
        error = "psa_generate_key failed (" + std::to_string(static_cast<int>(st)) + ")";
        return -1;
    }
    mbedtls_pk_init(&pk);
    int rc = mbedtls_pk_copy_from_psa(key_id, &pk);
    psa_destroy_key(key_id);
    if (rc != 0) {
        mbedtls_pk_free(&pk);
        error = "mbedtls_pk_copy_from_psa failed (" + std::to_string(rc) + ")";
        return rc;
    }
    return 0;
}

std::string pk_to_pem(const mbedtls_pk_context& pk) {
    std::vector<uint8_t> buf(8192);
    int rc = mbedtls_pk_write_key_pem(&pk, buf.data(), buf.size());
    if (rc != 0) throw vb_error("key_write_failed", "mbedtls_pk_write_key_pem failed (" + std::to_string(rc) + ")");
    return std::string(reinterpret_cast<const char*>(buf.data()));
}

std::vector<uint8_t> pk_public_spki_der(const mbedtls_pk_context& pk) {
    std::vector<uint8_t> buf(2048);
    int rc = mbedtls_pk_write_pubkey_der(&pk, buf.data(), buf.size());
    if (rc < 0) throw vb_error("key_write_failed", "mbedtls_pk_write_pubkey_der failed (" + std::to_string(rc) + ")");
    return std::vector<uint8_t>(buf.end() - rc, buf.end());
}

std::vector<uint8_t> build_csr_der(mbedtls_pk_context& pk) {
    mbedtls_x509write_csr req;
    mbedtls_x509write_csr_init(&req);
    mbedtls_x509write_csr_set_key(&req, &pk);
    mbedtls_x509write_csr_set_md_alg(&req, MBEDTLS_MD_SHA256);
    mbedtls_x509write_csr_set_key_usage(&req, MBEDTLS_X509_KU_DIGITAL_SIGNATURE);
    int rc = mbedtls_x509write_csr_set_subject_name(&req, "CN=nt6bridge-device,O=NT6Bridge");
    if (rc != 0) {
        mbedtls_x509write_csr_free(&req);
        throw vb_error("csr_failed", "mbedtls_x509write_csr_set_subject_name failed (" + std::to_string(rc) + ")");
    }
    std::vector<uint8_t> buf(16384);
    rc = mbedtls_x509write_csr_der(&req, buf.data(), buf.size());
    mbedtls_x509write_csr_free(&req);
    if (rc < 0) throw vb_error("csr_failed", "mbedtls_x509write_csr_der failed (" + std::to_string(rc) + ")");
    return std::vector<uint8_t>(buf.end() - rc, buf.end());
}

bool verify_client_cert(const std::string& cert_pem, const mbedtls_pk_context& pk, std::string& error) {
    mbedtls_x509_crt crt;
    mbedtls_x509_crt_init(&crt);
    int rc = mbedtls_x509_crt_parse(&crt, reinterpret_cast<const unsigned char*>(cert_pem.c_str()), cert_pem.size() + 1);
    if (rc != 0) {
        mbedtls_x509_crt_free(&crt);
        error = "issued certificate could not be parsed (" + std::to_string(rc) + ")";
        return false;
    }
    rc = mbedtls_pk_check_pair(&crt.pk, &pk);
    mbedtls_x509_crt_free(&crt);
    if (rc != 0) {
        error = "issued certificate does not match the local private key";
        return false;
    }
    return true;
}

std::vector<uint8_t> cert_pem_to_der(const std::string& pem) {
    mbedtls_x509_crt crt;
    mbedtls_x509_crt_init(&crt);
    int rc = mbedtls_x509_crt_parse(&crt, reinterpret_cast<const unsigned char*>(pem.c_str()), pem.size() + 1);
    if (rc != 0) {
        mbedtls_x509_crt_free(&crt);
        throw vb_error("cert_invalid", "certificate PEM could not be parsed (" + std::to_string(rc) + ")");
    }
    std::vector<uint8_t> der(crt.raw.p, crt.raw.p + crt.raw.len);
    mbedtls_x509_crt_free(&crt);
    return der;
}

std::string cert_der_to_pem(const std::vector<uint8_t>& der) {
    std::string b64 = base64_encode(der.data(), der.size());
    std::string pem = "-----BEGIN CERTIFICATE-----\r\n";
    for (size_t i = 0; i < b64.size(); i += 64) {
        pem += b64.substr(i, std::min<size_t>(64, b64.size() - i));
        pem += "\r\n";
    }
    pem += "-----END CERTIFICATE-----\r\n";
    return pem;
}