// vb-keytool: Win10-side key and certificate operations for the NT6Bridge console.
// Keys are protected with Windows DPAPI in the console state directory; certificates are public.
// Only the console invokes this tool locally. It is not part of the Vista/Win7 agent.

#include "common.h"

#include <cstdio>
#include <cstring>
#include <io.h>
#include <fcntl.h>
#include <iostream>
#include <string>
#include <vector>

#include <mbedtls/oid.h>
#include <mbedtls/pk.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/x509_csr.h>
#include <psa/crypto.h>
#include <psa/crypto_extra.h>

namespace {

constexpr const char* kKeyMagic = "VBK1";

std::wstring join(const std::wstring& dir, const wchar_t* name) {
    return dir + L"\\" + name;
}

std::wstring dir_from(const std::string& utf8) {
    return utf8_to_wide(utf8);
}

std::string read_stdin_binary() {
    std::string data;
    char buf[8192];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), stdin)) > 0) data.append(buf, n);
    return data;
}

void save_protected_key(const std::wstring& path, const std::string& pem) {
    auto prot = dpapi_protect(reinterpret_cast<const uint8_t*>(pem.data()), pem.size());
    std::vector<uint8_t> blob;
    blob.insert(blob.end(), kKeyMagic, kKeyMagic + 4);
    blob.insert(blob.end(), prot.begin(), prot.end());
    write_file_atomic(path, blob.data(), blob.size());
}

std::string load_protected_key(const std::wstring& path) {
    auto blob = read_file(path);
    if (blob.size() < 5 || std::memcmp(blob.data(), kKeyMagic, 4) != 0) throw vb_error("key_invalid", "unexpected key container format");
    auto plain = dpapi_unprotect(blob.data() + 4, blob.size() - 4);
    return std::string(plain.begin(), plain.end());
}

int generate_key(mbedtls_pk_context& pk) {
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    psa_key_id_t id = 0;
    psa_status_t st = psa_generate_key(&attr, &id);
    psa_reset_key_attributes(&attr);
    if (st != PSA_SUCCESS) return -1;
    mbedtls_pk_init(&pk);
    int rc = mbedtls_pk_copy_from_psa(id, &pk);
    psa_destroy_key(id);
    return rc;
}

std::string pk_pem(mbedtls_pk_context& pk) {
    std::vector<uint8_t> buf(8192);
    int rc = mbedtls_pk_write_key_pem(&pk, buf.data(), buf.size());
    if (rc != 0) throw vb_error("key_write_failed", "mbedtls_pk_write_key_pem failed");
    return std::string(reinterpret_cast<const char*>(buf.data()));
}

std::string cert_pem_from_der(const std::vector<uint8_t>& der) {
    std::string b64 = base64_encode(der.data(), der.size());
    std::string pem = "-----BEGIN CERTIFICATE-----\r\n";
    for (size_t i = 0; i < b64.size(); i += 64) {
        pem += b64.substr(i, std::min<size_t>(64, b64.size() - i));
        pem += "\r\n";
    }
    pem += "-----END CERTIFICATE-----\r\n";
    return pem;
}

void add_days(const SYSTEMTIME& in, int days, char out[16]) {
    FILETIME ft{};
    SystemTimeToFileTime(&in, &ft);
    ULARGE_INTEGER u{};
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    u.QuadPart += static_cast<ULONGLONG>(days) * 86400ULL * 10000000ULL;
    ft.dwLowDateTime = u.LowPart;
    ft.dwHighDateTime = u.HighPart;
    SYSTEMTIME o{};
    FileTimeToSystemTime(&ft, &o);
    std::snprintf(out, 16, "%04u%02u%02u%02u%02u%02u", o.wYear, o.wMonth, o.wDay, o.wHour, o.wMinute, o.wSecond);
}

std::vector<uint8_t> random_bytes(size_t n) {
    std::vector<uint8_t> out(n);
    if (psa_generate_random(out.data(), out.size()) != PSA_SUCCESS) throw vb_error("entropy_failed", "psa_generate_random failed");
    return out;
}

struct cert_spec {
    std::string subject;
    std::string issuer;
    bool is_ca = false;
    unsigned int key_usage = 0;
    const char* eku_oid = nullptr;
    const char* san_dns = nullptr;
    int days = 365;
};

std::vector<uint8_t> make_cert(mbedtls_pk_context& subject_key, mbedtls_pk_context& issuer_key, const cert_spec& spec) {
    mbedtls_x509write_cert crt;
    mbedtls_x509write_crt_init(&crt);
    mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&crt, &subject_key);
    mbedtls_x509write_crt_set_issuer_key(&crt, &issuer_key);

    int rc = mbedtls_x509write_crt_set_subject_name(&crt, spec.subject.c_str());
    if (rc == 0) rc = mbedtls_x509write_crt_set_issuer_name(&crt, spec.issuer.c_str());
    if (rc != 0) {
        mbedtls_x509write_crt_free(&crt);
        throw vb_error("cert_write_failed", "subject/issuer name rejected");
    }
    auto serial = random_bytes(16);
    serial[0] &= 0x7F;
    if (serial[0] == 0) serial[0] = 1;
    rc = mbedtls_x509write_crt_set_serial_raw(&crt, serial.data(), serial.size());
    if (rc != 0) {
        mbedtls_x509write_crt_free(&crt);
        throw vb_error("cert_write_failed", "serial rejected");
    }
    char not_before[16], not_after[16];
    SYSTEMTIME st{};
    GetSystemTime(&st);
    add_days(st, -1, not_before);
    add_days(st, spec.days, not_after);
    rc = mbedtls_x509write_crt_set_validity(&crt, not_before, not_after);
    if (rc != 0) {
        mbedtls_x509write_crt_free(&crt);
        throw vb_error("cert_write_failed", "validity rejected");
    }
    rc = mbedtls_x509write_crt_set_basic_constraints(&crt, spec.is_ca ? 1 : 0, spec.is_ca ? -1 : 0);
    if (rc == 0) rc = mbedtls_x509write_crt_set_key_usage(&crt, spec.key_usage);
    if (rc != 0) {
        mbedtls_x509write_crt_free(&crt);
        throw vb_error("cert_write_failed", "extension rejected");
    }
    if (spec.eku_oid) {
        mbedtls_asn1_sequence seq{};
        seq.buf.tag = MBEDTLS_ASN1_OID;
        seq.buf.p = reinterpret_cast<unsigned char*>(const_cast<char*>(spec.eku_oid));
        seq.buf.len = std::strlen(spec.eku_oid);
        seq.next = nullptr;
        rc = mbedtls_x509write_crt_set_ext_key_usage(&crt, &seq);
        if (rc != 0) {
            mbedtls_x509write_crt_free(&crt);
            throw vb_error("cert_write_failed", "extended key usage rejected");
        }
    }
    if (spec.san_dns) {
        mbedtls_x509_san_list san{};
        san.node.type = MBEDTLS_X509_SAN_DNS_NAME;
        san.node.san.unstructured_name.p = reinterpret_cast<unsigned char*>(const_cast<char*>(spec.san_dns));
        san.node.san.unstructured_name.len = std::strlen(spec.san_dns);
        san.next = nullptr;
        rc = mbedtls_x509write_crt_set_subject_alternative_name(&crt, &san);
        if (rc != 0) {
            mbedtls_x509write_crt_free(&crt);
            throw vb_error("cert_write_failed", "subjectAltName rejected");
        }
    }
    std::vector<uint8_t> buf(16384);
    rc = mbedtls_x509write_crt_der(&crt, buf.data(), buf.size());
    mbedtls_x509write_crt_free(&crt);
    if (rc < 0) throw vb_error("cert_write_failed", "mbedtls_x509write_crt_der failed (" + std::to_string(rc) + ")");
    return std::vector<uint8_t>(buf.end() - rc, buf.end());
}

std::string ca_fingerprint(const std::wstring& dir) {
    auto der = read_file(join(dir, L"ca_cert.der"));
    return sha256_hex(der.data(), der.size());
}

void cmd_init(const std::wstring& dir, bool force) {
    ensure_directories(dir);
    if (!force && file_exists(join(dir, L"ca_key.dpapi"))) {
        std::printf("{\"ok\":true,\"already_initialized\":true,\"ca_sha256\":\"%s\"}\n", ca_fingerprint(dir).c_str());
        return;
    }
    mbedtls_pk_context ca, server;
    if (generate_key(ca) != 0) throw vb_error("key_generation_failed", "could not generate CA key");
    if (generate_key(server) != 0) {
        mbedtls_pk_free(&ca);
        throw vb_error("key_generation_failed", "could not generate server key");
    }
    try {
        cert_spec ca_spec;
        ca_spec.subject = "CN=NT6Bridge Console CA,O=NT6Bridge";
        ca_spec.issuer = ca_spec.subject;
        ca_spec.is_ca = true;
        ca_spec.key_usage = MBEDTLS_X509_KU_DIGITAL_SIGNATURE | MBEDTLS_X509_KU_KEY_CERT_SIGN | MBEDTLS_X509_KU_CRL_SIGN;
        ca_spec.days = 365 * 5;
        auto ca_der = make_cert(ca, ca, ca_spec);

        cert_spec server_spec;
        server_spec.subject = std::string("CN=") + VB_CONTROLLER_NAME + ",O=NT6Bridge";
        server_spec.issuer = ca_spec.subject;
        server_spec.key_usage = MBEDTLS_X509_KU_DIGITAL_SIGNATURE;
        server_spec.eku_oid = MBEDTLS_OID_SERVER_AUTH;
        server_spec.san_dns = VB_CONTROLLER_NAME;
        server_spec.days = 365;
        auto server_der = make_cert(server, ca, server_spec);

        save_protected_key(join(dir, L"ca_key.dpapi"), pk_pem(ca));
        save_protected_key(join(dir, L"server_key.dpapi"), pk_pem(server));
        write_file_atomic(join(dir, L"ca_cert.der"), ca_der.data(), ca_der.size());
        write_file_atomic(join(dir, L"server_cert.der"), server_der.data(), server_der.size());
        write_file_utf8_atomic(join(dir, L"ca_cert.pem"), cert_pem_from_der(ca_der));
        write_file_utf8_atomic(join(dir, L"server_cert.pem"), cert_pem_from_der(server_der));
        std::printf("{\"ok\":true,\"ca_sha256\":\"%s\",\"ca_cert\":\"ca_cert.pem\",\"server_cert\":\"server_cert.pem\"}\n",
                    sha256_hex(ca_der.data(), ca_der.size()).c_str());
    } catch (...) {
        mbedtls_pk_free(&ca);
        mbedtls_pk_free(&server);
        throw;
    }
    mbedtls_pk_free(&ca);
    mbedtls_pk_free(&server);
}

void cmd_server_key(const std::wstring& dir) {
    std::string pem = load_protected_key(join(dir, L"server_key.dpapi"));
    std::fwrite(pem.data(), 1, pem.size(), stdout);
}

struct csr_info {
    std::string subject;
    std::string spki_sha256;
    bool verified = false;
};

csr_info parse_and_verify_csr(const std::string& der) {
    mbedtls_x509_csr csr;
    mbedtls_x509_csr_init(&csr);
    int rc = mbedtls_x509_csr_parse_der(&csr, reinterpret_cast<const unsigned char*>(der.data()), der.size());
    if (rc != 0) {
        mbedtls_x509_csr_free(&csr);
        throw vb_error("csr_invalid", "CSR could not be parsed (" + std::to_string(rc) + ")");
    }
    csr_info info;
    try {
        char subject[512]{};
        rc = mbedtls_x509_dn_gets(subject, sizeof(subject), &csr.subject);
        if (rc < 0) throw vb_error("csr_invalid", "CSR subject could not be rendered");
        info.subject = subject;
        std::vector<uint8_t> buf(1024);
        int n = mbedtls_pk_write_pubkey_der(&csr.pk, buf.data(), buf.size());
        if (n < 0) throw vb_error("csr_invalid", "CSR public key could not be encoded");
        std::vector<uint8_t> spki(buf.end() - n, buf.end());
        info.spki_sha256 = sha256_hex(spki.data(), spki.size());

        std::vector<uint8_t> hash(32);
        size_t hash_len = 0;
        mbedtls_md_type_t md = MBEDTLS_MD_SHA256;
        if (psa_hash_compute(PSA_ALG_SHA_256, csr.cri.p, csr.cri.len, hash.data(), hash.size(), &hash_len) != PSA_SUCCESS) {
            throw vb_error("csr_invalid", "CSR digest failed");
        }
        rc = mbedtls_pk_verify(&csr.pk, md, hash.data(), hash_len, csr.sig.p, csr.sig.len);
        info.verified = rc == 0;
        if (!info.verified) throw vb_error("csr_signature_invalid", "CSR signature verification failed");
    } catch (...) {
        mbedtls_x509_csr_free(&csr);
        throw;
    }
    mbedtls_x509_csr_free(&csr);
    return info;
}

void cmd_csr_info() {
    std::string der = read_stdin_binary();
    if (der.empty()) throw vb_error("csr_invalid", "no CSR on stdin");
    auto info = parse_and_verify_csr(der);
    json j{{"ok", true}, {"subject", info.subject}, {"spki_sha256", info.spki_sha256}, {"signature_verified", info.verified}};
    std::printf("%s\n", j.dump().c_str());
}

void cmd_issue(const std::wstring& dir, const std::string& device_id, int days) {
    // An upgraded console keeps its original CA and distinguished name.
    auto ca_der = read_file(join(dir, L"ca_cert.der"));
    mbedtls_x509_crt ca;
    mbedtls_x509_crt_init(&ca);
    char issuer[512]{};
    int parsed = mbedtls_x509_crt_parse_der(&ca, ca_der.data(), ca_der.size());
    if (parsed == 0) parsed = mbedtls_x509_dn_gets(issuer, sizeof(issuer), &ca.subject);
    mbedtls_x509_crt_free(&ca);
    if (parsed <= 0) throw vb_error("cert_invalid", "Cannot read the issuing CA subject");
    std::string der = read_stdin_binary();
    if (der.empty()) throw vb_error("csr_invalid", "no CSR on stdin");
    auto info = parse_and_verify_csr(der);

    mbedtls_pk_context ca_key;
    mbedtls_pk_init(&ca_key);
    std::string pem = load_protected_key(join(dir, L"ca_key.dpapi"));
    int rc = mbedtls_pk_parse_key(&ca_key, reinterpret_cast<const unsigned char*>(pem.data()), pem.size() + 1, nullptr, 0);
    SecureZeroMemory(pem.data(), pem.size());
    if (rc != 0) {
        mbedtls_pk_free(&ca_key);
        throw vb_error("key_invalid", "CA key could not be parsed");
    }

    mbedtls_x509_csr csr;
    mbedtls_x509_csr_init(&csr);
    rc = mbedtls_x509_csr_parse_der(&csr, reinterpret_cast<const unsigned char*>(der.data()), der.size());
    if (rc != 0) {
        mbedtls_x509_csr_free(&csr);
        mbedtls_pk_free(&ca_key);
        throw vb_error("csr_invalid", "CSR could not be parsed");
    }

    // Sign a certificate whose public key is the CSR public key.
    mbedtls_x509write_cert crt;
    mbedtls_x509write_crt_init(&crt);
    mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&crt, &csr.pk);
    mbedtls_x509write_crt_set_issuer_key(&crt, &ca_key);
    std::string subject = "CN=" + device_id + ",O=NT6Bridge";
    rc = mbedtls_x509write_crt_set_subject_name(&crt, subject.c_str());
    if (rc == 0) rc = mbedtls_x509write_crt_set_issuer_name(&crt, issuer);
    auto serial = random_bytes(16);
    serial[0] &= 0x7F;
    if (serial[0] == 0) serial[0] = 1;
    if (rc == 0) rc = mbedtls_x509write_crt_set_serial_raw(&crt, serial.data(), serial.size());
    char not_before[16], not_after[16];
    SYSTEMTIME st{};
    GetSystemTime(&st);
    add_days(st, -1, not_before);
    add_days(st, days, not_after);
    if (rc == 0) rc = mbedtls_x509write_crt_set_validity(&crt, not_before, not_after);
    if (rc == 0) rc = mbedtls_x509write_crt_set_basic_constraints(&crt, 0, 0);
    if (rc == 0) rc = mbedtls_x509write_crt_set_key_usage(&crt, MBEDTLS_X509_KU_DIGITAL_SIGNATURE);
    if (rc == 0) {
        mbedtls_asn1_sequence seq{};
        seq.buf.tag = MBEDTLS_ASN1_OID;
        seq.buf.p = reinterpret_cast<unsigned char*>(const_cast<char*>(MBEDTLS_OID_CLIENT_AUTH));
        seq.buf.len = std::strlen(MBEDTLS_OID_CLIENT_AUTH);
        rc = mbedtls_x509write_crt_set_ext_key_usage(&crt, &seq);
    }
    std::vector<uint8_t> buf(16384);
    if (rc == 0) rc = mbedtls_x509write_crt_der(&crt, buf.data(), buf.size());
    mbedtls_x509write_crt_free(&crt);
    mbedtls_x509_csr_free(&csr);
    mbedtls_pk_free(&ca_key);
    if (rc < 0) throw vb_error("cert_write_failed", "client certificate could not be signed (" + std::to_string(rc) + ")");
    std::vector<uint8_t> der_cert(buf.end() - rc, buf.end());
    std::string cert_pem = cert_pem_from_der(der_cert);
    std::fwrite(cert_pem.data(), 1, cert_pem.size(), stdout);
    std::fprintf(stderr, "issued device certificate for %s, spki_sha256=%s\n", device_id.c_str(), info.spki_sha256.c_str());
}

}  // namespace

int main(int argc, char** argv) {
    // Binary stdin/stdout: CSR and certificate bodies may contain CR/LF or 0x1A bytes that
    // text-mode stdio would translate or treat as EOF.
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
    setvbuf(stdout, nullptr, _IONBF, 0);
    if (psa_crypto_init() != PSA_SUCCESS) {
        std::fprintf(stderr, "psa_crypto_init failed\n");
        return 1;
    }
    int rc = 0;
    try {
        std::string cmd = argc > 1 ? argv[1] : "";
        std::wstring dir = L".";
        bool force = false;
        std::string device_id;
        int days = 365;
        for (int i = 2; i < argc; ++i) {
            std::string a = argv[i];
            if (a == "--dir" && i + 1 < argc) dir = dir_from(argv[++i]);
            else if (a == "--force") force = true;
            else if (a == "--device-id" && i + 1 < argc) device_id = argv[++i];
            else if (a == "--days" && i + 1 < argc) days = std::atoi(argv[++i]);
            else throw vb_error("bad_arguments", "unknown argument: " + a);
        }
        if (cmd == "init") cmd_init(dir, force);
        else if (cmd == "server-key") cmd_server_key(dir);
        else if (cmd == "ca-fingerprint") std::printf("%s\n", ca_fingerprint(dir).c_str());
        else if (cmd == "csr-info") cmd_csr_info();
        else if (cmd == "issue") {
            if (device_id.empty()) throw vb_error("bad_arguments", "issue requires --device-id");
            if (days < 1 || days > 3650) throw vb_error("bad_arguments", "--days must be 1..3650");
            cmd_issue(dir, device_id, days);
        } else {
            std::fprintf(stderr,
                         "usage: vb-keytool <init|server-key|ca-fingerprint|csr-info|issue> [--dir DIR] [--force] "
                         "[--device-id ID] [--days N]\n");
            rc = 2;
        }
    } catch (const std::exception& e) {
        std::fprintf(stderr, "error: %s\n", e.what());
        rc = 1;
    }
    mbedtls_psa_crypto_free();
    return rc;
}
