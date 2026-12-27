/*
 * NT6Bridge agent (VB/1) Mbed TLS profile.
 * Included by Mbed TLS 4.1.2 after include/mbedtls/mbedtls_config.h when built
 * as part of agent/CMakeLists.txt.
 *
 * Security profile (see doc/Design.md section 4.3):
 *  - TLS 1.3 only; no TLS 1.2 fallback.
 *  - Ephemeral (EC)DHE key exchange only; no PSK modes.
 *  - No session tickets / resumption, no early data.
 *  - No DTLS, no server role.
 */
#ifndef VB_MBEDTLS_USER_CONFIG_H
#define VB_MBEDTLS_USER_CONFIG_H

#undef MBEDTLS_SSL_PROTO_TLS1_2
#undef MBEDTLS_SSL_PROTO_DTLS
#undef MBEDTLS_SSL_SESSION_TICKETS
#undef MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK_ENABLED
#undef MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK_EPHEMERAL_ENABLED
#undef MBEDTLS_SSL_SERVER_C
#undef MBEDTLS_SSL_RENEGOTIATION

#endif /* VB_MBEDTLS_USER_CONFIG_H */
