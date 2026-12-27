#pragma once

#include "state.h"

#include <atomic>
#include <functional>
#include <set>

struct vb_offer {
    std::string pair_id;
    std::vector<uint8_t> ca_der;
    std::string ca_sha256;
};

struct session_control {
    std::atomic<bool> stop{false};
};

struct session_result {
    bool connected = false;
    std::string reason;
    std::string session_id;
    std::string tls_version;
    std::string alpn;
    std::string cipher;
    json welcome = nullptr;
    json state = nullptr;
    int pings_sent = 0;
    int frames_received = 0;
    int grant_epoch = 0;
    std::set<std::string> granted;
};

using session_event = std::function<void(const std::string& event, const json& data)>;

vb_offer perform_offer(const std::string& host, uint16_t port);
vb_identity perform_enroll(const std::string& host, uint16_t port, const vb_offer& offer,
                           const std::function<void(const std::string&)>& on_pending = {},
                           const std::atomic<bool>* cancel = nullptr);
session_result run_business_session(const std::string& host, uint16_t port, const vb_identity& id, int hold_seconds,
                                    session_control* control, const session_event& event);
json perform_business(const std::string& host, uint16_t port, const vb_identity& id);
json run_selfcheck();
json run_pair_test(const std::string& host, uint16_t port, const std::string& expect_fp);
std::string format_fingerprint(const std::string& hex);
