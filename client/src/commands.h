#pragma once

#include "common.h"

// Observation commands. Authorization is enforced by the session loop before dispatch.
json observation_dispatch(const std::string& cmd, const json& params);

struct observation_image {
    std::string mime;
    std::vector<uint8_t> bytes;
    json meta;
};

bool observation_is_screenshot(const std::string& cmd);
observation_image observation_capture(const json& params);