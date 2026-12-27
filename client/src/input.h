#pragma once

#include "common.h"

// Frame-bound input and window control.
std::string layout_hash();
json register_frame(int left, int top, int src_w, int src_h, int out_w, int out_h, const std::string& monitor_desc);
void invalidate_frames();
json input_dispatch(const std::string& cmd, const json& params);
std::string window_ref(HWND hwnd, DWORD pid);