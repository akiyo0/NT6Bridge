#pragma once

#include "common.h"

// Authorized file roots and read-only file operations.
void files_init();
bool files_add_root(const std::wstring& path, json& out);
json file_commands();
bool is_file_command(const std::string& cmd);
json file_dispatch(const std::string& cmd, const json& params);

struct binary_reply {
    json meta;
    std::vector<uint8_t> body;
};
// Returns true when the command's success response carries a binary body (file.read_chunk).
bool file_binary_dispatch(const std::string& cmd, const json& params, binary_reply& out);