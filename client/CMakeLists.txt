cmake_minimum_required(VERSION 3.20)
project(NT6BridgeAgent LANGUAGES C CXX RC)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(VB_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/.." ABSOLUTE)
set(MBEDTLS_412_DIR "${VB_ROOT}/tools/third_party/mbedtls-4.1.2")
if(NOT EXISTS "${MBEDTLS_412_DIR}/CMakeLists.txt")
  message(FATAL_ERROR "Mbed TLS 4.1.2 sources not found in ${MBEDTLS_412_DIR}")
endif()
if(NOT EXISTS "${VB_ROOT}/tools/third_party/nlohmann/json.hpp")
  message(FATAL_ERROR "nlohmann/json.hpp not found in ${VB_ROOT}/tools/third_party/nlohmann")
endif()

if(CMAKE_SIZEOF_VOID_P EQUAL 8)
  set(VB_ARCH_NAME "x64")
else()
  set(VB_ARCH_NAME "x86")
endif()
message(STATUS "NT6Bridge agent architecture: ${VB_ARCH_NAME}")

# Build Mbed TLS 4.1.2 + TF-PSA-Crypto as a static subproject with the TLS 1.3-only profile
# from config/mbedtls_user_config.h. Do not build upstream programs or tests.
set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
set(USE_SHARED_MBEDTLS_LIBRARY OFF CACHE BOOL "" FORCE)
set(USE_STATIC_MBEDTLS_LIBRARY ON CACHE BOOL "" FORCE)
set(MBEDTLS_USER_CONFIG_FILE "${CMAKE_CURRENT_SOURCE_DIR}/config/mbedtls_user_config.h" CACHE FILEPATH "" FORCE)
set(DISABLE_PACKAGE_CONFIG_AND_INSTALL ON CACHE BOOL "" FORCE)
add_subdirectory("${MBEDTLS_412_DIR}" "${CMAKE_BINARY_DIR}/mbedtls-4.1.2" EXCLUDE_FROM_ALL)

add_executable(vb-agent WIN32
  src/main.cpp
  src/common.cpp
  src/state_dpapi.cpp
  src/tls13.cpp
  src/core.cpp
  src/gui.cpp
  src/commands.cpp
  src/files.cpp
  src/input.cpp
  src/vista_compat.cpp
  src/app.rc
)

target_include_directories(vb-agent PRIVATE src "${VB_ROOT}/tools/third_party")
set(VB_TARGET_ADDRESS "" CACHE STRING "Win10 host:port for first pairing")
set(VB_CA_PIN "" CACHE STRING "SHA-256 of Win10 ca_cert.der for first pairing")
if(NOT VB_CA_PIN STREQUAL "")
  string(LENGTH "${VB_CA_PIN}" pin_length)
  if(NOT pin_length EQUAL 64 OR NOT VB_CA_PIN MATCHES "^[A-Fa-f0-9]+$")
    message(FATAL_ERROR "VB_CA_PIN must be a SHA-256 hex digest")
  endif()
endif()
target_compile_definitions(vb-agent PRIVATE
  UNICODE _UNICODE
  VB_TARGET_ADDRESS="${VB_TARGET_ADDRESS}"
  VB_CA_PIN="${VB_CA_PIN}"
  WIN32_LEAN_AND_MEAN NOMINMAX
  _WIN32_WINNT=0x0600 WINVER=0x0600 NTDDI_VERSION=0x06000000
  VB_VERSION="0.2.0"
)
set(VB_CXX_OPTIONS
  -O2 -Wall -Wextra
  -finput-charset=UTF-8 -fexec-charset=UTF-8
  -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type
  -ffunction-sections -fdata-sections
)
target_compile_options(vb-agent PRIVATE "$<$<COMPILE_LANGUAGE:CXX>:${VB_CXX_OPTIONS}>")
target_link_libraries(vb-agent PRIVATE
  mbedtls mbedx509 tfpsacrypto
  ws2_32 crypt32 bcrypt user32 gdi32 gdiplus advapi32 shell32 psapi comctl32
)
target_link_options(vb-agent PRIVATE
  -static -static-libgcc -static-libstdc++
  -Wl,--major-subsystem-version,6,--minor-subsystem-version,0
  -Wl,--major-os-version,6,--minor-os-version,0
  -Wl,--dynamicbase,--nxcompat
  -Wl,--gc-sections
  $<$<CONFIG:Release>:-s>
)




