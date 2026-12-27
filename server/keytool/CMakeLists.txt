cmake_minimum_required(VERSION 3.20)
project(NT6BridgeKeyTool LANGUAGES C CXX)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

get_filename_component(VB_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
set(MBEDTLS_412_DIR "${VB_ROOT}/tools/third_party/mbedtls-4.1.2")

set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
set(USE_SHARED_MBEDTLS_LIBRARY OFF CACHE BOOL "" FORCE)
set(USE_STATIC_MBEDTLS_LIBRARY ON CACHE BOOL "" FORCE)
set(DISABLE_PACKAGE_CONFIG_AND_INSTALL ON CACHE BOOL "" FORCE)
add_subdirectory("${MBEDTLS_412_DIR}" "${CMAKE_BINARY_DIR}/mbedtls-4.1.2" EXCLUDE_FROM_ALL)

add_executable(vb-keytool
  src/main.cpp
  "${VB_ROOT}/client/src/common.cpp"
)
target_include_directories(vb-keytool PRIVATE "${VB_ROOT}/client/src" "${VB_ROOT}/tools/third_party")
target_compile_definitions(vb-keytool PRIVATE
  UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX
  _WIN32_WINNT=0x0601 WINVER=0x0601
  MBEDTLS_ALLOW_PRIVATE_ACCESS
)
target_compile_options(vb-keytool PRIVATE -O2 -Wall -Wextra -finput-charset=UTF-8 -fexec-charset=UTF-8 -Wno-unused-parameter -Wno-missing-field-initializers)
target_link_libraries(vb-keytool PRIVATE mbedtls mbedx509 tfpsacrypto ws2_32 crypt32 bcrypt advapi32)
target_link_options(vb-keytool PRIVATE -static -static-libgcc -static-libstdc++ -Wl,--gc-sections $<$<CONFIG:Release>:-s>)