// Compatibility shim for 32-bit builds.
//
// llvm-mingw's libunwind (used for C++ exception handling) references
// K32EnumProcessModules, which KERNEL32 only exports from Windows 7 onwards.
// Windows Vista x86 would fail to load the EXE. K32EnumProcessModules is the
// Windows 7 alias of PSAPI!EnumProcessModules (present since Windows 2000), so
// provide the symbol and forward it. This mirrors agent/src/vista_compat.cpp.

#include "common.h"

#if defined(__i386__) || defined(_M_IX86)
#include <psapi.h>

extern "C" __declspec(dllimport) BOOL WINAPI EnumProcessModules(HANDLE hProcess, HMODULE* lphModule, DWORD cb, LPDWORD lpcbNeeded);

extern "C" BOOL WINAPI K32EnumProcessModules(HANDLE hProcess, HMODULE* lphModule, DWORD cb, LPDWORD lpcbNeeded) {
    return EnumProcessModules(hProcess, lphModule, cb, lpcbNeeded);
}
#endif