// knife_swap.cpp - CS2 demo playback knife model swapper (offline / -insecure only)
// Single file, no dependencies. Build with build.bat (see instructions).

#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>
#include <cstdarg>

static HMODULE g_self = nullptr;
static std::string g_target;
static std::string g_match = "weapons/models/knife/";
static std::string g_module = "client.dll";
static FILE* g_log = nullptr;

// CBaseModelEntity::SetModel wrapper (from cs2-sdk.com), starts at function entry
static const char* kSig =
    "40 53 48 83 EC 20 48 8B D9 4C 8B C2 48 8B 0D ? ? ? ? 48 8D 54 24 40 "
    "48 8B 01 FF 50 60 48 8B 54 24 40 48 8B CB E8 ? ? ? ? 48 83 C4 20 5B C3";

// The 12 bytes we overwrite; all position-independent and on an instruction boundary.
static const uint8_t kPrologue[12] =
    {0x40,0x53,0x48,0x83,0xEC,0x20,0x48,0x8B,0xD9,0x4C,0x8B,0xC2};

static void Log(const char* fmt, ...)
{
    if (!g_log) return;
    va_list a; va_start(a, fmt);
    vfprintf(g_log, fmt, a);
    va_end(a);
    fputc('\n', g_log);
    fflush(g_log);
}

static std::string DllDir()
{
    char p[MAX_PATH]{};
    GetModuleFileNameA(g_self, p, MAX_PATH);
    std::string s(p);
    return s.substr(0, s.find_last_of("\\/") + 1);
}

static std::string ReadIni(const std::string& ini, const char* key, const char* def)
{
    char buf[1024]{};
    GetPrivateProfileStringA("knife_swap", key, def, buf, sizeof(buf), ini.c_str());
    return buf;
}

// ---- pattern scanning (executable sections only) ----------------------------

static std::vector<int> ParsePattern(const std::string& s)
{
    std::vector<int> b;
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && s[i] == ' ') i++;
        if (i >= s.size()) break;
        size_t j = s.find(' ', i);
        if (j == std::string::npos) j = s.size();
        std::string tok = s.substr(i, j - i);
        b.push_back(tok[0] == '?' ? -1 : (int)strtoul(tok.c_str(), nullptr, 16));
        i = j;
    }
    return b;
}

static uint8_t* FindPattern(HMODULE mod, const char* sig)
{
    std::vector<int> p = ParsePattern(sig);
    if (p.empty()) return nullptr;

    auto base = (uint8_t*)mod;
    auto dos = (PIMAGE_DOS_HEADER)base;
    auto nt = (PIMAGE_NT_HEADERS)(base + dos->e_lfanew);
    auto sec = IMAGE_FIRST_SECTION(nt);

    for (unsigned s = 0; s < nt->FileHeader.NumberOfSections; s++, sec++) {
        if (!(sec->Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        uint8_t* start = base + sec->VirtualAddress;
        size_t size = sec->Misc.VirtualSize;
        if (size < p.size()) continue;
        for (size_t i = 0; i <= size - p.size(); i++) {
            bool ok = true;
            for (size_t k = 0; k < p.size(); k++) {
                if (p[k] != -1 && start[i + k] != (uint8_t)p[k]) { ok = false; break; }
            }
            if (ok) return start + i;
        }
    }
    return nullptr;
}

// ---- tiny inline hook (12-byte "mov rax, imm64; jmp rax") ---------------------

static bool InstallHook(uint8_t* target, void* hook, void** original)
{
    if (memcmp(target, kPrologue, sizeof(kPrologue)) != 0) {
        Log("function prologue doesn't match what I expected; not hooking.");
        return false;
    }

    // Trampoline = stolen bytes + jump back to target+12.
    uint8_t* t = (uint8_t*)VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!t) return false;
    memcpy(t, target, 12);
    t[12] = 0x48; t[13] = 0xB8; *(uint64_t*)(t + 14) = (uint64_t)(target + 12);
    t[22] = 0xFF; t[23] = 0xE0;

    DWORD old;
    if (!VirtualProtect(target, 12, PAGE_EXECUTE_READWRITE, &old)) return false;
    target[0] = 0x48; target[1] = 0xB8; *(uint64_t*)(target + 2) = (uint64_t)hook;
    target[10] = 0xFF; target[11] = 0xE0;
    VirtualProtect(target, 12, old, &old);
    FlushInstructionCache(GetCurrentProcess(), target, 12);

    *original = t;
    return true;
}

// ---- the detour ---------------------------------------------------------------

using SetModel_t = void(__fastcall*)(void* self, const char* model);
static SetModel_t oSetModel = nullptr;
static volatile LONG g_logged = 0;

static bool g_logAll = false;
static volatile LONG g_all = 0;

// match_substring may hold several patterns separated by '|'
static bool Matches(const char* s)
{
    size_t i = 0;
    while (i <= g_match.size()) {
        size_t j = g_match.find('|', i);
        if (j == std::string::npos) j = g_match.size();
        if (j > i && strstr(s, g_match.substr(i, j - i).c_str())) return true;
        i = j + 1;
    }
    return false;
}

static void __fastcall hkSetModel(void* self, const char* model)
{
    if (g_logAll && InterlockedIncrement(&g_all) <= 400)
        Log("SetModel(%p, %s)", self,
            (model && !IsBadReadPtr(model, 1)) ? model : "(not a string)");

    if (model && !g_target.empty() && Matches(model) && g_target != model) {
        if (InterlockedIncrement(&g_logged) <= 20)
            Log("swap: %s -> %s", model, g_target.c_str());
        oSetModel(self, g_target.c_str());
        return;
    }
    oSetModel(self, model);
}

// ---- resource lookup hook ------------------------------------------------------
// The SetModel wrapper calls vtable slot N of a global interface as
// fn(iface, &out, name). We hook that slot directly (vtable pointer swap), so it
// sees every by-name model lookup, not just those made through the wrapper.
// Eight pointer-sized args are forwarded so extra register/stack args survive.

using ResLookup_t = void*(__fastcall*)(void*, void*, const char*, void*, void*, void*, void*, void*);
static ResLookup_t oRes = nullptr;
static volatile LONG g_resAll = 0, g_resSwap = 0, g_resKnife = 0;

static void* __fastcall hkRes(void* self, void* out, const char* name,
                              void* a4, void* a5, void* a6, void* a7, void* a8)
{
    if (name && !IsBadReadPtr(name, 1)) {
        if (g_logAll &&
            (strstr(name, "weapons/") || strstr(name, "knife") || strstr(name, "agents/") ||
             strstr(name, "arms")) &&
            InterlockedIncrement(&g_resAll) <= 500)
            Log("res(%s)", name);
        if (!g_target.empty() && Matches(name) && g_target != name) {
            if (InterlockedIncrement(&g_resSwap) <= 20)
                Log("res swap: %s -> %s", name, g_target.c_str());
            return oRes(self, out, g_target.c_str(), a4, a5, a6, a7, a8);
        }
        if (g_logAll && strstr(name, "knife") && InterlockedIncrement(&g_resKnife) <= 20)
            Log("res knife-ish (not swapped): %s", name);
    }
    return oRes(self, out, name, a4, a5, a6, a7, a8);
}

// ---- setup thread -------------------------------------------------------------

static DWORD WINAPI Init(LPVOID)
{
    std::string dir = DllDir();
    g_log = fopen((dir + "knife_swap.log").c_str(), "w");
    Log("knife_swap loaded. BUILD v4 (filtered log, multi-match).");

    std::string ini = dir + "knife_swap.ini";
    g_target = ReadIni(ini, "target_model", "");
    g_match = ReadIni(ini, "match_substring", "weapons/models/knife/");
    g_module = ReadIni(ini, "module", "client.dll");
    g_logAll = atoi(ReadIni(ini, "log_all", "1").c_str()) != 0;

    if (g_target.empty()) {
        Log("knife_swap.ini is missing 'target_model' (or the ini isn't next to the DLL).");
        return 0;
    }

    HMODULE mod = nullptr;
    for (int i = 0; i < 1200 && !mod; i++) {
        mod = GetModuleHandleA(g_module.c_str());
        if (!mod) Sleep(100);
    }
    if (!mod) { Log("%s never loaded.", g_module.c_str()); return 0; }

    uint8_t* fn = FindPattern(mod, kSig);
    if (!fn) {
        Log("signature not found in %s (game update, or wrong module?).", g_module.c_str());
        return 0;
    }
    Log("found function at %s+0x%llX (expected 0xB6E1F0 on the build the site listed)",
        g_module.c_str(), (unsigned long long)(fn - (uint8_t*)mod));

    if (!InstallHook(fn, (void*)hkSetModel, (void**)&oSetModel)) { Log("hook failed."); return 0; }
    Log("hooked. replacing '%s*' with '%s'", g_match.c_str(), g_target.c_str());

    if (atoi(ReadIni(ini, "resource_hook", "1").c_str())) {
        // fn+12: 48 8B 0D rel32 (mov rcx,[rip+x]) ; fn+27: FF 50 disp8 (call [rax+disp8])
        if (fn[27] != 0xFF || fn[28] != 0x50) { Log("resource hook: unexpected bytes, skipped."); return 0; }
        int slot = fn[29] / 8;
        int32_t disp = *(int32_t*)(fn + 15);
        void** ifacePtr = (void**)(fn + 19 + disp);
        void* iface = nullptr;
        for (int i = 0; i < 600 && !iface; i++) {
            if (!IsBadReadPtr(ifacePtr, 8)) iface = *ifacePtr;
            if (!iface) Sleep(100);
        }
        if (!iface) { Log("resource hook: interface pointer never became valid."); return 0; }
        void** vtbl = *(void***)iface;
        if (IsBadReadPtr(vtbl, (size_t)(slot + 1) * 8)) { Log("resource hook: bad vtable."); return 0; }
        void** entry = &vtbl[slot];
        Log("resource hook: iface=%p vtable=%p slot=%d fn=%p", iface, (void*)vtbl, slot, *entry);
        DWORD old;
        if (VirtualProtect(entry, 8, PAGE_READWRITE, &old)) {
            oRes = (ResLookup_t)*entry;
            *entry = (void*)hkRes;
            VirtualProtect(entry, 8, old, &old);
            Log("resource hook installed.");
        } else {
            Log("resource hook: VirtualProtect failed.");
        }
    }
    return 0;
}

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = h;
        DisableThreadLibraryCalls(h);
        CreateThread(nullptr, 0, Init, nullptr, 0, nullptr);
    }
    return TRUE;
}
