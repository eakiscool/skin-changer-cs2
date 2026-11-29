// knife_swap.cpp - CS2 demo knife changer (offline / -insecure only). BUILD v5.
//
// Part 1 (menu): hooks the by-name model lookup and swaps knife paths. Works in the main menu.
// Part 2 (demo): tracks knife entities via CGameEntitySystem OnAdd/OnRemove and, on every
//                FrameStageNotify, rewrites their item definition / subclass, reloads the
//                model, and (optionally) rebinds the animgraph. Every signature and offset
//                comes from knife_swap.ini so you can fix them without rebuilding.
// Single file, no dependencies. Build with build.bat or the GitHub workflow.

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
static std::string g_match = "weapons/models/knife/|weapon_knife";
static std::string g_module = "client.dll";
static FILE* g_log = nullptr;
static bool g_logAll = false;

static const char* kSig =
    "40 53 48 83 EC 20 48 8B D9 4C 8B C2 48 8B 0D ? ? ? ? 48 8D 54 24 40 "
    "48 8B 01 FF 50 60 48 8B 54 24 40 48 8B CB E8 ? ? ? ? 48 83 C4 20 5B C3";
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

static LPTOP_LEVEL_EXCEPTION_FILTER g_prevFilter = nullptr;

static LONG WINAPI CrashLogger(PEXCEPTION_POINTERS ep)
{
    void* addr = ep->ExceptionRecord->ExceptionAddress;
    HMODULE m = nullptr;
    char name[MAX_PATH] = "?";
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)addr, &m) && m)
        GetModuleFileNameA(m, name, MAX_PATH);
    const char* base = strrchr(name, '\\');
    Log("CRASH: code=0x%08lX at %p (%s+0x%llX) access-info=%llu/%p",
        ep->ExceptionRecord->ExceptionCode, addr, base ? base + 1 : name,
        (unsigned long long)((uint8_t*)addr - (uint8_t*)m),
        ep->ExceptionRecord->NumberParameters > 0 ? (unsigned long long)ep->ExceptionRecord->ExceptionInformation[0] : 0ULL,
        ep->ExceptionRecord->NumberParameters > 1 ? (void*)ep->ExceptionRecord->ExceptionInformation[1] : nullptr);
    return g_prevFilter ? g_prevFilter(ep) : EXCEPTION_CONTINUE_SEARCH;
}

static std::string ReadIni(const std::string& ini, const char* key, const char* def)
{
    char buf[1024]{};
    GetPrivateProfileStringA("knife_swap", key, def, buf, sizeof(buf), ini.c_str());
    return buf;
}

static size_t ReadIniNum(const std::string& ini, const char* key)
{
    return (size_t)strtoull(ReadIni(ini, key, "0").c_str(), nullptr, 0);   // 0x.. or decimal
}

// ---- pattern scanning ---------------------------------------------------------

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

static bool MatchAt(const uint8_t* p, const std::vector<int>& pat)
{
    for (size_t k = 0; k < pat.size(); k++)
        if (pat[k] != -1 && p[k] != (uint8_t)pat[k]) return false;
    return true;
}

static uint8_t* FindPattern(HMODULE mod, const std::string& sig)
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
        for (size_t i = 0; i <= size - p.size(); i++)
            if (MatchAt(start + i, p)) return start + i;
    }
    return nullptr;
}

// ---- inline hook #1: 12-byte "mov rax,imm64; jmp rax" (menu SetModel wrapper) ------

static bool InstallHook12(uint8_t* target, void* hook, void** original)
{
    if (memcmp(target, kPrologue, sizeof(kPrologue)) != 0) {
        Log("function prologue doesn't match what I expected; not hooking.");
        return false;
    }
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

// ---- inline hook #2: 6-byte "jmp [rip+disp32]" via a nearby stub; steals 10 bytes ----
// The caller must verify the first 10 bytes are whole, position-independent instructions.

static uint8_t* AllocNear(uint8_t* target)
{
    SYSTEM_INFO si; GetSystemInfo(&si);
    uintptr_t gran = si.dwAllocationGranularity;
    uintptr_t t = (uintptr_t)target & ~(gran - 1);
    const uintptr_t range = 0x70000000;
    uintptr_t lo = (t > range) ? t - range : 0x10000;
    for (uintptr_t a = t; a > lo; a -= gran) {
        void* p = VirtualAlloc((void*)a, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (p) return (uint8_t*)p;
    }
    for (uintptr_t a = t + gran; a < t + range; a += gran) {
        void* p = VirtualAlloc((void*)a, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (p) return (uint8_t*)p;
    }
    return nullptr;
}

static bool InstallHook10(uint8_t* target, const char* expect10, void* hook, void** original)
{
    if (!MatchAt(target, ParsePattern(expect10))) { Log("hook10: prologue mismatch, skipped."); return false; }
    uint8_t* P = AllocNear(target);
    if (!P) { Log("hook10: no memory near target."); return false; }
    *(uint64_t*)P = (uint64_t)hook;                 // slot read by the patched jmp
    uint8_t* tr = P + 16;                           // trampoline
    memcpy(tr, target, 10);
    tr[10] = 0xFF; tr[11] = 0x25; *(int32_t*)(tr + 12) = 0; *(uint64_t*)(tr + 16) = (uint64_t)(target + 10);
    DWORD old;
    if (!VirtualProtect(target, 10, PAGE_EXECUTE_READWRITE, &old)) return false;
    target[0] = 0xFF; target[1] = 0x25; *(int32_t*)(target + 2) = (int32_t)(P - (target + 6));
    memset(target + 6, 0x90, 4);
    VirtualProtect(target, 10, old, &old);
    FlushInstructionCache(GetCurrentProcess(), target, 10);
    *original = tr;
    return true;
}

// ---- Part 1: menu hooks ----------------------------------------------------------

static bool Matches(const char* s)
{
    size_t len = strlen(s);
    if (len < 5 || strcmp(s + len - 5, ".vmdl") != 0) return false;   // models only, never animgraphs/materials/etc.
    size_t i = 0;
    while (i <= g_match.size()) {
        size_t j = g_match.find('|', i);
        if (j == std::string::npos) j = g_match.size();
        if (j > i && strstr(s, g_match.substr(i, j - i).c_str())) return true;
        i = j + 1;
    }
    return false;
}

using SetModel_t = void(__fastcall*)(void* self, const char* model);
static SetModel_t oSetModel = nullptr;
static volatile LONG g_logged = 0, g_all = 0;

static void __fastcall hkSetModel(void* self, const char* model)
{
    if (g_logAll && InterlockedIncrement(&g_all) <= 400)
        Log("SetModel(%p, %s)", self, (model && !IsBadReadPtr(model, 1)) ? model : "(not a string)");
    if (model && !g_target.empty() && Matches(model) && g_target != model) {
        if (InterlockedIncrement(&g_logged) <= 20) Log("swap: %s -> %s", model, g_target.c_str());
        oSetModel(self, g_target.c_str());
        return;
    }
    oSetModel(self, model);
}

using ResLookup_t = void*(__fastcall*)(void*, void*, const char*, void*, void*, void*, void*, void*);
static ResLookup_t oRes = nullptr;
static volatile LONG g_resAll = 0, g_resSwap = 0, g_resKnife = 0;

static void* __fastcall hkRes(void* self, void* out, const char* name,
                              void* a4, void* a5, void* a6, void* a7, void* a8)
{
    if (name && !IsBadReadPtr(name, 1)) {
        if (g_logAll &&
            (strstr(name, "weapons/") || strstr(name, "knife") || strstr(name, "agents/") || strstr(name, "arms")) &&
            InterlockedIncrement(&g_resAll) <= 500)
            Log("res(%s)", name);
        if (!g_target.empty() && Matches(name) && g_target != name) {
            if (InterlockedIncrement(&g_resSwap) <= 20) Log("res swap: %s -> %s", name, g_target.c_str());
            return oRes(self, out, g_target.c_str(), a4, a5, a6, a7, a8);
        }
        if (g_logAll && strstr(name, "knife") && InterlockedIncrement(&g_resKnife) <= 20)
            Log("res knife-ish (not swapped): %s", name);
    }
    return oRes(self, out, name, a4, a5, a6, a7, a8);
}

// ---- Part 2: demo knife changer ---------------------------------------------------

static CRITICAL_SECTION g_cs;
static std::vector<void*> g_knives;            // knife weapon entities currently alive
static bool g_changerOn = false;
static int g_stage = -1;                       // -1 = act on every FrameStageNotify
static uint32_t g_wantDef = 0, g_wantSub = 0;
static size_t g_offAttrMgr = 0, g_offItem = 0, g_offDef = 0, g_offQuality = 0, g_offSub = 0;
static size_t g_offBody = 0, g_offAnimCtrl = 0, g_offAlgo = 0x18;   // body component ptr on entity; controller inside body; m_nAnimationAlgorithm in controller
static int g_animSlot = 15;
static bool g_rebind = false;
static int g_rebindDelay = 8;                   // FrameStageNotify calls to wait after SetModel before rebinding
static volatile LONG g_rebinds = 0;
struct Pending { void* w; LONG due; int tries; int lastAlgo; };
static std::vector<Pending> g_pending;
static std::vector<void*> g_modelDone;          // knives whose model we already swapped (no repeat swaps)
static bool g_rebindForce = false;              // rebind even when the algorithm isn't 2 (experimental)
static volatile LONG g_modelCalls = 0, g_seenStages = 0, g_heartbeats = 0, g_stale = 0;
static bool g_pathArgIsItem = true;
static volatile LONG g_applied = 0, g_exc = 0, g_tick = 0, g_reapplied = 0;
static uint32_t g_reapply = 0;                  // 0 = never re-assert
static bool g_setModel = false;                 // model swap is OFF unless set_model=1                 // re-assert the model every N FrameStageNotify calls

using ChangeModel_t = void*(__fastcall*)(void* weapon, const char* path);
using GetModelPath_t = const char*(__fastcall*)(void* arg);
static ChangeModel_t fnChangeModel = nullptr;
static GetModelPath_t fnGetModelPath = nullptr;

using EntEvent_t = void*(__fastcall*)(void*, void*, uint32_t, void*, void*, void*, void*, void*);
static EntEvent_t oOnAdd = nullptr, oOnRemove = nullptr;
using FSN_t = int64_t(__fastcall*)(int64_t, int);
static FSN_t oFSN = nullptr;

static uint32_t Murmur2(const void* key, int len, uint32_t seed)
{
    const uint32_t m = 0x5bd1e995; const int r = 24;
    uint32_t h = seed ^ (uint32_t)len;
    const uint8_t* d = (const uint8_t*)key;
    while (len >= 4) {
        uint32_t k = *(const uint32_t*)d;
        k *= m; k ^= k >> r; k *= m;
        h *= m; h ^= k;
        d += 4; len -= 4;
    }
    switch (len) {
        case 3: h ^= (uint32_t)d[2] << 16;
        case 2: h ^= (uint32_t)d[1] << 8;
        case 1: h ^= d[0]; h *= m;
    }
    h ^= h >> 13; h *= m; h ^= h >> 15;
    return h;
}

static bool IsKnife(void* ent)
{
    if (!ent || IsBadReadPtr(ent, 0x20)) return false;
    uint8_t* identity = *(uint8_t**)((uint8_t*)ent + 0x10);          // CEntityInstance::m_pEntity
    if (!identity || IsBadReadPtr(identity, 0x28)) return false;
    const char* cls = *(const char**)(identity + 0x20);              // CEntityIdentity::m_designerName
    if (!cls || IsBadReadPtr(cls, 16)) return false;
    return strstr(cls, "weapon_knife") != nullptr;
}

static void* __fastcall hkOnAdd(void* sys, void* ent, uint32_t handle,
                                void* a4, void* a5, void* a6, void* a7, void* a8)
{
    void* r = oOnAdd(sys, ent, handle, a4, a5, a6, a7, a8);
    if (IsKnife(ent)) {
        EnterCriticalSection(&g_cs);
        g_knives.push_back(ent);
        LeaveCriticalSection(&g_cs);
        Log("knife entity added: %p (index %u)", ent, handle & 0x7FFF);
    }
    return r;
}

static void* __fastcall hkOnRemove(void* sys, void* ent, uint32_t handle,
                                   void* a4, void* a5, void* a6, void* a7, void* a8)
{
    EnterCriticalSection(&g_cs);
    for (size_t i = 0; i < g_knives.size(); i++)
        if (g_knives[i] == ent) { g_knives.erase(g_knives.begin() + i); break; }
    for (size_t i = 0; i < g_pending.size(); i++)
        if (g_pending[i].w == ent) { g_pending.erase(g_pending.begin() + i); break; }
    for (size_t i = 0; i < g_modelDone.size(); i++)
        if (g_modelDone[i] == ent) { g_modelDone.erase(g_modelDone.begin() + i); break; }
    LeaveCriticalSection(&g_cs);
    return oOnRemove(sys, ent, handle, a4, a5, a6, a7, a8);
}

static const char* PickPath(uint8_t* w, uint8_t* item)
{
    // Prefer the known-good path from the ini (the menu swap proves it loads).
    if (g_target.find(".vmdl") != std::string::npos) return g_target.c_str();
    if (fnGetModelPath) {
        for (int pass = 0; pass < 2; pass++) {
            void* arg = ((pass == 0) == g_pathArgIsItem) ? (void*)item : (void*)w;
            const char* p = fnGetModelPath(arg);
            if (p && !IsBadReadPtr(p, 8) && strstr(p, ".vmdl")) return p;
        }
    }
    return nullptr;
}

static void SetKnifeModel(void* w, const char* path)
{
    // oSetModel is the trampoline to the wrapper we proved takes (entity, const char*).
    if (oSetModel) oSetModel(w, path);
    else if (fnChangeModel) fnChangeModel(w, path);
}

static void ForgetKnife(void* e)
{
    for (size_t i = 0; i < g_pending.size(); i++)
        if (g_pending[i].w == e) { g_pending.erase(g_pending.begin() + i); break; }
    for (size_t i = 0; i < g_modelDone.size(); i++)
        if (g_modelDone[i] == e) { g_modelDone.erase(g_modelDone.begin() + i); break; }
}

static bool IsDone(void* w)
{
    for (size_t i = 0; i < g_modelDone.size(); i++) if (g_modelDone[i] == w) return true;
    return false;
}

static void ApplyKnife(uint8_t* w)
{
    uint8_t* item = w + g_offAttrMgr + g_offItem;
    uint16_t* pDef = (uint16_t*)(item + g_offDef);
    bool converted = (*pDef == (uint16_t)g_wantDef);
    LONG n = 0;

    if (!converted) {
        n = InterlockedIncrement(&g_applied);
        if (n <= 10) Log("apply: knife %p def %u -> %u", w, (unsigned)*pDef, g_wantDef);
        *pDef = (uint16_t)g_wantDef;
        *(int32_t*)(item + g_offQuality) = 3;                          // star quality
        if (g_offSub) *(uint32_t*)(w + g_offSub) = g_wantSub;
    }

    // Swap the model once per knife (not every time the game rewrites the definition).
    bool modelSet = false;
    if (g_setModel && ((!converted && !IsDone(w)) || (g_reapply && ((uint32_t)g_tick % g_reapply) == 0))) {
        const char* path = PickPath(w, item);
        if (path) {
            LONG k = InterlockedIncrement(&g_modelCalls);
            if (k <= 12) Log("model: %p -> '%s'", w, path);
            SetKnifeModel(w, path);
            if (k <= 12) Log("model: SetModel returned OK");
            if (!IsDone(w)) g_modelDone.push_back(w);
            modelSet = true;
        } else if (!converted && n <= 10) {
            Log("model: no usable path (set target_model in the ini).");
        }
    }

    if (modelSet && g_rebind) {                                     // rebind the animgraph once the model has had time to load
        bool queued = false;
        for (size_t i = 0; i < g_pending.size(); i++) if (g_pending[i].w == w) queued = true;
        if (!queued) g_pending.push_back({w, g_tick + g_rebindDelay, 0, -1});
    }
}

// Returns true when finished (rebound or gave up), false to try again a couple of frames later.
static bool RebindAnim(uint8_t* w, Pending& pd)
{
    uint8_t* body = *(uint8_t**)(w + g_offBody);                    // C_BaseEntity::m_CBodyComponent
    if (!body || IsBadReadPtr(body, g_offAnimCtrl + 0x40)) { Log("anim rebind: bad body component %p", body); return true; }
    uint8_t* ctrl = body + g_offAnimCtrl;                           // CBodyComponentBaseAnimGraph::m_animationController
    void** vt = *(void***)ctrl;
    if (!vt || IsBadReadPtr(vt, (size_t)(g_animSlot + 1) * 8)) { Log("anim rebind: bad vtable %p", (void*)vt); return true; }
    int algo = *(int*)(ctrl + g_offAlgo);                           // m_nAnimationAlgorithm
    if (algo != pd.lastAlgo) {
        if (InterlockedIncrement(&g_rebinds) <= 30) Log("anim: knife %p algorithm is %d (try %d)", w, algo, pd.tries);
        pd.lastAlgo = algo;
    }
    if (algo != 2 && !g_rebindForce) return false;
    Log("anim rebind: knife %p controller %p calling slot %d", w, ctrl, g_animSlot);
    ((void(__fastcall*)(void*, int))vt[g_animSlot])(ctrl, 2);
    Log("anim rebind: call returned OK");
    return true;
}

static bool RebindGuarded(uint8_t* w, Pending& pd)
{
    bool done = true;
#ifdef _MSC_VER
    __try { done = RebindAnim(w, pd); }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        if (InterlockedIncrement(&g_exc) <= 5) Log("exception during anim rebind of %p", w);
        if (g_exc > 5) g_changerOn = false;
        done = true;
    }
#else
    done = RebindAnim(w, pd);
#endif
    return done;
}

static void ApplyGuarded(uint8_t* w)
{
#ifdef _MSC_VER
    __try { ApplyKnife(w); }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        if (InterlockedIncrement(&g_exc) <= 5) Log("exception while changing knife %p", w);
        if (g_exc > 5) g_changerOn = false;
    }
#else
    ApplyKnife(w);
#endif
}

static int64_t __fastcall hkFSN(int64_t a1, int stage)
{
    int64_t r = oFSN(a1, stage);

    if (stage >= -1 && stage < 30) {                                // note which stages the game really uses
        LONG bit = 1L << (stage + 1);
        if (!(g_seenStages & bit)) { InterlockedOr(&g_seenStages, bit); Log("FrameStageNotify: saw stage %d", stage); }
    }

    if (g_changerOn && (g_stage < 0 || stage == g_stage)) {
        LONG t = InterlockedIncrement(&g_tick);
        EnterCriticalSection(&g_cs);
        if ((t % 600) == 0 && InterlockedIncrement(&g_heartbeats) <= 40)
            Log("alive: tick=%ld knives=%u definitions-changed=%ld", t, (unsigned)g_knives.size(), g_applied);

        for (size_t i = 0; i < g_knives.size(); ) {
            if (!IsKnife(g_knives[i])) {                            // freed or reused memory: stop touching it
                void* dead = g_knives[i];
                g_knives.erase(g_knives.begin() + i);
                ForgetKnife(dead);
                if (InterlockedIncrement(&g_stale) <= 10) Log("dropped stale knife entity %p", dead);
                continue;
            }
            ApplyGuarded((uint8_t*)g_knives[i]);
            i++;
        }

        for (size_t i = 0; i < g_pending.size(); ) {
            Pending& pd = g_pending[i];
            if (g_tick < pd.due) { i++; continue; }
            void* w = pd.w;
            bool alive = false;
            for (size_t k = 0; k < g_knives.size(); k++) if (g_knives[k] == w) { alive = true; break; }
            bool done = !alive;
            if (alive) {
                done = RebindGuarded((uint8_t*)w, pd);
                if (!done && ++pd.tries > 300) {
                    Log("anim rebind: gave up on %p (algorithm stayed %d)", w, pd.lastAlgo);
                    done = true;
                }
            }
            if (done) g_pending.erase(g_pending.begin() + i);
            else { pd.due = g_tick + 2; i++; }
        }
        LeaveCriticalSection(&g_cs);
    }
    return r;
}

static void SetupKnifeChanger(HMODULE mod, const std::string& ini)
{
    if (!atoi(ReadIni(ini, "knife_changer", "0").c_str())) { Log("knife_changer=0, skipped."); return; }

    g_wantDef = (uint32_t)ReadIniNum(ini, "knife_defindex");
    g_offAttrMgr = ReadIniNum(ini, "off_attrmgr");
    g_offItem = ReadIniNum(ini, "off_item");
    g_offDef = ReadIniNum(ini, "off_defindex");
    g_offQuality = ReadIniNum(ini, "off_quality");
    g_offSub = ReadIniNum(ini, "off_subclass");
    g_offBody = ReadIniNum(ini, "off_bodycomp");
    g_offAnimCtrl = ReadIniNum(ini, "off_animctrl");
    { size_t a = ReadIniNum(ini, "off_animalgo"); if (a) g_offAlgo = a; }
    g_rebind = atoi(ReadIni(ini, "animgraph_rebind", "0").c_str()) != 0 && g_offBody && g_offAnimCtrl;
    g_rebindForce = atoi(ReadIni(ini, "rebind_force", "0").c_str()) != 0;
    { int d = atoi(ReadIni(ini, "rebind_delay", "8").c_str()); g_rebindDelay = d > 0 ? d : 1; }
    g_animSlot = atoi(ReadIni(ini, "animgraph_slot", "15").c_str());
    g_stage = atoi(ReadIni(ini, "fsn_stage", "-1").c_str());
    { int r = atoi(ReadIni(ini, "reapply_every", "0").c_str()); g_reapply = r > 0 ? (uint32_t)r : 0; }
    g_setModel = atoi(ReadIni(ini, "set_model", "0").c_str()) != 0;
    Log("set_model=%d reapply_every=%u anim_rebind=%d", (int)g_setModel, g_reapply, (int)g_rebind);
    g_pathArgIsItem = ReadIni(ini, "modelpath_arg", "item") != "weapon";

    std::string missing;
    if (!g_wantDef) missing += " knife_defindex";
    if (!g_offAttrMgr) missing += " off_attrmgr";
    if (!g_offItem) missing += " off_item";
    if (!g_offDef) missing += " off_defindex";
    if (!g_offQuality) missing += " off_quality";
    if (!missing.empty()) { Log("knife changer disabled, set these in the ini:%s", missing.c_str()); return; }

    std::string num = std::to_string(g_wantDef);                    // lowercase decimal string
    g_wantSub = Murmur2(num.data(), (int)num.size(), 0x31415926u);
    Log("knife changer: def=%u subclass=0x%08X%s", g_wantDef, g_wantSub,
        g_offSub ? "" : " (off_subclass not set: subclass will NOT be written)");

    auto find = [&](const char* key, const char* def, const char* what) -> uint8_t* {
        std::string sig = ReadIni(ini, key, def);
        uint8_t* p = FindPattern(mod, sig);
        if (p) Log("%s at %s+0x%llX", what, g_module.c_str(), (unsigned long long)(p - (uint8_t*)mod));
        else   Log("%s: signature not found", what);
        return p;
    };
    uint8_t* fsn = find("sig_fsn", "48 89 5C 24 ? 48 89 6C 24 ? 57 48 83 EC ? 48 8B F9 33 ED", "FrameStageNotify");
    uint8_t* add = find("sig_onadd",
        "48 89 74 24 ? 57 48 83 EC ? 41 B9 ? ? ? ? 41 8B C0 41 23 C1 48 8B F2 41 83 F8 ? 48 8B F9 44 0F 45 C8 41 81 F9 ? ? ? ? 73 ? FF 81",
        "OnAddEntity");
    uint8_t* rem = find("sig_onremove",
        "48 89 74 24 ? 57 48 83 EC ? 41 B9 ? ? ? ? 41 8B C0 41 23 C1 48 8B F2 41 83 F8 ? 48 8B F9 44 0F 45 C8 41 81 F9 ? ? ? ? 73 ? FF 89",
        "OnRemoveEntity");
    fnChangeModel = (ChangeModel_t)find("sig_changemodel",
        "40 53 48 83 EC ? 48 8B D9 4C 8B C2 48 8B 0D ? ? ? ? 48 8D 54 24", "ChangeModel");
    fnGetModelPath = (GetModelPath_t)find("sig_getmodelpath",
        "48 89 5C 24 10 56 48 83 EC 20 48 8B 1D", "GetModelPath");
    if (!fsn || !add || !rem) { Log("need FrameStageNotify/OnAdd/OnRemove; knife changer off."); return; }

    // Hook remove first so nothing we hold can outlive an entity.
    const char* sigA = "48 89 74 24 ? 57 48 83 EC ?";                // OnAdd/OnRemove: first 10 bytes
    const char* sigF = "48 89 5C 24 ? 48 89 6C 24 ?";               // FrameStageNotify: first 10 bytes
    if (!InstallHook10(rem, sigA, (void*)hkOnRemove, (void**)&oOnRemove)) { Log("OnRemove hook failed."); return; }
    if (!InstallHook10(add, sigA, (void*)hkOnAdd, (void**)&oOnAdd)) { Log("OnAdd hook failed (OnRemove stays hooked, harmless)."); return; }
    if (!InstallHook10(fsn, sigF, (void*)hkFSN, (void**)&oFSN)) { Log("FrameStageNotify hook failed."); return; }
    g_changerOn = true;
    Log("knife changer ready. Load the demo AFTER this line (entities created before it aren't tracked).");
}

// ---- setup thread -----------------------------------------------------------------

static DWORD WINAPI Init(LPVOID)
{
    InitializeCriticalSection(&g_cs);
    std::string dir = DllDir();
    g_log = fopen((dir + "knife_swap.log").c_str(), "w");
    g_prevFilter = SetUnhandledExceptionFilter(CrashLogger);
    Log("knife_swap loaded. BUILD v11 (models-only redirect, stale check).");

    std::string ini = dir + "knife_swap.ini";
    g_target = ReadIni(ini, "target_model", "");
    g_match = ReadIni(ini, "match_substring", "weapons/models/knife/|weapon_knife");
    g_module = ReadIni(ini, "module", "client.dll");
    g_logAll = atoi(ReadIni(ini, "log_all", "0").c_str()) != 0;

    HMODULE mod = nullptr;
    for (int i = 0; i < 1200 && !mod; i++) {
        mod = GetModuleHandleA(g_module.c_str());
        if (!mod) Sleep(100);
    }
    if (!mod) { Log("%s never loaded.", g_module.c_str()); return 0; }
    Sleep(2000);

    if (!g_target.empty()) {
        uint8_t* fn = FindPattern(mod, kSig);
        if (!fn) {
            Log("menu hook: signature not found in %s.", g_module.c_str());
        } else if (InstallHook12(fn, (void*)hkSetModel, (void**)&oSetModel)) {
            Log("menu hook: SetModel wrapper hooked at +0x%llX", (unsigned long long)(fn - (uint8_t*)mod));
            if (atoi(ReadIni(ini, "resource_hook", "1").c_str()) && fn[27] == 0xFF && fn[28] == 0x50) {
                int slot = fn[29] / 8;
                void** ifacePtr = (void**)(fn + 19 + *(int32_t*)(fn + 15));
                void* iface = nullptr;
                for (int i = 0; i < 600 && !iface; i++) {
                    if (!IsBadReadPtr(ifacePtr, 8)) iface = *ifacePtr;
                    if (!iface) Sleep(100);
                }
                void** vtbl = iface ? *(void***)iface : nullptr;
                if (vtbl && !IsBadReadPtr(vtbl, (size_t)(slot + 1) * 8)) {
                    void** entry = &vtbl[slot];
                    DWORD old;
                    if (VirtualProtect(entry, 8, PAGE_READWRITE, &old)) {
                        oRes = (ResLookup_t)*entry;
                        *entry = (void*)hkRes;
                        VirtualProtect(entry, 8, old, &old);
                        Log("menu hook: resource lookup hooked (slot %d).", slot);
                    }
                }
            }
        }
    }

    SetupKnifeChanger(mod, ini);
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
