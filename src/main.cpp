// Runtime in-memory mitigation for Overwatch 1 (1.74.0.0.104319) clients
// connecting to community/private servers.
//
// Patches inbound JAM lobby message handlers in process memory only:
//   - JAM 20820 (pool 0x1A9879A4): LobbyPlayer_On20820_WardenBlob (RVA 0x778D40)
//       Drops streamed Warden WMP\0 containers before Warden_QueueInboundBlob /
//       fnAcReceiveWmpContainer (pre-RSA heap buffer overflow and pre-RSA inflate).
//   - JAM 38300 (pool 0x0DFEEFEF, skip with --no-jam38300): LobbyData_On38300
//       dispatch tail-jump (RVA 0x7AA445 -> 0x7D6F30). Drops inbound JAM 38300
//       payloads before Command 3 window-rule unpacking (OOB read / uninit copy
//       / stack-buffer crash / wildcard window-title collection).
//
// Does not modify Overwatch.exe on disk. See writeup.md for full technical details.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace {

constexpr uintptr_t kExpectedImageSize = 0x3799000;

struct PatchSpec {
    const char* name;
    const char* description;
    uintptr_t sig_rva;      // RVA where the stock byte signature begins
    size_t patch_offset;    // Offset within the signature where patched bytes are written
    const uint8_t* stock;
    size_t sig_len;
    const uint8_t* patched;
    size_t patch_len;
};

// LobbyPlayer_On20820_WardenBlob (RVA 0x778D40, pool 0x1A9879A4)
// Stock prologue:
//   48 83 EC 28        sub rsp, 28h
//   33 C0              xor eax, eax
//   49 8D 48 78        lea rcx, [r8+78h]   ; JamBlob*
//   4C 8D 44 24 40     lea r8, [rsp+40h]
//   48 89 44 24 48     mov [rsp+48h], rax
//   45 33 C9           xor r9d, r9d
//   89 ...             mov ...
// Patched prologue:
//   31 C0              xor eax, eax        ; return 0 (handled / drop silently)
//   C3                 ret
constexpr uint8_t kStockJam20820[24] = {
    0x48, 0x83, 0xEC, 0x28, 0x33, 0xC0, 0x49, 0x8D,
    0x48, 0x78, 0x4C, 0x8D, 0x44, 0x24, 0x40, 0x48,
    0x89, 0x44, 0x24, 0x48, 0x45, 0x33, 0xC9, 0x89,
};
constexpr uint8_t kPatchJam20820[3] = {
    0x31, 0xC0, 0xC3,
};

// Pool 0x0DFEEFEF dispatcher tail-jump to LobbyData_On38300 (RVA 0x7AA445 -> 0x7D6F30)
// Stock bytes at RVA 0x7AA42D..0x7AA449:
//   4C 8B C7           mov r8, rdi
//   48 8B D3           mov rdx, rbx
//   48 8B CE           mov rcx, rsi
//   48 8B 5C 24 30     mov rbx, [rsp+30h]
//   48 8B 74 24 38     mov rsi, [rsp+38h]
//   48 83 C4 20        add rsp, 20h
//   5F                 pop rdi
//   E9 E6 CA 02 00     jmp 0x7D6F30        ; LobbyData_On38300 (offset +0x18)
// Patched tail at RVA 0x7AA445:
//   31 C0              xor eax, eax        ; return 0 (handled / drop silently)
//   C3                 ret
//   90 90              nop; nop
constexpr uint8_t kStockJam38300[29] = {
    0x4C, 0x8B, 0xC7, 0x48, 0x8B, 0xD3, 0x48, 0x8B,
    0xCE, 0x48, 0x8B, 0x5C, 0x24, 0x30, 0x48, 0x8B,
    0x74, 0x24, 0x38, 0x48, 0x83, 0xC4, 0x20, 0x5F,
    0xE9, 0xE6, 0xCA, 0x02, 0x00,
};
constexpr uint8_t kPatchJam38300[5] = {
    0x31, 0xC0, 0xC3, 0x90, 0x90,
};

constexpr PatchSpec kSpecJam20820 = {
    "JAM 20820 (Warden loader)",
    "LobbyPlayer_On20820_WardenBlob",
    0x778D40, 0,
    kStockJam20820, sizeof(kStockJam20820),
    kPatchJam20820, sizeof(kPatchJam20820),
};

constexpr PatchSpec kSpecJam38300 = {
    "JAM 38300 (LobbyData Command 3)",
    "LobbyData_On38300 dispatch",
    0x7AA42D, 0x18,
    kStockJam38300, sizeof(kStockJam38300),
    kPatchJam38300, sizeof(kPatchJam38300),
};

enum class Mode { Apply, Check, Revert };

struct Options {
    Mode mode = Mode::Apply;
    DWORD pid = 0;
    bool wait_for_process = false;
    bool include_jam38300 = true;
    const wchar_t* process_name = L"Overwatch.exe";
};

enum class PatchState { Stock, Patched, Mismatch, ReadError };

struct UniqueHandle {
    HANDLE h = nullptr;
    explicit UniqueHandle(HANDLE handle = nullptr) : h(handle) {}
    ~UniqueHandle() {
        if (h && h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
        }
    }
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    bool valid() const { return h != nullptr && h != INVALID_HANDLE_VALUE; }
};

void print_usage(const char* argv0) {
    std::printf(
        "Usage: %s [options]\n"
        "\n"
        "Runtime in-memory mitigation for Overwatch 1 (1.74.0.0.104319).\n"
        "Drops inbound JAM 20820 (Warden blobs) and JAM 38300 (LobbyData)\n"
        "without modifying Overwatch.exe on disk.\n"
        "\n"
        "Options:\n"
        "  --check         Inspect patch status only (read-only)\n"
        "  --revert        Restore original bytes in memory\n"
        "  --wait          Wait for Overwatch.exe to launch and unpack\n"
        "  --pid <PID>     Target a specific process ID\n"
        "  --no-jam38300   Skip JAM 38300 (patch JAM 20820 only)\n"
        "  -h, --help      Show this help message\n",
        argv0);
}

std::vector<DWORD> find_processes_by_name(const wchar_t* exe_name) {
    std::vector<DWORD> pids;
    UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap.valid()) {
        return pids;
    }

    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snap.h, &entry)) {
        do {
            if (_wcsicmp(entry.szExeFile, exe_name) == 0) {
                pids.push_back(entry.th32ProcessID);
            }
        } while (Process32NextW(snap.h, &entry));
    }
    return pids;
}

bool get_main_module(DWORD pid, const wchar_t* expected_name, uintptr_t& base_out, size_t& size_out) {
    UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
    if (!snap.valid()) {
        return false;
    }

    MODULEENTRY32W mod{};
    mod.dwSize = sizeof(mod);
    if (!Module32FirstW(snap.h, &mod)) {
        return false;
    }

    do {
        if (!expected_name || _wcsicmp(mod.szModule, expected_name) == 0) {
            base_out = reinterpret_cast<uintptr_t>(mod.modBaseAddr);
            size_out = static_cast<size_t>(mod.modBaseSize);
            return true;
        }
    } while (Module32NextW(snap.h, &mod));
    return false;
}

PatchState inspect_patch(HANDLE proc, uintptr_t base, const PatchSpec& spec) {
    std::vector<uint8_t> observed(spec.sig_len, 0);
    SIZE_T nread = 0;
    const uintptr_t addr = base + spec.sig_rva;
    if (!ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(addr), observed.data(), spec.sig_len, &nread) ||
        nread != spec.sig_len) {
        return PatchState::ReadError;
    }

    if (std::memcmp(observed.data(), spec.stock, spec.sig_len) == 0) {
        return PatchState::Stock;
    }

    std::vector<uint8_t> expected_patched(spec.stock, spec.stock + spec.sig_len);
    std::memcpy(expected_patched.data() + spec.patch_offset, spec.patched, spec.patch_len);
    if (std::memcmp(observed.data(), expected_patched.data(), spec.sig_len) == 0) {
        return PatchState::Patched;
    }

    return PatchState::Mismatch;
}

bool write_remote_bytes(HANDLE proc, uintptr_t addr, const uint8_t* bytes, size_t len) {
    DWORD old_protect = 0;
    if (!VirtualProtectEx(proc, reinterpret_cast<LPVOID>(addr), len, PAGE_EXECUTE_READWRITE, &old_protect)) {
        std::fprintf(stderr, "[ERR] VirtualProtectEx failed at 0x%llX (Win32 %lu)\n",
                     static_cast<unsigned long long>(addr), GetLastError());
        return false;
    }

    SIZE_T nwritten = 0;
    const BOOL ok = WriteProcessMemory(proc, reinterpret_cast<LPVOID>(addr), bytes, len, &nwritten);
    const DWORD write_err = ok ? 0 : GetLastError();

    FlushInstructionCache(proc, reinterpret_cast<LPCVOID>(addr), len);

    DWORD ignored = 0;
    VirtualProtectEx(proc, reinterpret_cast<LPVOID>(addr), len, old_protect, &ignored);

    if (!ok || nwritten != len) {
        std::fprintf(stderr, "[ERR] WriteProcessMemory failed at 0x%llX (Win32 %lu)\n",
                     static_cast<unsigned long long>(addr), write_err);
        return false;
    }
    return true;
}

bool process_patch(HANDLE proc, uintptr_t base, const PatchSpec& spec, Mode mode) {
    const PatchState state = inspect_patch(proc, base, spec);
    const uintptr_t patch_rva = spec.sig_rva + spec.patch_offset;
    const uintptr_t patch_addr = base + patch_rva;

    if (state == PatchState::ReadError) {
        std::fprintf(stderr, "[ERR] %s (RVA 0x%llX): could not read process memory (Win32 %lu)\n",
                     spec.name, static_cast<unsigned long long>(patch_rva), GetLastError());
        return false;
    }

    if (state == PatchState::Mismatch) {
        std::fprintf(stderr,
                     "[ERR] %s (RVA 0x%llX): unexpected bytes at %s.\n"
                     "      Client may still be unpacking, already modified, or not build 1.74.0.0.104319.\n",
                     spec.name, static_cast<unsigned long long>(patch_rva), spec.description);
        return false;
    }

    if (mode == Mode::Check) {
        std::printf("[%s] %s (RVA 0x%llX)\n",
                    state == PatchState::Patched ? "PATCHED" : "UNPATCHED",
                    spec.name, static_cast<unsigned long long>(patch_rva));
        return true;
    }

    if (mode == Mode::Apply) {
        if (state == PatchState::Patched) {
            std::printf("[OK] %s (RVA 0x%llX): already applied\n",
                        spec.name, static_cast<unsigned long long>(patch_rva));
            return true;
        }
        if (!write_remote_bytes(proc, patch_addr, spec.patched, spec.patch_len)) {
            return false;
        }
        if (inspect_patch(proc, base, spec) != PatchState::Patched) {
            std::fprintf(stderr, "[ERR] %s: post-write verification failed\n", spec.name);
            return false;
        }
        std::printf("[OK] %s (RVA 0x%llX): applied\n",
                    spec.name, static_cast<unsigned long long>(patch_rva));
        return true;
    }

    // Mode::Revert
    if (state == PatchState::Stock) {
        std::printf("[OK] %s (RVA 0x%llX): already unpatched\n",
                    spec.name, static_cast<unsigned long long>(patch_rva));
        return true;
    }
    if (!write_remote_bytes(proc, patch_addr, spec.stock + spec.patch_offset, spec.patch_len)) {
        return false;
    }
    if (inspect_patch(proc, base, spec) != PatchState::Stock) {
        std::fprintf(stderr, "[ERR] %s: post-revert verification failed\n", spec.name);
        return false;
    }
    std::printf("[OK] %s (RVA 0x%llX): reverted\n",
                spec.name, static_cast<unsigned long long>(patch_rva));
    return true;
}

bool parse_args(int argc, char** argv, Options& opts) {
    for (int i = 1; i < argc; ++i) {
        const char* arg = argv[i];
        if (std::strcmp(arg, "-h") == 0 || std::strcmp(arg, "--help") == 0) {
            print_usage(argv[0]);
            std::exit(0);
        } else if (std::strcmp(arg, "--check") == 0) {
            opts.mode = Mode::Check;
        } else if (std::strcmp(arg, "--revert") == 0) {
            opts.mode = Mode::Revert;
        } else if (std::strcmp(arg, "--wait") == 0) {
            opts.wait_for_process = true;
        } else if (std::strcmp(arg, "--no-jam38300") == 0) {
            opts.include_jam38300 = false;
        } else if (std::strcmp(arg, "--pid") == 0) {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "[ERR] --pid requires a numeric process ID\n");
                return false;
            }
            char* end = nullptr;
            const unsigned long val = std::strtoul(argv[++i], &end, 10);
            if (!end || *end != '\0' || val == 0) {
                std::fprintf(stderr, "[ERR] invalid --pid value: %s\n", argv[i]);
                return false;
            }
            opts.pid = static_cast<DWORD>(val);
        } else {
            std::fprintf(stderr, "[ERR] unknown option: %s\n", arg);
            print_usage(argv[0]);
            return false;
        }
    }
    return true;
}

} // namespace

int main(int argc, char** argv) {
    Options opts;
    if (!parse_args(argc, argv, opts)) {
        return 1;
    }

    std::vector<const PatchSpec*> specs;
    specs.push_back(&kSpecJam20820);
    if (opts.include_jam38300) {
        specs.push_back(&kSpecJam38300);
    }

    const DWORD access = (opts.mode == Mode::Check)
        ? (PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)
        : (PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION);

    if (opts.wait_for_process) {
        std::printf("[..] Waiting for Overwatch.exe (1.74.0.0.104319) to launch...\n");
    }

    for (;;) {
        DWORD target_pid = opts.pid;
        if (target_pid == 0) {
            auto pids = find_processes_by_name(opts.process_name);
            if (pids.empty()) {
                if (opts.wait_for_process) {
                    Sleep(250);
                    continue;
                }
                std::fprintf(stderr, "[ERR] Overwatch.exe is not running (use --wait or --pid <PID>).\n");
                return 1;
            }
            if (pids.size() > 1) {
                std::fprintf(stderr, "[ERR] Multiple Overwatch.exe instances found; specify one with --pid:\n");
                for (DWORD p : pids) {
                    std::fprintf(stderr, "      PID %lu\n", p);
                }
                return 1;
            }
            target_pid = pids[0];
        }

        uintptr_t base = 0;
        size_t image_size = 0;
        const wchar_t* mod_filter = (opts.pid == 0) ? opts.process_name : nullptr;
        if (!get_main_module(target_pid, mod_filter, base, image_size)) {
            if (opts.wait_for_process) {
                Sleep(250);
                continue;
            }
            std::fprintf(stderr, "[ERR] Could not inspect PID %lu (Win32 %lu). Match the game's elevation level.\n",
                         target_pid, GetLastError());
            return 1;
        }

        UniqueHandle proc(OpenProcess(access, FALSE, target_pid));
        if (!proc.valid()) {
            std::fprintf(stderr, "[ERR] OpenProcess(PID %lu) failed (Win32 %lu). Match the game's elevation level.\n",
                         target_pid, GetLastError());
            return 1;
        }

        if (opts.wait_for_process) {
            bool ready = true;
            for (const PatchSpec* spec : specs) {
                const PatchState st = inspect_patch(proc.h, base, *spec);
                if (st != PatchState::Stock && st != PatchState::Patched) {
                    ready = false;
                    break;
                }
            }
            if (!ready) {
                Sleep(250);
                continue;
            }
        }

        std::printf("[..] Attached to Overwatch.exe (PID %lu, base 0x%llX)\n",
                    target_pid, static_cast<unsigned long long>(base));
        if (image_size != kExpectedImageSize) {
            std::fprintf(stderr,
                         "[WARN] Unexpected image size 0x%zX (expected 0x%llX); checking signatures before writing.\n",
                         image_size, static_cast<unsigned long long>(kExpectedImageSize));
        }

        bool all_ok = true;
        for (const PatchSpec* spec : specs) {
            if (!process_patch(proc.h, base, *spec, opts.mode)) {
                all_ok = false;
            }
        }
        return all_ok ? 0 : 1;
    }
}
