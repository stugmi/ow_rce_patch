# Breaking a Signed Anti-Cheat Before the Signature Check Runs
**Pre-RSA Heap Buffer Overflow in Overwatch's Warden Loader (`JAM 20820`) and Unauthenticated Lobby Transport**

Runtime in-memory mitigation for **Overwatch 1 (`1.74.0.0.104319`)** clients connecting to community/private servers, available as both a C++ binary (`src/main.cpp`) and a standalone Python script (`ow_rce_patch.py`).

- **CVE:** [CVE-2027-26796](https://www.cve.org/CVERecord?id=CVE-2027-26796)
- Applies in memory only; `Overwatch.exe` on disk is never modified.
- Full technical write-up of the underlying Warden (`JAM 20820`) pre-RSA heap overflow, unauthenticated PANAMA lobby transport, and companion `JAM 38300` bugs: [writeup.md](writeup.md).

## What the patch does

These packets are tied to Blizzard's Warden anti-cheat, which needs to be signed by Blizzard in the first place. Since private servers don't have the signing keys and have no reason to request or retrieve this data anyway, we can safely strip them out in memory without breaking anything.

Both handlers are disabled in memory by default so inbound packets are dropped immediately before any parsing runs (pass `--no-jam38300` to patch `JAM 20820` only):

| Message | What it is | Risk on untrusted servers |
|---|---|---|
| **`JAM 20820`** | **Warden anti-cheat payload loader.** Streams signed Warden modules from the lobby server into the client's container reassembler and zlib decompressor. | **Critical (heap overflow / potential RCE):** parses, allocates, and decompresses untrusted payloads *before* RSA-2048 signature verification runs, with a 32-bit integer wrap leading to a large heap buffer overflow. |
| **`JAM 38300`** | **Lobby anti-cheat window scanner.** Receives server-pushed rules and enumerates open top-level desktop windows (`EnumWindows`) to report matches back to the server. | **Privacy + memory safety / crash:** wildcard rules can collect raw desktop window titles and class names from the player's PC; Command 3 also has an out-of-bounds read, uninitialized stack copy, and unchecked lengths that crash the client remotely. |

See [writeup.md](writeup.md) and `src/main.cpp` for the exact RVAs, handler names, and patch bytes.

## What the vulnerability was

Warden stage-1 containers (`WMP\0`) are signed with RSA-2048, so the client is supposed to reject anything not signed by Blizzard. The problem is that the signature check runs at the very end of the pipeline:

```text
JAM 20820 -> WMP reassembler (heap overflow) -> zlib inflate -> RSA-2048 check
```

- **Pre-RSA heap buffer overflow:** An untrusted 32-bit `CompressedSize` wraps `TotalSize = CompressedSize + 0x12C` down to `0`, and a missing lower-bound check lets `memmove` copy up to ~64 KiB of attacker-controlled data past the heap buffer right before a virtual `Free` call, giving way more room than needed to corrupt adjacent heap objects and build a full exploit chain.
- **Pre-RSA inflate & unauthenticated lobby TCP:** The client also allocates an untrusted 32-bit `UncompressedSize` and runs zlib inflate before checking RSA-2048, all over an unauthenticated PANAMA XOR lobby stream (no MAC or AEAD), so either a rogue server or an on-path attacker can trigger it without Blizzard's keys.

Verified on **Overwatch 1 (`1.74`)** and **Overwatch 2 (`2.26.0`)**.  
Read **[writeup.md](writeup.md)** for the full technical breakdown, RVAs, restored C++, and fixes.

## Download or Build

Prebuilt `ow_rce_patch.exe` binaries are attached to [GitHub Releases](https://github.com/stugmi/ow_rce_patch/releases) 

If you dont want to trust random .exe from the internet just build it yourself using `src/main.cpp` or inspect and run `ow_rce_patch.py` using any modern python3 installs.

### Building the C++ Version

`src/main.cpp` is a single self-contained C++17 just compile it directly with any modern c++ compilers, or use [Xmake](https://xmake.io/) (best C++ build system)

```bash
# MSVC (x64 Native Tools Command Prompt)
cl /std:c++17 /O2 /MT /EHsc /W4 src\main.cpp /Fe:ow_rce_patch.exe

# MinGW-w64 (g++)
g++ -std=c++17 -O2 -Wall -Wextra -static src/main.cpp -o ow_rce_patch.exe

# Xmake (output: build/windows/x64/release/ow_rce_patch.exe)
xmake f -m release && xmake
```

## Usage

Both the C++ executable and `ow_rce_patch.py` (64-bit Python 3 on Windows, standard library only) accept the same options:

```bash
# Patch a running Overwatch.exe (JAM 20820 + JAM 38300)
ow_rce_patch.exe
python ow_rce_patch.py

# Wait for Overwatch.exe to launch and unpack, then patch
ow_rce_patch.exe --wait
python ow_rce_patch.py --wait

# Patch JAM 20820 only (skip JAM 38300)
ow_rce_patch.exe --no-jam38300
python ow_rce_patch.py --no-jam38300

# Read-only status check (does not modify memory)
ow_rce_patch.exe --check
python ow_rce_patch.py --check

# Restore original bytes in memory
ow_rce_patch.exe --revert
python ow_rce_patch.py --revert

# Target a specific PID
ow_rce_patch.exe --pid 12345
python ow_rce_patch.py --pid 12345
```

## Notes

- Because `Overwatch.exe` unpacks in memory at startup, `--wait` polls until the target bytes appear before patching.
- Some launchers or unmodified clients enforce local runtime integrity checks; test a full lobby and match cycle with your setup.
