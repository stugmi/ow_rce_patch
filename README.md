# ow_rce_patch

Standalone Windows runtime security mitigation for **Overwatch 1 (`1.74.0.0.104319`)** clients connecting to community/private servers.

- Applies in memory only; `Overwatch.exe` on disk is never modified.
- Verifies exact unpacked byte signatures before writing; refuses to patch mismatched or unsupported builds.
- Static CRT build with no external runtime dependencies beyond `KERNEL32.dll`.

## Build

Requires [Xmake](https://xmake.io/) and a Windows C++17 toolchain (MSVC or MinGW):

```bash
xmake f -m release
xmake
```

Output: `build/windows/x64/release/ow_rce_patch.exe`.

## Usage

Run after launching `Overwatch.exe`, or start it beforehand with `--wait`:

```bash
# Apply primary mitigation to a running Overwatch.exe
ow_rce_patch.exe

# Wait for Overwatch.exe to launch and initialize, then patch
ow_rce_patch.exe --wait

# Read-only status check (does not modify memory)
ow_rce_patch.exe --check

# Restore original bytes in memory
ow_rce_patch.exe --revert

# Apply both primary and optional secondary mitigations
ow_rce_patch.exe --extra

# Target a specific PID
ow_rce_patch.exe --pid 12345
```

## Notes

- Run at the same privilege level as `Overwatch.exe`.
- Some launchers or unmodified clients enforce local runtime integrity checks; test a full lobby and match cycle with your setup.
- Technical vulnerability details are intentionally omitted from this repository.
