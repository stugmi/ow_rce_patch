#!/usr/bin/env python3
"""Patches JAM 20820 and JAM 38300 handlers in memory for Overwatch 1.74.0.0.104319.

  - JAM 20820: LobbyPlayer_On20820_WardenBlob (0x778D40)
  - JAM 38300: LobbyData_On38300 dispatch jump (0x7AA445 -> 0x7D6F30)
"""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
from dataclasses import dataclass
from enum import Enum
import sys
import time

if sys.platform != "win32":
    sys.exit("[ERR] Windows only.")

if ctypes.sizeof(ctypes.c_void_p) != 8:
    sys.exit("[ERR] Needs 64-bit Python.")


EXPECTED_IMAGE_SIZE = 0x3799000
PROCESS_NAME = "Overwatch.exe"

TH32CS_SNAPPROCESS = 0x00000002
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010

PROCESS_VM_OPERATION = 0x0008
PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
PROCESS_QUERY_INFORMATION = 0x0400

PAGE_EXECUTE_READWRITE = 0x40
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
MAX_PATH = 260
MAX_MODULE_NAME32 = 255


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * MAX_PATH),
    ]


class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("th32ModuleID", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("GlblcntUsage", wintypes.DWORD),
        ("ProccntUsage", wintypes.DWORD),
        ("modBaseAddr", ctypes.c_void_p),
        ("modBaseSize", wintypes.DWORD),
        ("hModule", wintypes.HMODULE),
        ("szModule", wintypes.WCHAR * (MAX_MODULE_NAME32 + 1)),
        ("szExePath", wintypes.WCHAR * MAX_PATH),
    ]


kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE

kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32FirstW.restype = wintypes.BOOL

kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32NextW.restype = wintypes.BOOL

kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
kernel32.Module32FirstW.restype = wintypes.BOOL

kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
kernel32.Module32NextW.restype = wintypes.BOOL

kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE

kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL

kernel32.ReadProcessMemory.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
kernel32.ReadProcessMemory.restype = wintypes.BOOL

kernel32.WriteProcessMemory.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
kernel32.WriteProcessMemory.restype = wintypes.BOOL

kernel32.VirtualProtectEx.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.c_size_t,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
kernel32.VirtualProtectEx.restype = wintypes.BOOL

kernel32.FlushInstructionCache.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.c_size_t,
]
kernel32.FlushInstructionCache.restype = wintypes.BOOL


@dataclass(frozen=True)
class PatchSpec:
    name: str
    description: str
    sig_rva: int
    patch_offset: int
    stock: bytes
    patched: bytes

    @property
    def patch_rva(self) -> int:
        return self.sig_rva + self.patch_offset

    @property
    def expected_patched(self) -> bytes:
        end = self.patch_offset + len(self.patched)
        return self.stock[: self.patch_offset] + self.patched + self.stock[end:]

    @property
    def stock_slice(self) -> bytes:
        end = self.patch_offset + len(self.patched)
        return self.stock[self.patch_offset : end]


# LobbyPlayer_On20820_WardenBlob (0x778D40) -> xor eax, eax; ret
SPEC_JAM_20820 = PatchSpec(
    name="JAM 20820 (Warden loader)",
    description="LobbyPlayer_On20820_WardenBlob",
    sig_rva=0x778D40,
    patch_offset=0,
    stock=bytes([
        0x48, 0x83, 0xEC, 0x28, 0x33, 0xC0, 0x49, 0x8D,
        0x48, 0x78, 0x4C, 0x8D, 0x44, 0x24, 0x40, 0x48,
        0x89, 0x44, 0x24, 0x48, 0x45, 0x33, 0xC9, 0x89,
    ]),
    patched=bytes([0x31, 0xC0, 0xC3]),
)

# LobbyData_On38300 dispatch jump (0x7AA445 -> 0x7D6F30) -> xor eax, eax; ret; nop; nop
SPEC_JAM_38300 = PatchSpec(
    name="JAM 38300 (LobbyData Command 3)",
    description="LobbyData_On38300 dispatch",
    sig_rva=0x7AA42D,
    patch_offset=0x18,
    stock=bytes([
        0x4C, 0x8B, 0xC7, 0x48, 0x8B, 0xD3, 0x48, 0x8B,
        0xCE, 0x48, 0x8B, 0x5C, 0x24, 0x30, 0x48, 0x8B,
        0x74, 0x24, 0x38, 0x48, 0x83, 0xC4, 0x20, 0x5F,
        0xE9, 0xE6, 0xCA, 0x02, 0x00,
    ]),
    patched=bytes([0x31, 0xC0, 0xC3, 0x90, 0x90]),
)


class PatchState(Enum):
    STOCK = "stock"
    PATCHED = "patched"
    MISMATCH = "mismatch"
    READ_ERROR = "read_error"


def find_processes_by_name(exe_name: str) -> list[int]:
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        return []
    pids: list[int] = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if kernel32.Process32FirstW(snap, ctypes.byref(entry)):
            target = exe_name.lower()
            while True:
                if entry.szExeFile.lower() == target:
                    pids.append(int(entry.th32ProcessID))
                if not kernel32.Process32NextW(snap, ctypes.byref(entry)):
                    break
    finally:
        kernel32.CloseHandle(snap)
    return pids


def get_main_module(pid: int, expected_name: str | None) -> tuple[int, int] | None:
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    if not snap or snap == INVALID_HANDLE_VALUE:
        return None
    try:
        mod = MODULEENTRY32W()
        mod.dwSize = ctypes.sizeof(MODULEENTRY32W)
        if not kernel32.Module32FirstW(snap, ctypes.byref(mod)):
            return None
        target = expected_name.lower() if expected_name else None
        while True:
            if target is None or mod.szModule.lower() == target:
                return int(mod.modBaseAddr), int(mod.modBaseSize)
            if not kernel32.Module32NextW(snap, ctypes.byref(mod)):
                break
    finally:
        kernel32.CloseHandle(snap)
    return None


def inspect_patch(proc: int, base: int, spec: PatchSpec) -> tuple[PatchState, int]:
    buf = ctypes.create_string_buffer(len(spec.stock))
    nread = ctypes.c_size_t(0)
    addr = base + spec.sig_rva
    ok = kernel32.ReadProcessMemory(
        proc,
        ctypes.c_void_p(addr),
        buf,
        len(spec.stock),
        ctypes.byref(nread),
    )
    if not ok or nread.value != len(spec.stock):
        return PatchState.READ_ERROR, ctypes.get_last_error()

    observed = buf.raw
    if observed == spec.stock:
        return PatchState.STOCK, 0
    if observed == spec.expected_patched:
        return PatchState.PATCHED, 0
    return PatchState.MISMATCH, 0


def write_remote_bytes(proc: int, addr: int, data: bytes) -> bool:
    old_protect = wintypes.DWORD(0)
    if not kernel32.VirtualProtectEx(
        proc,
        ctypes.c_void_p(addr),
        len(data),
        PAGE_EXECUTE_READWRITE,
        ctypes.byref(old_protect),
    ):
        err = ctypes.get_last_error()
        print(f"[ERR] VirtualProtectEx failed at 0x{addr:X} (Win32 {err})", file=sys.stderr)
        return False

    nwritten = ctypes.c_size_t(0)
    ok = kernel32.WriteProcessMemory(
        proc,
        ctypes.c_void_p(addr),
        ctypes.create_string_buffer(data, len(data)),
        len(data),
        ctypes.byref(nwritten),
    )
    write_err = 0 if ok else ctypes.get_last_error()

    kernel32.FlushInstructionCache(proc, ctypes.c_void_p(addr), len(data))

    ignored = wintypes.DWORD(0)
    kernel32.VirtualProtectEx(
        proc,
        ctypes.c_void_p(addr),
        len(data),
        old_protect.value,
        ctypes.byref(ignored),
    )

    if not ok or nwritten.value != len(data):
        print(f"[ERR] WriteProcessMemory failed at 0x{addr:X} (Win32 {write_err})", file=sys.stderr)
        return False
    return True


def process_patch(proc: int, base: int, spec: PatchSpec, mode: str) -> bool:
    state, err = inspect_patch(proc, base, spec)
    patch_addr = base + spec.patch_rva

    if state is PatchState.READ_ERROR:
        print(
            f"[ERR] {spec.name} (RVA 0x{spec.patch_rva:X}): could not read process memory (Win32 {err})",
            file=sys.stderr,
        )
        return False

    if state is PatchState.MISMATCH:
        print(
            f"[ERR] {spec.name} (RVA 0x{spec.patch_rva:X}): unexpected bytes at {spec.description}.\n"
            "      Client may still be unpacking, already modified, or not build 1.74.0.0.104319.",
            file=sys.stderr,
        )
        return False

    if mode == "check":
        label = "PATCHED" if state is PatchState.PATCHED else "UNPATCHED"
        print(f"[{label}] {spec.name} (RVA 0x{spec.patch_rva:X})")
        return True

    if mode == "apply":
        if state is PatchState.PATCHED:
            print(f"[OK] {spec.name} (RVA 0x{spec.patch_rva:X}): already applied")
            return True
        if not write_remote_bytes(proc, patch_addr, spec.patched):
            return False
        post_state, _ = inspect_patch(proc, base, spec)
        if post_state is not PatchState.PATCHED:
            print(f"[ERR] {spec.name}: post-write verification failed", file=sys.stderr)
            return False
        print(f"[OK] {spec.name} (RVA 0x{spec.patch_rva:X}): applied")
        return True

    # revert
    if state is PatchState.STOCK:
        print(f"[OK] {spec.name} (RVA 0x{spec.patch_rva:X}): already unpatched")
        return True
    if not write_remote_bytes(proc, patch_addr, spec.stock_slice):
        return False
    post_state, _ = inspect_patch(proc, base, spec)
    if post_state is not PatchState.STOCK:
        print(f"[ERR] {spec.name}: post-revert verification failed", file=sys.stderr)
        return False
    print(f"[OK] {spec.name} (RVA 0x{spec.patch_rva:X}): reverted")
    return True


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="In-memory JAM 20820 / JAM 38300 patcher for Overwatch 1.74.0.0.104319."
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--check",
        action="store_true",
        help="Check patch status without writing",
    )
    mode_group.add_argument(
        "--revert",
        action="store_true",
        help="Restore original bytes",
    )
    parser.add_argument(
        "--wait",
        action="store_true",
        help="Wait for Overwatch.exe to launch and unpack",
    )
    parser.add_argument(
        "--pid",
        type=int,
        default=0,
        help="Target PID",
    )
    parser.add_argument(
        "--no-jam38300",
        dest="no_jam38300",
        action="store_true",
        help="Only patch JAM 20820",
    )
    args = parser.parse_args(argv)
    if args.pid < 0:
        parser.error("--pid must be a positive integer")
    return args


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    mode = "check" if args.check else ("revert" if args.revert else "apply")
    specs = [SPEC_JAM_20820]
    if not args.no_jam38300:
        specs.append(SPEC_JAM_38300)

    access = (
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
        if mode == "check"
        else PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION
    )

    if args.wait:
        print("[..] Waiting for Overwatch.exe (1.74.0.0.104319) to launch...")

    while True:
        target_pid = args.pid
        if target_pid == 0:
            pids = find_processes_by_name(PROCESS_NAME)
            if not pids:
                if args.wait:
                    time.sleep(0.25)
                    continue
                print("[ERR] Overwatch.exe is not running (use --wait or --pid <PID>).", file=sys.stderr)
                return 1
            if len(pids) > 1:
                print("[ERR] Multiple Overwatch.exe instances found; specify one with --pid:", file=sys.stderr)
                for p in pids:
                    print(f"      PID {p}", file=sys.stderr)
                return 1
            target_pid = pids[0]

        mod_filter = PROCESS_NAME if args.pid == 0 else None
        mod_info = get_main_module(target_pid, mod_filter)
        if mod_info is None:
            if args.wait:
                time.sleep(0.25)
                continue
            err = ctypes.get_last_error()
            print(
                f"[ERR] Could not inspect PID {target_pid} (Win32 {err}). Match the game's elevation level.",
                file=sys.stderr,
            )
            return 1

        base, image_size = mod_info
        proc = kernel32.OpenProcess(access, False, target_pid)
        if not proc:
            err = ctypes.get_last_error()
            print(
                f"[ERR] OpenProcess(PID {target_pid}) failed (Win32 {err}). Match the game's elevation level.",
                file=sys.stderr,
            )
            return 1

        try:
            if args.wait:
                ready = all(
                    inspect_patch(proc, base, spec)[0] in (PatchState.STOCK, PatchState.PATCHED)
                    for spec in specs
                )
                if not ready:
                    time.sleep(0.25)
                    continue

            print(f"[..] Attached to Overwatch.exe (PID {target_pid}, base 0x{base:X})")
            if image_size != EXPECTED_IMAGE_SIZE:
                print(
                    f"[WARN] Unexpected image size 0x{image_size:X} (expected 0x{EXPECTED_IMAGE_SIZE:X}); "
                    "checking signatures before writing.",
                    file=sys.stderr,
                )

            all_ok = True
            for spec in specs:
                if not process_patch(proc, base, spec, mode):
                    all_ok = False
            return 0 if all_ok else 1
        finally:
            kernel32.CloseHandle(proc)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
