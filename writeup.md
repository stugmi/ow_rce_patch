# Breaking a Signed Anti-Cheat Before the Signature Check Runs

**CVE:** [CVE-2027-26796](https://www.cve.org/CVERecord?id=CVE-2027-26796)  
**Vulnerability:** Pre-RSA Heap Buffer Overflow in Overwatch's Warden Loader (`JAM 20820`) and Unauthenticated Lobby Transport

Ironically, this security hole lives inside Warden itself, Blizzard's in-house usermode anti-cheat. Blizzard did implement RSA-2048 signature validation for streamed Warden modules (`WMP\0` containers over lobby message `20820`), but the vulnerabilities happen in the module reassembler and decompressor before the signature check even runs.

The same bug has been sitting in the client for years. It's in the final Overwatch 1 patch (`1.74`, from 2022), likely goes back well before that, and carried straight into Overwatch 2 (`2.26.0`), all over an unauthenticated lobby stream cipher.

*Unless noted otherwise, all restored code and RVAs below are from Overwatch 2 `2.26.0` (with matching Overwatch 1 `1.74` offsets in Section 2).*

## Background and Credit

I wasn't the first person to find this. It was previously raised in the OpenWatch Discord server, where some users noted that there might be an RCE tied to Warden packets. From what I can tell, **@0x90sai** and **@nativeaot** were the first to bring it up (if I got that wrong, feel free to reach out and I'll update this to give proper credit).

Someone else in that thread brought up that exploiting it would need a signed module. I'm not sure if they were talking about the same bug or something else, because once I dug into the binary it turned out both the reassembler overflow and the zlib inflate happen before the RSA-2048 signature check even runs.

Seeing those concerns and requests to drop the relevant packets is what prompted me to look closer, confirm whether the holes were real, and map out what could trigger them. At the time, a large community project was about to release its server source code later that same day (31 December 2026), which meant a wave of independently hosted servers was about to spin up where any operator could eventually go rogue or a popular server could be compromised. That added some urgency to track down the bugs quickly and get a client-side patch in place before the release went public.


## Loader Pipeline Order

Warden's stage-1 loader processes inbound `JAM 20820` payloads in the wrong order, running custom reassembly, heap allocation, and zlib inflate on unauthenticated network data before verifying the RSA-2048 signature:

1. **Trigger (`fnAcHandleTriggerMessage`):** Unauthenticated 8-byte FNV-1a-32 packet sets `ofAcWorkRequested = 1`.
2. **Reassemble (`fnAcReceiveWmpContainer`):** Reads untrusted `WMP\0` header fields, wraps `CompressedSize + 0x12C` in 32-bit arithmetic, allocates `TotalSize`, and `memmove`s the chunk in *(heap overflow)*.
3. **Inflate (`fnAcProcessWmpContainer`):** Allocates untrusted `uint32_t UncompressedSize` and calls `fnZlibUncompress2`.
4. **Verify (`fnAcVerifyPayloadSignature`):** Checks the RSA-2048 PKCS#1 v1.5 signature over the inflated payload.


## How the Bugs Chain Together

These bugs stack across the transport and loader:

**Main exploit chain (`JAM 20820`, pool `0x1A9879A4`):**
- **Unauthenticated lobby TCP transport:** Pure-XOR PANAMA with no MAC or AEAD tag lets an on-path attacker flip bytes in flight or forge frames from known plaintext without session keys.
- **Unauthenticated worker trigger:** An 8-byte FNV-1a-32 packet wakes the Warden worker thread with no cryptographic check.
- **32-bit wrap + missing lower bound (`fnAcReceiveWmpContainer`):** `CompressedSize + 0x12C` wraps modulo `2^32` (allowing allocation sizes down to `0`), and a missing `TotalSize < node_len` check lets `memmove` write up to `65,568` controlled bytes past the heap buffer before RSA verification runs.
- **Pre-RSA allocation and inflate (`fnAcProcessWmpContainer`):** Even on valid-sized containers, untrusted `UncompressedSize` (up to `4 GiB`) is allocated and fed into zlib inflate before the RSA-2048 signature is checked.

**Other mistakes found along the same paths:**
- **Short-packet read and leak (`fnAcReceiveWmpContainer`):** Reads `Data[0..7]` without checking `node->Size >= 8`, uses truncated 32-bit continuation math, and has an inverted null check on error exit that leaks `Assembled`.
- **Companion lobby-data bugs (`JAM 38300`, pool `0x0DFEEFEF`, Command 3):** Off-by-one vector OOB read (`count == 7`), uninitialized stack copy (`17 * claimed_count`), and unchecked `uint16_t` lengths passed into `512`-byte stack buffers inside `EnumWindows` (remote crash).


## 1. Data Layouts and Reachability (`JAM 20820`)

### Core Structures

```cpp
struct AcHostInterfaceVtbl {
    void     (__fastcall *Destructor)(AcHostInterface *);
    void *   (__fastcall *Alloc)(AcHostInterface *, uint64_t size);
    void     (__fastcall *Free)(AcHostInterface *, void *ptr);
    uint64_t (__fastcall *CreateThread)(AcHostInterface *, void *fn, void *arg);
    void     (__fastcall *JoinThread)(AcHostInterface *);
    // ... SHA-256, RSA-2048 PKCS#1 v1.5 verify, host info, upload ...
};

struct AcHostInterface {
    AcHostInterfaceVtbl *Vtbl;
};

#pragma pack(push, 1)
// 32 bytes (0x20), immediately followed in memory by `Size` payload bytes.
struct AcMessageNode {
    AcMessageNode *Next;      // +0x00
    uint64_t       Size;      // +0x08 (accepted up to 0x10000 = 65,536 bytes)
    uint64_t       Received;  // +0x10 (timestamp)
    uint8_t       *Data;      // +0x18 (points to bytes right after this header)
};

// 268 bytes (0x10C), followed by `CompressedSize` bytes of zlib stream.
struct WmpContainerHeader {
    uint32_t Magic;             // +0x00: 0x00504D57 ("WMP\0")
    uint32_t CompressedSize;    // +0x04: attacker-controlled
    uint32_t UncompressedSize;  // +0x08: attacker-controlled
    uint8_t  Signature[256];    // +0x0C: RSA-2048 signature (checked LAST)
};
#pragma pack(pop)
```

`sizeof(AcMessageNode)` (`0x20`) + `sizeof(WmpContainerHeader)` (`0x10C`) = `0x12C` (`300` bytes), which is the constant added to `CompressedSize` during reassembly.

### From Lobby Socket to the Worker Thread

```mermaid
flowchart TD
    S["Lobby TCP Stream"] -->|"PANAMA XOR (no MAC) -> JAM 20820"| R["Pool Callback<br/>(1.74: 0x7AC280)"]
    R --> D["Dispatcher<br/>(0x7A9AE0, case 20820)"]
    D --> H["LobbyPlayer_On20820_WardenBlob<br/>(0x778D40)"]
    H --> Q["Warden_QueueInboundBlob<br/>(0x235DC80, len <= 0x10000)"]
    Q --> T["8-Byte FNV-1a Trigger<br/>Wakes Worker Thread"]
    T --> RX["Warden_ReceiveWmpContainer<br/>(2.26: 0x235E3A0) - Heap Overflow"]
    RX --> PR["Warden_ProcessWmpContainer<br/>(2.26: 0x235D3F0) - Inflate -> RSA"]
```

In `1.74.0.0.104319`, the inbound path has a single entry point:

- Lobby pool `0x1A9879A4` (`client_in_lobby_player`, registered at `RVA 0x7BCD82`) dispatches message `20820` to `LobbyPlayer_On20820_WardenBlob` (`RVA 0x778D40`).
- That handler extracts the `JamBlob` at `+0x78` and hands it to `Warden_QueueInboundBlob` (`RVA 0x235DC80`), accepting blobs up to `65,536` bytes (`0x10000`).
- Static cross-reference analysis confirms this is the only network entry point into the Warden host.

### Waking the Worker Thread

Before the worker calls the reassembler, it waits on `ofAcWorkRequested`. That flag is armed by an unauthenticated 8-byte trigger packet whose second 32-bit word equals the FNV-1a-32 hash of its first 4 bytes (`RVA 0x235A800` and `0x235CD60`):

```cpp
// RVA 0x235A800
bool fnAcHandleTriggerMessage(const uint8_t *Data, uint32_t Size) {
    if (Size != 8)
        return false;

    uint32_t h = 0x811C9DC5u;
    for (int i = 0; i < 4; ++i)
        h = (h ^ Data[i]) * 0x01000193u;
    if (*reinterpret_cast<const uint32_t *>(Data + 4) != h)
        return false;

    ofAcWorkRequested = 1;  // No cryptographic authentication required
    // ... computes 8-byte FNV-1a into ofAcTriggerHash and registers report sinks ...
    fnAcRegisterReportSinks();
    return true;
}

// RVA 0x235CD60
uint32_t fnAcModuleWorkerThread(void *Arg) {
    uint32_t last_status = 0;
    while (!ofAcStopRequested) {
        if (AcMessageNode *stale = fnAcPopInbound())
            ofAcHostInterface->Vtbl->Free(ofAcHostInterface, stale);

        if (ofAcWorkRequested) {
            ofAcWorkRequested = 0;
            if (!fnAcSendHello()) {
                fnAcSendStatus(2, 0);
                continue;
            }
            if (AcMessageNode *container = fnAcReceiveWmpContainer()) {
                last_status = fnAcProcessWmpContainer(container);
                fnAcSendStatus(1, last_status);
            }
        } else {
            fnAcSleep(1000);
        }
    }
    return last_status;
}
```

Any sender that can deliver an 8-byte trigger (for example `00 00 00 00 15 f5 95 4b`, where `0x4B95F515 = FNV1a32(00 00 00 00)`) followed by a `"WMP\0"` packet over `JAM 20820` drives the worker straight into `fnAcReceiveWmpContainer`.


## 2. The Pre-RSA Heap Buffer Overflow (`fnAcReceiveWmpContainer`)

![IDA view and Hex-Rays pseudocode of fnAcReceiveWmpContainer in Overwatch 2 2.26.0](assets/fnAcReceiveWmpContainer.png)

### Restored C++ (`RVA 0x235E3A0`)

```cpp
AcMessageNode *fnAcReceiveWmpContainer() {
    uint32_t       TotalSize = 0;
    bool           First     = true;
    AcMessageNode *Assembled = nullptr;
    uint8_t       *WritePtr  = nullptr;

    if (ofAcStopRequested) {
    error_exit:
        // BUG 4 (inverted null check): frees nullptr instead of Assembled, leaking on error.
        if (Assembled == nullptr)
            ofAcHostInterface->Vtbl->Free(ofAcHostInterface, nullptr);
        return nullptr;
    }

    for (;;) {
        AcMessageNode *node = fnAcPopInbound();
        if (node != nullptr) {
            uint8_t *Data = node->Data;
            if (First) {
                // BUG 3: reads Data[0..7] without verifying node->Size >= 8.
                if (*reinterpret_cast<uint32_t *>(Data) != 0x00504D57u)  // "WMP\0"
                    goto error_exit;

                // BUG 2 (32-bit wrap): CompressedSize >= 0xFFFFFED4 wraps into 0..0x12B.
                TotalSize = *reinterpret_cast<uint32_t *>(Data + 4) + 0x12Cu;
                if (TotalSize > 0x40000u)
                    goto error_exit;

                // Fast path for single-packet containers:
                if (TotalSize == node->Size + 0x20)
                    return node;

                // BUG 1 (CRITICAL - missing TotalSize < node->Size + 0x20 check):
                // Falls through assuming TotalSize > node->Size + 0x20.
                // Allocates TotalSize bytes (down to 0), then copies up to 65,568 bytes.
                Assembled = static_cast<AcMessageNode *>(
                    ofAcHostInterface->Vtbl->Alloc(ofAcHostInterface, TotalSize));
                if (Assembled == nullptr)
                    goto error_exit;

                memmove(Assembled, node, node->Size + 0x20);  // HEAP BUFFER OVERFLOW
                WritePtr = reinterpret_cast<uint8_t *>(Assembled) + node->Size + 0x20;
                First = false;
            } else {
                // Continuation fragments also use truncated 32-bit offset math.
                if (static_cast<uint32_t>(node->Size) +
                    static_cast<int32_t>(WritePtr - reinterpret_cast<uint8_t *>(Assembled)) > TotalSize)
                    goto error_exit;

                memmove(WritePtr, node + 1, node->Size);
                WritePtr += static_cast<uint32_t>(node->Size);
            }

            // Virtual call through allocator right after heap corruption:
            ofAcHostInterface->Vtbl->Free(ofAcHostInterface, node);
            if (static_cast<uint64_t>(WritePtr - reinterpret_cast<uint8_t *>(Assembled)) == TotalSize)
                break;
        }

        if (!ofAcWorkRequested) {
            fnAcSleep(10);
            if (!ofAcStopRequested)
                continue;
        }
        goto error_exit;
    }

    Assembled->Size = TotalSize;
    Assembled->Data = reinterpret_cast<uint8_t *>(Assembled + 1);
    return Assembled;
}
```

### Breakdown

- **Bug 1: Missing lower-bound check (`TotalSize < node->Size + 0x20`)**
  The fast path checks `if (TotalSize == node->Size + 0x20) return node;`. If they are not equal, the function assumes `TotalSize` must be **larger** than the incoming chunk, allocates `TotalSize` bytes, and `memmove`s `node->Size + 0x20` (up to `65,568` bytes) into it. Whenever `TotalSize` is smaller than `node->Size + 0x20`, `memmove` writes controlled network bytes straight past the end of `Assembled`.

- **Bug 2: 32-bit integer wrap (`CompressedSize + 0x12C`)**
  `TotalSize` is calculated in 32-bit unsigned arithmetic. Passing any `CompressedSize >= 0xFFFFFED4` wraps modulo `2^32` into `0..0x12B`, passing the `TotalSize <= 0x40000` upper bound.
  *Example:* `CompressedSize = 0xFFFFFED4` wraps `TotalSize` to `0`, allocating a `0`-byte buffer and then copying up to `65,568` attacker bytes over adjacent heap chunks.

- **Bug 3 & Bug 4: Short-packet read and inverted cleanup**
  The function reads `Data[0..7]` without checking `node->Size >= 8`. On error exit, `if (Assembled == nullptr)` is inverted, calling `Free(nullptr)` and leaking `Assembled` whenever a reassembly aborts.

- **Immediate post-overflow virtual call**
  Immediately after `memmove` corrupts adjacent heap metadata and objects, the function invokes `ofAcHostInterface->Vtbl->Free(ofAcHostInterface, node)`, exercising the allocator right on top of the corrupted heap.

### Stock Assembly Verification (OW1 vs. OW2)

Disassembly from unpacked `1.74.0.0.104319` (`RVA 0x235FCEA` to `0x235FD45`):

```asm
0x235fcea: cmp  dword ptr [rcx], 0x504d57       ; hdr[0] == "WMP\0"
0x235fcf0: jne  0x235fe70
0x235fcf6: mov  eax, dword ptr [rcx + 4]        ; u32 CompressedSize (untrusted)
0x235fcf9: add  eax, 0x12c                      ; TotalSize = CompressedSize + 300 (32-bit wrap)
0x235fcfe: mov  esi, eax
0x235fd00: cmp  eax, 0x40000                    ; upper bound only (256 KiB)
0x235fd05: ja   0x235fe70
0x235fd0b: mov  rax, qword ptr [rbx + 8]        ; node->Size (up to 0x10000)
0x235fd0f: mov  edx, esi                        ; alloc_size = TotalSize
0x235fd11: add  rax, 0x20                       ; node_len = node->Size + 32 (up to 0x10020)
0x235fd15: cmp  rsi, rax                        ; checks == only; missing jb (TotalSize < node_len)
0x235fd18: je   0x235feb7
0x235fd1e: mov  rcx, qword ptr [rip + 0xf6b1eb] ; ofAcHostInterface
0x235fd25: mov  rax, qword ptr [rcx]
0x235fd28: call qword ptr [rax + 8]             ; Assembled = Vtbl->Alloc(TotalSize)
0x235fd2b: mov  rdi, rax
0x235fd2e: test rax, rax
0x235fd31: je   0x235fe70
0x235fd37: mov  r8, qword ptr [rbx + 8]
0x235fd3b: mov  rdx, rbx                        ; src = node
0x235fd3e: add  r8, 0x20                        ; copy_len = node->Size + 32
0x235fd42: mov  rcx, rax                        ; dst = Assembled (size = TotalSize)
0x235fd45: call 0x24e8b70                       ; memmove(Assembled, node, node_len)
```

The same instruction sequence appears verbatim in Overwatch 2:

| Build | Entry | `WMP\0` | `+ 0x12C` | `cmp` | `memmove` |
|---|---|---|---|---|---|
| OW2&nbsp;`2.26.0.1.156318` | `0x235E3A0` | `0x235E628` | `0x235E637` | `0x235E655` | `0x235E685` |
| OW1&nbsp;`1.74.0.0.104319` | `0x235FBC0` | `0x235FCEA` | `0x235FCF9` | `0x235FD15` | `0x235FD45` |


## 3. Pre-RSA Unbounded Allocation and Decompression (`fnAcProcessWmpContainer`)

Even if a container passes reassembly with valid bounds, `fnAcProcessWmpContainer` (`RVA 0x235D3F0`) decompresses the payload via `fnAcInflateContainer` (`RVA 0x235D170`) **before** verifying its RSA-2048 signature:

```cpp
// RVA 0x235D170
bool fnAcInflateContainer(uint8_t **Out, uint32_t *InOutSize,
                          const uint8_t *Stream, uint32_t StreamSize) {
    // Allocates raw untrusted 32-bit UncompressedSize (up to 0xFFFFFFFF) BEFORE RSA check:
    void *buf = ofAcHostInterface->Vtbl->Alloc(ofAcHostInterface, *InOutSize);
    if (buf == nullptr)
        return false;

    uint32_t out_len = *InOutSize;
    if (fnZlibUncompress2(buf, &out_len, Stream, StreamSize) != 0) {
        ofAcHostInterface->Vtbl->Free(ofAcHostInterface, buf);
        return false;
    }
    *Out = static_cast<uint8_t *>(buf);
    *InOutSize = out_len;
    return true;
}

// RVA 0x235D3F0 (excerpt)
AcWmpStatus fnAcProcessWmpContainer(AcMessageNode *Node) {
    auto *Container = reinterpret_cast<WmpContainerHeader *>(Node->Data);
    if (Container->Magic != 0x00504D57u)
        return AC_WMP_BAD_MAGIC;

    if (static_cast<uint64_t>(Container->CompressedSize) + 0x10C > Node->Size)
        return AC_WMP_BAD_SIZE;

    uint8_t *Inflated = nullptr;
    uint32_t InflatedSize = Container->UncompressedSize;  // Untrusted u32

    // STEP 1 (pre-RSA): allocates arbitrary UncompressedSize and runs zlib inflate.
    if (!fnAcInflateContainer(&Inflated, &InflatedSize,
                              reinterpret_cast<const uint8_t *>(Container + 1),
                              Container->CompressedSize)) {
        return AC_WMP_INFLATE_FAILED;
    }

    // STEP 2: RSA-2048 signature verification runs ONLY AFTER allocation and inflate.
    if (!fnAcVerifyPayloadSignature(Container->Signature, Inflated, InflatedSize)) {
        ofAcHostInterface->Vtbl->Free(ofAcHostInterface, Inflated);
        return AC_WMP_BAD_SIGNATURE;
    }

    // ... maps RWX stage-1 loader and executes LoaderEntry(...) ...
}
```

Any sender able to reach `20820` can trigger arbitrary-size heap allocations (up to `4 GiB`) for heap grooming or OOM and expose the zlib inflate parser before RSA-2048 verification ever runs.


## 4. On-Path MITM Over Unauthenticated PANAMA (Lobby TCP)

Exploiting `JAM 20820` does not require a compromised lobby server. Unlike Overwatch 2's game UDP transport (AES-256-GCM), the lobby TCP connection runs over raw TCP encrypted with an unauthenticated PANAMA XOR stream cipher with no per-frame MAC or AEAD tag.

### Transport Pipeline

Tracing the `"HELLO PRO CLIENT"` / `"HELLO PRO SERVER"` handshake maps the lobby transport stack:

| Stage | RVA | Behavior |
|---|---|---|
| Client Hello | `0xC523B0` | Sends the raw TCP `"HELLO PRO CLIENT"` handshake after connecting. |
| Server Hello | `0xC529A0` | Authenticates the handshake with HMAC-SHA256 over the referral keys and nonces, derives two 32-byte directional keys, and calls `0x1D9C770`. |
| Stream cipher setup | `0x1D9C770` | Allocates two `0x4D0`-byte PANAMA cipher states (`+0x1040` receive, `+0x1038` send) and installs the 32-byte keys. |
| PANAMA key setup & XOR loop | `0x274B670`, `0x274B870`, `0x274BC20` | Runs PANAMA key setup (2 pushes + 32 blank pulls) and XORs 32-byte keystream blocks directly with packet bytes. |
| Lobby TCP receive hook | `0x1D9C530` | Decrypts incoming TCP bytes in place with `0x274BC20` and forwards them straight to `JamStreamFraming`. **No MAC, no AEAD tag.** |
| Lobby TCP send hook | `0x1D9C690` | Prepends a 3-byte big-endian payload length, XORs in place with `0x274BC20`, and writes to the socket. |

### Restored C++ of the Lobby Receive Hook and PANAMA Cipher

```cpp
// RVA 0x1D9C530
void LobbyStreamHook_OnReceive(LobbyStreamHook *hook, SocketBuffer *buf) {
    uint32_t len = buf->Length;
    if (hook->HandshakeDone) {  // offset +0x1053
        if (len != 0) {
            // Pure in-place XOR stream decryption, followed immediately by delivery.
            // There is no MAC, AEAD tag, or frame checksum check anywhere on this path.
            Panama_Crypt(hook->RxCipher /* +0x1040 */, buf->Data, len);
            SocketStreamHook_Deliver(hook, buf);
        }
        return;
    }
    // ... pre-handshake buffering ...
}

// RVA 0x274B870 (simplified)
void Panama_Process(PanamaState *st, uint8_t *buf, size_t len, uint8_t stride) {
    if (st->NeedsInit)       // +0x4CC
        Panama_KeyInit(st);  // RVA 0x274B670: 2 pushes + 32 blank pulls

    // Consume leftover bytes from the cached 32-byte keystream block at st + 0x48C:
    if (uint8_t pos = st->BlockPos /* +0x4CF */) {
        size_t take = std::min<size_t>(32 - pos, len);
        for (size_t i = 0; i < take; ++i)
            buf[i] ^= st->KeystreamBlock[pos + i];
        buf += take;
        len -= take;
        st->BlockPos = (pos + take == 32) ? 0 : static_cast<uint8_t>(pos + take);
        if (len == 0)
            return;
    }

    // Full 32-byte blocks via SIMD/scalar PANAMA pull, then tail XOR:
    size_t blocks = len >> 5;
    g_PanamaPullTable[st->Impl](blocks, st, buf, stride);
    buf += blocks * 32;
    size_t rem = len & 31;
    if (rem != 0) {
        g_PanamaPullTable[st->Impl](1, st, st->KeystreamBlock, 0);
        for (size_t i = 0; i < rem; ++i)
            buf[i] ^= st->KeystreamBlock[i];
        st->BlockPos = static_cast<uint8_t>(rem);
    }
}
```

### Two On-Path MITM Attack Paths

With a pure XOR stream cipher (`ciphertext = plaintext ^ keystream`) and no authentication tag, an attacker sitting anywhere on the network path (public Wi-Fi, shared LAN, compromised router, or ISP) doesn't need the session keys or Blizzard's signing key.

#### Scenario 1: Bit-Flipping a Real Warden Packet

Whenever the legitimate lobby server sends a Warden `WMP\0` container, its opening bytes follow a predictable layout:

```text
[3-byte length][wire_idx][offset=20][4-byte blob_len]["WMP\0"][4-byte CompressedSize]
```

Flipping bits in the 4-byte `CompressedSize` field in transit (for example, setting upper bits so `CompressedSize >= 0xFFFFFED4` wraps `TotalSize` near `0`, or shrinking `TotalSize` below `node->Size + 0x20`) immediately triggers the `fnAcReceiveWmpContainer` heap overflow on a genuine server connection. PANAMA never detects the modification, and the overflow runs before RSA verification.

#### Scenario 2: Forging a Warden Packet From Known Plaintext

If an on-path attacker knows or can influence the plaintext `P_known` of **any** sufficiently large server-to-client lobby frame (such as predictable login/catalog frames, or attacker-triggered text like chat messages or custom game listings), they can swap the frame in flight:

```text
KS = C ^ P_known          // Recover exact keystream for this frame
C' = P_20820 ^ KS         // Replace with arbitrary JAM 20820 "WMP\0" payload
```

Keeping the 3-byte frame length unchanged preserves stream alignment, turning an ordinary lobby frame into a completely attacker-controlled `JAM 20820` overflow payload.


## 5. Companion Memory-Safety Bugs in Lobby Data (`JAM 38300`)

In `1.74.0.0.104319`, lobby pool `0x0DFEEFEF` (`client_in_lobby_data`, dispatcher `RVA 0x7AA3C0`) routes message `38300` (`0x959C`, carrying a `JamVector<uint32_t>` at `+0x78`) to `LobbyData_On38300` (`RVA 0x7D6F30`).

Command 3 (`values[0] == 3`) unpacks up to 10 window-matching rules (5 `uint32_t` values per rule packed into 17-byte records inside a 170-byte stack buffer) and passes them to `LobbyData38300_StorePackedRecords` (`RVA 0x24C6400`) and its `EnumWindows` callback (`RVA 0x24C3FC0`).

### Restored C++ of Command 3 (`1.74.0.0.104319`, `RVA 0x7D7CE0` to `0x7D7DDB`)

```cpp
// Packing layout for each 17-byte window rule:
//   +0x00: uint32_t title_hash   (values[src_index + 0])
//   +0x04: uint16_t title_len    (values[src_index + 1])  <-- never clamped to <= 512
//   +0x06: uint32_t class_hash   (values[src_index + 2])
//   +0x0A: uint16_t class_len    (values[src_index + 3])  <-- never clamped to <= 512
//   +0x0C: uint32_t max_hits     (values[src_index + 4])
//   +0x10: uint8_t  hash_only    (values[2] != 0)
case 3u: {
    if (msg->count >= 7) {
        uint32_t claimed_count = msg->values[1];
        if (claimed_count > 0) {
            uint8_t record_flag = (msg->values[2] != 0);
            if (claimed_count > 10)
                claimed_count = 10;

            uint8_t  packed_records[170];  // Uninitialized stack buffer
            uint32_t value_count      = msg->count;
            uint32_t src_index        = 3;
            uint32_t copied_count     = 0;
            uint32_t min_needed_count = 7;  // BUG A: off-by-one (3 header + 5 record dwords = 8)

            uint8_t *dst = packed_records;
            do {
                if (min_needed_count > value_count)  // When value_count == 7, 7 > 7 is FALSE!
                    break;

                min_needed_count += 5;
                ++copied_count;

                *reinterpret_cast<uint32_t *>(dst + 0x00) = msg->values[src_index + 0];
                *reinterpret_cast<uint16_t *>(dst + 0x04) = static_cast<uint16_t>(msg->values[src_index + 1]);
                *reinterpret_cast<uint32_t *>(dst + 0x06) = msg->values[src_index + 2];
                *reinterpret_cast<uint16_t *>(dst + 0x0A) = static_cast<uint16_t>(msg->values[src_index + 3]);
                *reinterpret_cast<uint32_t *>(dst + 0x0C) = msg->values[src_index + 4];  // Reads values[7] OOB when count == 7!
                dst[0x10] = record_flag;

                src_index += 5;
                dst += 17;
            } while (copied_count < claimed_count);

            // BUG B: passes 17 * claimed_count instead of 17 * copied_count,
            // copying uninitialized stack bytes from packed_records on truncated packets.
            LobbyData38300_StorePackedRecords(packed_records, 17 * claimed_count);
            LobbyData38300_TriggerRecordWorker();
        }
    }
    break;
}
```

### Breakdown

- **Bug A (Off-by-one vector OOB read):** One rule needs `3` header words + `5` rule words = `8` total entries, but `min_needed_count` starts at `7`. When `msg->count == 7`, the loop runs anyway and reads `msg->values[7]` out of bounds.
- **Bug B (Uninitialized stack copy):** `LobbyData38300_StorePackedRecords` is given `17 * claimed_count` instead of `17 * copied_count`. If a packet claims 10 rules but only supplies 1, the remaining 153 bytes are copied straight from the uninitialized `packed_records` stack buffer.
- **Bug C (Stack over-read / deterministic crash in `EnumWindows`):** Inside the `EnumWindows` callback (`RVA 0x24C4986` and `0x24C4AC5`), the unchecked `uint16_t` `title_len` (`+0x04`) and `class_len` (`+0x0A`) fields are used directly against `512`-byte (`0x200`) stack buffers. Supplying lengths up to `0xFFFF` reads past the stack frame into an unmapped guard page, crashing the client.

> **Note:** Setting both lengths to `0` with `values[2] == 0` acts as a wildcard that collects raw desktop window titles and class names instead of hashes, letting a rogue server pull every open window title off the player's PC.


## 6. Recommended Fixes (With Patched C++)

### 1. Fix Reassembler Bounds and Cleanup (`fnAcReceiveWmpContainer`)

Validate `node->Size >= 8`, perform size arithmetic in 64-bit integers, reject `total_size < node_len` before calling `Alloc` or `memmove`, and fix the inverted null check on error exit:

```cpp
constexpr uint64_t kMaxWmpTotalSize = 0x40000;
constexpr uint64_t kNodeHeaderSize  = sizeof(AcMessageNode);           // 0x20
constexpr uint64_t kWmpHeaderSize   = sizeof(WmpContainerHeader);      // 0x10C
constexpr uint64_t kWmpOverhead     = kNodeHeaderSize + kWmpHeaderSize; // 0x12C

// Inside the First-chunk branch:
if (node->Size < 8) {
    ofAcHostInterface->Vtbl->Free(ofAcHostInterface, node);
    goto error_exit;
}
if (*reinterpret_cast<const uint32_t *>(Data) != 0x00504D57u) {
    ofAcHostInterface->Vtbl->Free(ofAcHostInterface, node);
    goto error_exit;
}

const uint32_t compressed_size = *reinterpret_cast<const uint32_t *>(Data + 4);
if (compressed_size > kMaxWmpTotalSize - kWmpOverhead) {
    ofAcHostInterface->Vtbl->Free(ofAcHostInterface, node);
    goto error_exit;
}

const uint64_t total_size = static_cast<uint64_t>(compressed_size) + kWmpOverhead;
const uint64_t node_len   = node->Size + kNodeHeaderSize;

if (total_size == node_len)
    return node;
if (total_size < node_len) {  // Rejects undersized containers before Alloc/memmove
    ofAcHostInterface->Vtbl->Free(ofAcHostInterface, node);
    goto error_exit;
}

// On continuation fragments (64-bit overflow-safe check):
const uint64_t written = static_cast<uint64_t>(WritePtr - reinterpret_cast<uint8_t *>(Assembled));
if (node->Size > total_size - written) {
    ofAcHostInterface->Vtbl->Free(ofAcHostInterface, node);
    goto error_exit;
}

// On error_exit:
if (Assembled != nullptr) {   // Fixed inverted null check
    ofAcHostInterface->Vtbl->Free(ofAcHostInterface, Assembled);
    Assembled = nullptr;
}
```

### 2. Verify RSA-2048 Before Decompressing (`fnAcProcessWmpContainer`)

- Move `fnAcVerifyPayloadSignature` ahead of `fnAcInflateContainer` so the compressed payload is authenticated before allocating `UncompressedSize` or invoking zlib inflate.
- Enforce a strict upper bound on `UncompressedSize` and on total bytes emitted by `inflate` even after signature verification succeeds.

### 3. Authenticate the Lobby TCP Transport

- Replace the unauthenticated PANAMA XOR stream cipher on the lobby TCP link with an authenticated transport (TLS or an AEAD cipher such as AES-256-GCM or ChaCha20-Poly1305 with per-record nonces, matching the design already used for Overwatch 2's game UDP transport).
- This closes on-path bit-flipping and frame forgery across all lobby pools.

### 4. Fix `LobbyData_On38300` Command 3 and `EnumWindows` Bounds

Check the exact required element count (`3 + 5 * claimed_count`), zero-initialize `packed_records`, and validate `title_len` and `class_len` against the `0x200`-byte buffer size (plus clamp again inside the `EnumWindows` callback as defense in depth):

```cpp
case 3u: {
    if (msg->count < 8)
        break;
    uint32_t claimed_count = msg->values[1];
    if (claimed_count == 0 || claimed_count > 10)
        break;
    if (msg->count < 3u + 5u * claimed_count)  // Exact bounds check (eliminates Bugs A and B)
        break;

    uint8_t packed_records[170] = {};
    uint8_t record_flag = (msg->values[2] != 0);
    uint32_t copied_count = 0;
    for (uint32_t i = 0; i < claimed_count; ++i) {
        const uint32_t base      = 3u + 5u * i;
        const uint32_t title_len = msg->values[base + 1];
        const uint32_t class_len = msg->values[base + 3];
        if (title_len > 0x200u || class_len > 0x200u || (title_len & 1u) || (class_len & 1u))
            return 0;  // Eliminates Bug C (stack over-read in EnumWindows)

        uint8_t *dst = packed_records + 17u * copied_count;
        *reinterpret_cast<uint32_t *>(dst + 0x00) = msg->values[base + 0];
        *reinterpret_cast<uint16_t *>(dst + 0x04) = static_cast<uint16_t>(title_len);
        *reinterpret_cast<uint32_t *>(dst + 0x06) = msg->values[base + 2];
        *reinterpret_cast<uint16_t *>(dst + 0x0A) = static_cast<uint16_t>(class_len);
        *reinterpret_cast<uint32_t *>(dst + 0x0C) = msg->values[base + 4];
        dst[0x10] = record_flag;
        ++copied_count;
    }
    LobbyData38300_StorePackedRecords(packed_records, 17u * copied_count);
    LobbyData38300_TriggerRecordWorker();
    break;
}
```