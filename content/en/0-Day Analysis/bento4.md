---
title: "Bento4 v1.6.0-641 — Heap OOB Read in Raw AC-4 TOC Parser (CVE-2026-38232)"
severity: Moderate
type: CWE-125 (Out-of-bounds Read)
cve: CVE-2026-38232
affected_component: "Bento4 / mp4mux — Ap4Ac4Parser.cpp, Ap4Utils.cpp"
affected_version: "v1.6.0-641"
patched_version: "PR #1062 (2026-04-27) & AP4_BitReader::ReadCache() guard"
affected_file: "Source/C++/Codecs/Ap4Ac4Parser.cpp, Source/C++/Core/Ap4Utils.cpp"
affected_function: "AP4_Ac4Header::AP4_Ac4Header() / AP4_BitReader::ReadCache()"
reporter: Hyeontaek Lim (Captainjack)
date: 2026-06-05
lang: en
tags:
  - 0-day
  - bento4
  - heap-oob-read
  - media-parser
---

| | |
| --- | --- |
| **Severity** | Moderate |
| **Type** | CWE-125 (Heap Out-of-bounds Read) |
| **CVE** | CVE-2026-38232 |
| **Affected** | `Bento4` v1.6.0-641 (`mp4mux` & AC-4 parser) |
| **Patched** | [PR #1062](https://github.com/axiomatic-systems/Bento4/pull/1062) (2026-04-27) & `ReadCache()` bounds guard |
| **Affected files** | `Source/C++/Codecs/Ap4Ac4Parser.cpp`, `Source/C++/Core/Ap4Dac4Atom.cpp`, `Source/C++/Core/Ap4Utils.cpp` |
| **Reference** | [axiomatic-systems/Bento4#1060](https://github.com/axiomatic-systems/Bento4/issues/1060) |

## Executive Summary

CVE-2026-38232 is a deterministic heap out-of-bounds read (`CWE-125`) in Bento4's Raw Dolby AC-4 bitstream parser (`v1.6.0-641`). When `mp4mux` ingests a crafted `.ac4` file, `AP4_Ac4Header::AP4_Ac4Header()` decodes an attacker-controlled presentation count (`m_NPresentations`) from the AC-4 Table of Contents (TOC) and loops `m_NPresentations` times calling `ParsePresentationV1Info()` without verifying how many input bits remain.

Because `AP4_BitReader::ReadCache()` previously dereferenced `m_Buffer.GetData() + m_Position` with zero bounds checking, truncating the presentation payload causes `ReadCache()` to read past the end of the heap-allocated frame buffer. Axiomatic Systems addressed the issue in [PR #1062](https://github.com/axiomatic-systems/Bento4/pull/1062) by adding `AP4_BitReader::GetBitsAvailable()` loop guards across the AC-4 parsers, later reinforced by a low-level buffer bound check inside `ReadCache()` itself.

---

## 1. Target Internals: AC-4 Bitstream & `AP4_BitReader`

### Raw AC-4 Frame Structure

Dolby AC-4 raw frames consist of a 16-bit syncword (`0xAC40` or `0xAC41`), a frame length field, and a bit-packed Table of Contents (TOC) header describing one or more audio presentations and their substream groups:

```text
Raw AC-4 Sync Frame (bit-level TOC header)
┌──────────────┬──────────────┬───────────┬─────────────┬───────────┬─────────────┬──────────────────────────┐
│ syncword     │ frame_size   │ bs_ver    │ seq_counter │ wait/fs/  │ single_pres │ more_pres + variable_bits│
│ 16b (0xAC40) │ 16b (bytes)  │ 2b (+var) │ 10b         │ fr/iframe │ 1b (=0)     │ 1b (=1) + m_NPresentations│
└──────────────┴──────────────┴───────────┴─────────────┴───────────┴─────────────┴──────────────────────────┘
                                                                                  │
                                                                                  ▼
                                                                 N × ac4_presentation_v1_info()  (truncated!)
```

### How `AP4_BitReader` Refills Bits ([`Ap4Utils.h:246-279`](https://github.com/axiomatic-systems/Bento4/blob/v1.6.0-641/Source/C++/Core/Ap4Utils.h#L246-L279))

Bento4 parses bit-aligned codec headers using `AP4_BitReader`, which buffers the raw bytes inside an `AP4_DataBuffer` and refills a 32-bit shift register (`m_Cache`) 4 bytes at a time:

```cpp
// Source/C++/Core/Ap4Utils.h (v1.6.0-641, lines 246-279)
class AP4_BitReader {
    ...
    AP4_DataBuffer m_Buffer;      // heap-allocated copy of sync_frame_size bytes
    unsigned int   m_Position;    // current byte cursor into m_Buffer
    BitsWord       m_Cache;       // 32-bit cached word
    unsigned int   m_BitsCached;  // remaining valid bits in m_Cache (0..32)
};
```

Whenever `ReadBits(n)` needs more bits than `m_BitsCached`, it invokes `ReadCache()` to load the next 4 big-endian bytes at `m_Buffer.GetData() + m_Position` and increments `m_Position += 4` (`AP4_WORD_BYTES`). Critically, in `v1.6.0-641`, `AP4_BitReader` tracked `m_Position` with **no check against `m_Buffer.GetBufferSize()` or `m_Buffer.GetDataSize()`**.

---

## 2. Entrypoint → Sink Code Walkthrough

### Step 1: Frame Extraction ([`Ap4Ac4Parser.cpp:392-416`](https://github.com/axiomatic-systems/Bento4/blob/v1.6.0-641/Source/C++/Codecs/Ap4Ac4Parser.cpp#L392-L416))

`mp4mux --track ac4:poc.ac4 out.mp4` routes through `main()` (`Mp4Mux.cpp:2368`) → `AddAc4Track()` (`Mp4Mux.cpp:868`) → `AP4_Ac4Parser::FindFrame()`:

```cpp
// Source/C++/Codecs/Ap4Ac4Parser.cpp (v1.6.0-641, lines 395-416)
AP4_BitReader tmp_bits(raw_header, AP4_AC4_HEADER_SIZE);
unsigned int sync_frame_size = GetSyncFrameSize(tmp_bits);
if (sync_frame_size > (AP4_BITSTREAM_BUFFER_SIZE - 1)) {
    return AP4_ERROR_NOT_ENOUGH_DATA;
}

delete[] raw_header;
raw_header = new unsigned char[sync_frame_size];
...
m_Bits.PeekBytes(raw_header, sync_frame_size);
AP4_Ac4Header ac4_header(raw_header, sync_frame_size);
```

`FindFrame()` validates that at least `sync_frame_size` bytes exist in the input stream, allocates an exact-sized buffer of `sync_frame_size` bytes, and passes it to the `AP4_Ac4Header` constructor. Note that `sync_frame_size` is attacker-controlled and small (e.g., a few dozen bytes).

### Step 2: Unbounded Presentation Loop ([`Ap4Ac4Parser.cpp:80-142`](https://github.com/axiomatic-systems/Bento4/blob/v1.6.0-641/Source/C++/Codecs/Ap4Ac4Parser.cpp#L80-L142))

Inside `AP4_Ac4Header::AP4_Ac4Header()`, `m_NPresentations` is decoded via `AP4_Ac4VariableBits(bits, 2) + 2` (which can yield arbitrarily large counts such as 511 from just a handful of bits) and drives an unchecked loop:

```cpp
// Source/C++/Codecs/Ap4Ac4Parser.cpp (v1.6.0-641, lines 80-142)
m_BSinglePresentation = bits.ReadBit();
if (m_BSinglePresentation == 1) {
    m_NPresentations = 1;
    m_BMorePresentations = 0;
} else {
    m_BMorePresentations = bits.ReadBit();
    if (m_BMorePresentations == 1) {
        m_NPresentations = AP4_Ac4VariableBits(bits, 2) + 2;  // attacker-controlled count
    } else {
        m_NPresentations = 0;
    }
}
...
if (m_NPresentations > 0) {
    m_PresentationV1 = new AP4_Dac4Atom::Ac4Dsi::PresentationV1[m_NPresentations];
    AP4_SetMemory(m_PresentationV1, 0, m_NPresentations * sizeof(m_PresentationV1[0]));
}
// ac4_presentation_v1_info()
for (unsigned int pres_idx = 0; pres_idx < m_NPresentations; pres_idx++) {
    AP4_Dac4Atom::Ac4Dsi::PresentationV1& presentation = m_PresentationV1[pres_idx];
    presentation.ParsePresentationV1Info(bits, ...);          // no remaining-bits check
}
```

### Step 3: Multi-Bit Consumption & Unchecked `ReadCache()` ([`Ap4Dac4Atom.cpp:1328-1356`](https://github.com/axiomatic-systems/Bento4/blob/v1.6.0-641/Source/C++/Core/Ap4Dac4Atom.cpp#L1328-L1356), [`Ap4Utils.cpp:444-484`](https://github.com/axiomatic-systems/Bento4/blob/v1.6.0-641/Source/C++/Core/Ap4Utils.cpp#L444-L484))

Each iteration of `ParsePresentationV1Info()` pulls dozens of bits (`b_single_substream_group`, `presentation_config_v1`, `ParsePresentationVersion()`, `mdcompat`, `presentation_id`, `ParseDSIFrameRate*()`, `ParseEmdInfo()`). Once `m_Position` reaches the end of `m_Buffer`, the next cache refill executes:

```cpp
// Source/C++/Core/Ap4Utils.cpp (v1.6.0-641, lines 444-456 — pre-patch)
AP4_BitReader::BitsWord
AP4_BitReader::ReadCache() const
{
    const AP4_UI08* out_ptr = m_Buffer.GetData() + m_Position;
    return (((AP4_BitReader::BitsWord) out_ptr[0]) << 24) |  // line 447: heap OOB read (size 1)
           (((AP4_BitReader::BitsWord) out_ptr[1]) << 16) |
           (((AP4_BitReader::BitsWord) out_ptr[2]) <<  8) |
           (((AP4_BitReader::BitsWord) out_ptr[3])      );
}
```

Because `ReadCache()` performs four byte loads (`out_ptr[0..3]`), ASAN flags the very first out-of-bounds byte dereference at `out_ptr[0]` as `READ of size 1`.

---

## 3. Dynamic Verification (Real ASAN Trace)

Reproducing on Bento4 `v1.6.0-641` compiled with AddressSanitizer using a malformed `.ac4` file (`m_NPresentations` large, payload truncated — attached to [Bento4#1060](https://github.com/axiomatic-systems/Bento4/issues/1060)):

```bash
cmake -DCMAKE_BUILD_TYPE=Debug \
      -DCMAKE_C_FLAGS="-fsanitize=address -g -O0" \
      -DCMAKE_CXX_FLAGS="-fsanitize=address -g -O0" ..
cmake --build .
./mp4mux --track ac4:poc.ac4 output.mp4
```

Captured AddressSanitizer trace from the original report:

```text
=================================================================
==62988==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x11d2ca3a01b8 at pc 0x7ff608adebd0 bp 0x00b72b2ee620 sp 0x00b72b2ee628
READ of size 1 at 0x11d2ca3a01b8 thread T0
    #0 0x7ff608adebcf in AP4_BitReader::ReadCache Source/C++/Core/Ap4Utils.cpp:447
    #1 0x7ff608ade67b in AP4_BitReader::ReadBits Source/C++/Core/Ap4Utils.cpp:467
    #2 0x7ff608b87f13 in AP4_Dac4Atom::Ac4Dsi::PresentationV1::ParsePresentationV1Info Source/C++/Core/Ap4Dac4Atom.cpp:1329
    #3 0x7ff608b17457 in AP4_Ac4Header::AP4_Ac4Header Source/C++/Codecs/Ap4Ac4Parser.cpp:130
    #4 0x7ff608b1916b in AP4_Ac4Parser::FindFrame Source/C++/Codecs/Ap4Ac4Parser.cpp:405
    #5 0x7ff608ac5216 in AddAc4Track Source/C++/Apps/Mp4Mux/Mp4Mux.cpp:868
    #6 0x7ff608ad65b9 in main Source/C++/Apps/Mp4Mux/Mp4Mux.cpp:2368
```

---

## 4. Patch Analysis & Variant Audit

### Vendor Fix (PR #1062 + `ReadCache()` Defense-in-Depth)

In [PR #1062](https://github.com/axiomatic-systems/Bento4/pull/1062), the vendor added `AP4_BitReader::GetBitsAvailable()` and inserted early returns before three sibling AC-4 loops:

```diff
--- a/Source/C++/Core/Ap4Utils.cpp
+++ b/Source/C++/Core/Ap4Utils.cpp
+unsigned int
+AP4_BitReader::GetBitsAvailable()
+{
+    unsigned int bits_read = GetBitsRead();
+    unsigned int bits_total = 8*m_Buffer.GetDataSize();
+    if (bits_read >= bits_total) {
+        return 0;
+    }
+    return bits_total - bits_read;
+}
```

```diff
--- a/Source/C++/Codecs/Ap4Ac4Parser.cpp
+++ b/Source/C++/Codecs/Ap4Ac4Parser.cpp
         for (unsigned int pres_idx = 0; pres_idx < m_NPresentations; pres_idx++){
+            if (!bits.GetBitsAvailable()) {
+                printf("Error: Not enough bits for %d PresentationV1Info, stop parsing.\n", m_NPresentations);
+                return;
+            }
```

In addition, current `master` reinforces `AP4_BitReader::ReadCache()` directly:

```cpp
// Source/C++/Core/Ap4Utils.cpp (current master, lines 448-450)
if (m_Position + AP4_WORD_BYTES > m_Buffer.GetBufferSize()) {
    return 0;
}
```

### Variant Audit & Patch Completeness

| Site | File & Function | Patch Applied |
| --- | --- | --- |
| Raw AC-4 presentation loop | `Ap4Ac4Parser.cpp` → `AP4_Ac4Header` | `if (!bits.GetBitsAvailable()) return;` (PR #1062) |
| Raw AC-4 substream group loop | `Ap4Ac4Parser.cpp` → `AP4_Ac4Header` | `if (!bits.GetBitsAvailable()) return;` (PR #1062) |
| MP4 `dac4` atom presentation loop | `Ap4Dac4Atom.cpp` → `AP4_Dac4Atom` | `if (!bits.GetBitsAvailable()) return;` (PR #1062) |
| Bitstream word refill | `Ap4Utils.cpp` → `AP4_BitReader::ReadCache()` | `if (m_Position + AP4_WORD_BYTES > m_Buffer.GetBufferSize()) return 0;` |

Two architectural observations from auditing the fix:
1. **Why `ReadCache()` is the decisive guard**: Checking `GetBitsAvailable()` only at the top of each `for` loop cannot stop a single `ParsePresentationV1Info()` call from over-reading when 1 bit remains at loop entry and the function consumes dozens of bits internally. The check inside `ReadCache()` closes that mid-iteration gap across *every* `AP4_BitReader` caller in Bento4.
2. **`GetBufferSize()` vs `GetDataSize()`**: `ReadCache()` compares against `m_Buffer.GetBufferSize()` (allocated capacity) rather than `m_Buffer.GetDataSize()` (active payload length). While this eliminates heap OOB crashes, reusing a larger buffer without zeroing could still expose trailing bytes between `data_size` and `buffer_size`. Rewriting the check as `m_Position > m_Buffer.GetBufferSize() || m_Buffer.GetBufferSize() - m_Position < AP4_WORD_BYTES` also avoids unsigned addition wrap near `UINT_MAX`.

---

## 5. Exploitability Assessment

- **No write primitive**: This is strictly a heap out-of-bounds read (`CWE-125`). It cannot directly lead to arbitrary code execution (RCE).
- **Limited disclosure utility**: Out-of-bounds heap bytes read by `ReadCache()` are interpreted as AC-4 TOC bitfields (`mdcompat`, `presentation_config_v1`, `frame_rate_multiply_info`, etc.) and written into muxed `dac4` metadata rather than echoed verbatim. Reconstructing sensitive pointers from bitfield side effects is noisy and fragile.
- **Practical impact**: Reliable **Denial of Service** (crash in `mp4mux` or media ingestion pipelines processing untrusted `.ac4` files), matching its Moderate severity classification.

## Timeline

| Date | Event |
| --- | --- |
| 2026-03-18 | Reported via [axiomatic-systems/Bento4#1060](https://github.com/axiomatic-systems/Bento4/issues/1060) |
| 2026-04-27 | Vendor patch merged ([PR #1062](https://github.com/axiomatic-systems/Bento4/pull/1062)) |
| 2026-06-05 | **CVE-2026-38232** assigned |

## References

- [axiomatic-systems/Bento4#1060](https://github.com/axiomatic-systems/Bento4/issues/1060)
- [axiomatic-systems/Bento4 PR #1062](https://github.com/axiomatic-systems/Bento4/pull/1062)
- [CWE-125: Out-of-bounds Read](https://cwe.mitre.org/data/definitions/125.html)
