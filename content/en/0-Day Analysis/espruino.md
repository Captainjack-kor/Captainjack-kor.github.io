---
title: "Espruino 2v29 — Stack Buffer Overflow in RegExp (CVE-2026-138304) & Flash OOB Read in Storage.read (CVE-2026-138305)"
severity: Medium
type: "CWE-787 (Out-of-bounds Write), CWE-190 (Integer Overflow) → CWE-125 (Out-of-bounds Read)"
cve: "CVE-2026-138304, CVE-2026-138305"
affected_component: "Espruino (C99 JavaScript interpreter for microcontrollers)"
affected_version: "≤ 2v29"
patched_version: "Commits 54983bbe8f & a596a89e45 (2026-11-04)"
affected_file: "src/jswrap_regexp.c, src/jsflash.c"
reporter: Hyeontaek Lim (Captainjack)
date: 2026-10-29
lang: en
tags:
  - 0-day
  - espruino
  - stack-overflow
  - integer-overflow
  - fuzzing
---

| | |
| --- | --- |
| **Target** | Espruino `2v29` — C99 JavaScript interpreter for microcontrollers (Bangle.js, Puck.js, nRF52, ESP32) |
| **Bug 1** | CWE-787 Stack Buffer Overflow · `CVE-2026-138304` · Medium (CVSS 5.3) · [Issue #2775](https://github.com/espruino/Espruino/issues/2775) · Fix [`54983bbe8f`](https://github.com/espruino/Espruino/commit/54983bbe8f) |
| **Bug 2** | CWE-190 Integer Overflow → CWE-125 Flash OOB Read · `CVE-2026-138305` · Low (CVSS 3.3) · [Issue #2776](https://github.com/espruino/Espruino/issues/2776) · Fix [`a596a89e45`](https://github.com/espruino/Espruino/commit/a596a89e45) |
| **Affected files** | `src/jswrap_regexp.c` (`matchhere`), `src/jsflash.c` (`jsfReadFile`) |

## Executive Summary

During a combined fuzzing and manual source audit of **Espruino `2v29`**, I identified two memory-safety vulnerabilities in distinct subsystems—the built-in regular expression engine and the flash storage API:

1. **CVE-2026-138304 (`src/jswrap_regexp.c:matchhere`)**: When parsing an opening capture group `(`, `matchhere()` writes to `info.groupStart[info.groups]` and `info.groupEnd[info.groups]` *before* checking `info.groups < MAX_GROUPS`. On the 10th capture group (`info.groups == 9`), the first write silently corrupts `info.groupEnd[0]` inside the struct and the second writes `sizeof(size_t)` bytes past the end of the stack-allocated `matchInfo` frame.
2. **CVE-2026-138305 (`src/jsflash.c:jsfReadFile`)**: `Storage.read(name, offset, length)` clamps the read length using `if (offset + length > fileLen)` in 32-bit signed `int` arithmetic. Passing `offset >= 1` and `length = INT_MAX` wraps `offset + length` negative, bypassing the file boundary check and allowing reads across adjacent files in the flat flash storage region.

Both issues were reported on October 29, 2026 and fixed upstream by the maintainer on November 4, 2026 in commits [`54983bbe8f`](https://github.com/espruino/Espruino/commit/54983bbe8f) and [`a596a89e45`](https://github.com/espruino/Espruino/commit/a596a89e45).

---

## 1. Target Internals & Audit Methodology

### Why Espruino's Architecture Shapes Its Bug Classes

Espruino is a ~232k LOC C99 JavaScript interpreter designed to run directly on microcontrollers with tens of kilobytes of RAM (such as Bangle.js smartwatches and Puck.js BLE beacons), while also shipping a Linux build target that compiles cleanly under Clang/GCC sanitizers.

Unlike desktop JS engines (V8, SpiderMonkey, QuickJS) that rely heavily on dynamic heap allocations, Espruino stores nearly all runtime objects, strings, arrays, and references inside a **pre-allocated pool of fixed-size `JsVar` cells** ([`src/jsvar.h:217-240`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jsvar.h#L217-L240), 10–16 bytes per cell on MCU boards):

```c
// src/jsvar.h (RELEASE_2V29, lines 206-222)
typedef union {
    char str[JSVAR_DATA_STRING_MAX_LEN];
    JsVarInt integer;
    JsVarFloat floating;
    JsVarDataArrayBufferView arraybuffer;
    JsVarDataNative native;
    JsVarDataNativeStr nativeStr;
    JsVarDataRef ref;
} PACKED_FLAGS JsVarData;

struct JsVarStruct {
    JsVarData varData;
    volatile JsVarFlags flags;
} PACKED_FLAGS;
```

Because general-purpose `malloc()`/`free()` is avoided on most JS execution paths, classic glibc heap metadata corruption bugs are rare. Instead, the highest-yield vulnerability surfaces in Espruino are:

- **Fixed-size stack structs and `alloca()` buffers** in recursive parsers/matchers (`jswrap_regexp.c`, `jsparse.c`).
- **Signed 32-bit length/offset calculations** at the boundary between JS integers (`JsVarInt`) and raw flash/buffer memory (`jsflash.c`, `jswrap_storage.c`).

### Dual Methodology: Persistent-Mode Fuzzing + Targeted Review

1. **AFL++ Persistent Mode + ASAN**: I built the Linux target with ASAN and AFL++ instrumentation (`bin/espruino.afl`). Early fuzzing runs quickly hit `jswrap_regexp.c`; most crashes were deep-nesting stack exhaustion (already addressed in historical issue #1487 via `jspCheckStackPosition()`), until ASAN surfaced a distinct `stack-buffer-overflow WRITE of size 8` in `matchhere()`. After confirming the root cause, I applied a local fuzzing patch (`if (info.groups < MAX_GROUPS)`) to keep AFL++ from repeatedly hitting the same shallow wall while exploring deeper code paths.
2. **Manual Code Review**: In parallel, I audited module/file loading (`require()` → `Storage.read()` → `jsfReadFile()`) in `src/jsflash.c`, where the signed addition check at line 1052 stood out immediately.

---

## 2. Bug 1 Deep-Dive — RegExp Capture Group Stack OOB Write (CVE-2026-138304)

### 2.1 Execution Pipeline (`RegExp.exec` → `match` → `matchhere`)

When JavaScript evaluates `"x".match(/.../)` or `/.../.exec("x")`, execution enters [`jswrap_regexp_exec()`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jswrap_regexp.c#L389-L439):

```c
// src/jswrap_regexp.c (RELEASE_2V29, lines 410-424)
JsVar *regex = jsvObjectGetChildIfExists(parent, "source");
...
size_t regexLen = jsvGetStringLength(regex);
char *regexPtr = (char *)alloca(regexLen + 1);
if (!regexPtr) {
  jsvUnLock2(str, regex);
  return 0;
}
jsvGetString(regex, regexPtr, regexLen + 1);
jsvUnLock(regex);
JsVar *rmatch = match(regexPtr, str, (size_t)lastIndex, jswrap_regexp_hasFlag(parent, 'i'));
```

`match()` ([`src/jswrap_regexp.c:84-110`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jswrap_regexp.c#L84-L110)) initializes a stack-allocated `matchInfo info` struct with `info.groups = 0` and invokes `matchhere(regexp, &txtIt2, info)`.

Crucially, `matchhere()` takes **`matchInfo info` by value**—meaning every recursive descent allocates a fresh `matchInfo` copy on the stack frame so backtracking branches automatically discard uncommitted capture groups on return.

### 2.2 `matchInfo` Struct Layout & Exact Overflow Mechanics

`matchInfo` ([`src/jswrap_regexp.c:28-40`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jswrap_regexp.c#L28-L40)) defines two adjacent fixed-size `size_t[9]` arrays at the tail of the struct:

```c
// src/jswrap_regexp.c (RELEASE_2V29, lines 28-40)
#define MAX_GROUPS 9
#define NO_RANGE  256

typedef struct {
  JsVar *sourceStr;
  size_t startIndex;
  bool ignoreCase;
  bool rangeMatch;
  short rangeFirstChar;
  int groups;
  size_t groupStart[MAX_GROUPS];   // valid indices: 0..8
  size_t groupEnd[MAX_GROUPS];     // valid indices: 0..8
} matchInfo;
```

Computing the exact ABI layout on 64-bit Linux (`x86_64`, `sizeof(size_t) == 8`) and 32-bit ARM Cortex-M (`sizeof(size_t) == 4`):

| Field | x86_64 Offset (Size) | ARM32 Cortex-M Offset (Size) | Behavior when `info.groups == 9` |
| --- | --- | --- | --- |
| `sourceStr` | `+0x00` (8 B) | `+0x00` (4 B) | Unchanged |
| `startIndex` | `+0x08` (8 B) | `+0x04` (4 B) | Unchanged |
| `ignoreCase` / `rangeMatch` / `rangeFirstChar` | `+0x10..+0x13` (4 B) | `+0x08..+0x0B` (4 B) | Unchanged |
| `groups` | `+0x14` (4 B) | `+0x0C` (4 B) | Clamped at `9` |
| `groupStart[0..8]` | `+0x18..+0x5F` (72 B) | `+0x10..+0x33` (36 B) | Valid indices `0..8` |
| `groupEnd[0..8]` | `+0x60..+0xA7` (72 B) | `+0x34..+0x57` (36 B) | **`groupStart[9]` overwrites `groupEnd[0]`** (`+0x60` / `+0x34`) |
| *(past `sizeof(matchInfo)`)* | **`+0xA8` (8 B OOB)** | **`+0x58` (4 B OOB)** | **`groupEnd[9]` writes past `matchInfo` on the stack** |

Total struct size: **`168 bytes` (`0xA8`) on x86_64**, **`88 bytes` (`0x58`) on ARM32**.

Now look at the `(` handler inside `matchhere()` ([`src/jswrap_regexp.c:215-223`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jswrap_regexp.c#L215-L223)):

```c
// src/jswrap_regexp.c (RELEASE_2V29, lines 215-223)
  if (regexp[0] == '(') {
    info.groupStart[info.groups] = jsvStringIteratorGetIndex(txtIt); // (1) OOB write when groups == 9
    info.groupEnd[info.groups] = info.groupStart[info.groups];       // (2) OOB write past matchInfo!
    if (info.groups<MAX_GROUPS) info.groups++;                       // (3) bounds check is AFTER writes
    if (!jspCheckStackPosition()) return 0;
    return matchhere(regexp+1, txtIt, info);
  }
```

### 2.3 Step-by-Step Execution Trace (`"x".match(/((((((((((/)`)

| Opening `(` # | `info.groups` on entry | `groupStart[groups]` target | `groupEnd[groups]` target | `info.groups` after check |
| ---: | ---: | --- | --- | ---: |
| 1 | `0` | `+0x18` (`groupStart[0]`) | `+0x60` (`groupEnd[0]`) | `1` |
| 2..8 | `1..7` | `+0x20..+0x50` | `+0x68..+0x98` | `2..8` |
| 9 | `8` | `+0x58` (`groupStart[8]`) | `+0xA0` (`groupEnd[8]`) | `9` *(max reached)* |
| **10** | **`9`** | **`+0x60` (corrupts `groupEnd[0]`)** | **`+0xA8` (8 B past `matchInfo`!)** | **`9` *(stays clamped)*** |

```text
matchInfo (x86_64, 168 bytes = 0xA8)
+0x00 ┌───────────────────────────────────────┐
      │ sourceStr, startIndex, flags, groups  │  24 B
+0x18 ├───────────────────────────────────────┤
      │ groupStart[0] ... groupStart[8]       │  72 B
+0x60 ├───────────────────────────────────────┤  <── Write #1: groupStart[9] lands on groupEnd[0]
      │ groupEnd[0]   ... groupEnd[8]         │  72 B
+0xA8 ╞═══════════════════════════════════════╡  <── Write #2: groupEnd[9] overflows matchInfo by 8 B!
      │ Adjacent stack frame / ASAN redzone   │
      └───────────────────────────────────────┘
```

Two subtle details stand out in this layout:
1. **`groupStart[9]` is an intra-struct corruption**, not an ASAN-detectable stack redzone hit, because `+0x60` still lies inside `matchInfo` (`groupEnd[0]`).
2. **`groupEnd[9]` immediately crosses `+0xA8`**, writing 8 bytes (x86_64) or 4 bytes (ARM32) past the end of `matchInfo`. Because `info.groups` stays clamped at `9`, adding an 11th or 12th `(` does not advance further—it repeatedly overwrites the same `+0x60` and `+0xA8` slots.

### 2.4 Dynamic Verification (Real AddressSanitizer Output)

Running `"x".match(/((((((((((/);` on the pre-patch ASAN-instrumented `2v29` Linux build triggers an immediate `stack-buffer-overflow WRITE of size 8`:

![Espruino Bug 1 ASAN Stack Buffer Overflow](en/0-Day%20Analysis/images/espruino/bug1-asan.png)

Key excerpt from the captured ASAN report:

```text
==166==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ffe157fd828 at pc 0x0000006f0eab bp 0x7ffe157fd750 sp 0x7ffe157fd748
WRITE of size 8 at 0x7ffe157fd828 thread T0
...
Address 0x7ffe157fd828 is located in stack of thread T0 at offset 200 in frame
    #0 0x6ef63f (/work/targets/Espruino/bin/espruino.afl+0x6ef63f)

This frame has 14 object(s):
  [32, 200) 'info.byval' <== Memory access at offset 200 overflows this variable
  [272, 440) 'info.tr255'
  [512, 680) 'info.tr254'
  [752, 920) 'info.tr253'
```

Look at how the runtime numbers confirm our static calculation to the exact byte:
- `[32, 200)` spans **`200 - 32 = 168` bytes** = `sizeof(matchInfo)`.
- The faulting `WRITE of size 8` occurs at **frame offset `200`** = `32 + 168` = `info + 0xA8`, which is **`info.groupEnd[9]`**.
- Notice `'info.byval'` followed by `'info.tr255'`, `'info.tr254'`, `'info.tr253'` (each 168 bytes wide): because `matchInfo` is passed by value, the compiler materializes multiple `matchInfo` temporaries in the same stack frame when inlining/tail-expanding recursive `matchhere()` calls.

### 2.5 Distinction from Historical Issue #1487

| Attribute | Historical Issue [#1487](https://github.com/espruino/Espruino/issues/1487) (2018) | CVE-2026-138304 ([Issue #2775](https://github.com/espruino/Espruino/issues/2775)) |
| --- | --- | --- |
| **Trigger** | Thousands of nested `(` exhausting native call stack | Exactly 10 `(` capture groups |
| **Root cause** | Missing stack-depth check before recursing | Bounds check placed *after* array writes |
| **Guard (`jspCheckStackPosition`)** | Stops recursion once `jsuGetFreeStack() < 512` (`src/jsparse.c:221`) | Bypassed completely—10 frames are nowhere near 512 B remaining |
| **Bug class** | CWE-674 (Stack Exhaustion) | CWE-787 (Stack Buffer Overflow Write) |

### 2.6 Upstream Patch Analysis (`54983bbe8f`) & Variant Audit

The maintainer fixed [Issue #2775](https://github.com/espruino/Espruino/issues/2775) on November 4, 2026 in commit [`54983bbe8f`](https://github.com/espruino/Espruino/commit/54983bbe8f). Rather than silently ignoring groups beyond `MAX_GROUPS`, the patch raises an explicit JS exception and aborts matching immediately:

```diff
--- a/src/jswrap_regexp.c
+++ b/src/jswrap_regexp.c
@@ -213,9 +213,13 @@ static JsVar *matchhere(char *regexp, JsvStringIterator *txtIt, matchInfo info)
       return nomatchfound(regexp+1, info); // not the end, it's a fail
   }
   if (regexp[0] == '(') {
+    if (info.groups>=MAX_GROUPS) {
+      jsExceptionHere(JSET_ERROR, "Too many groups");
+      return 0;
+    }
     info.groupStart[info.groups] = jsvStringIteratorGetIndex(txtIt);
     info.groupEnd[info.groups] = info.groupStart[info.groups];
-    if (info.groups<MAX_GROUPS) info.groups++;
+    info.groups++;
     if (!jspCheckStackPosition()) return 0;
     return matchhere(regexp+1, txtIt, info);
   }
```

**Variant Audit of `src/jswrap_regexp.c`**:
- **Closing `)` handler** (`lines 224-229`): Checks `if (info.groups > 0)` before writing `info.groupEnd[info.groups - 1]`. Since `info.groups` can now never exceed `MAX_GROUPS` (`9`), `info.groups - 1` stays strictly in `0..8`.
- **Result extraction `matchfound()`** (`lines 51-55`): Loops `for (i = 0; i < info.groups; i++)`, safely bounded to `0..8`.
- **`alloca(regexLen + 1)` in `jswrap_regexp_exec()`** (`line 416`): Copies the regex pattern onto the stack without checking `jsuGetFreeStack()` first; on very long patterns on constrained MCUs, stack growth remains a separate hardening consideration.

### 2.7 Exploitability Assessment

- **Write primitive**: Strictly 1 slot (`sizeof(size_t)` bytes) at fixed offset `+sizeof(matchInfo)` past `info.byval`, plus intra-struct overwrite of `groupEnd[0]`. The written value is `jsvStringIteratorGetIndex(txtIt)`—a small non-negative integer bounded by the subject string length, not arbitrary attacker-controlled bytes.
- **Practical impact**: Because the overflow is fixed to a single slot immediately past `matchInfo` (adjacent local variables or compiler-generated `matchInfo` copies rather than saved return addresses) and the written value cannot encode valid 64-bit code/stack pointers or 32-bit MCU SRAM addresses (`0x20000000+`), **this bug is not practically exploitable for arbitrary code execution (RCE)**. Its real-world impact is adjacent stack variable corruption and Denial of Service (consistent with the Medium / CVSS 5.3 rating).

---

## 3. Bug 2 Deep-Dive — Signed Integer Overflow in `Storage.read()` (CVE-2026-138305)

### 3.1 Espruino Flash Storage On-Disk Architecture

Espruino's `Storage` module manages a flat flash region (or emulated `espruino.flash` file on Linux) as a contiguous sequence of aligned records. Each file starts with a **32-byte `JsfFileHeader`** ([`src/jsflash.h:27-45`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jsflash.h#L27-L45)) immediately followed by its raw payload bytes:

```c
// src/jsflash.h (RELEASE_2V29, lines 27-37)
typedef union {
  uint32_t firstChars;   // set to 0 when a file is replaced/deleted
  char c[28];            // 0-padded filename (max 28 chars)
} JsfFileName;

typedef struct {
  uint32_t size;         // low 24 bits: file size | top 8 bits: JsfFileFlags
  JsfFileName name;      // 28 bytes
} JsfFileHeader;         // 32 bytes total (8-byte aligned)
```

In flash memory, files sit back-to-back with alignment padding (`JSF_ALIGNMENT`) and unused space filled with erased `0xFF` bytes:

```text
Flash Storage Bank (contiguous memory / SPI flash)
┌──────────────────────┬────────────────┬──────────────────────┬──────────────────────┬─────────────┐
│ JsfFileHeader (32 B) │ "target" data  │ JsfFileHeader (32 B) │ "PASSWORD" data      │ Erased Flash│
│ size=4, name="target"│ "test" (4 B)   │ size=14,             │ "test12345!@#$%"     │ 0xFF 0xFF...│
│                      │                │ name="PASSWORD\0..." │                      │             │
└──────────────────────┴────────────────┴──────────────────────┴──────────────────────┴─────────────┘
                       ▲  ▲
                       │  └── addr + offset (offset = 1 → starts at "est")
                       └───── jsfFindFile("target") returns data start addr
```

Because `jsfGetFileSize(&header)` masks the bottom 24 bits (`header->size & 0x00FFFFFF`, [`src/jsflash.c:182-184`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jsflash.c#L182-L184)), `fileLen` is always a non-negative integer in `0 .. 0x00FFFFFF` (up to 16 MB).

### 3.2 Entrypoint → Sink Code Trace

Calling `require("Storage").read(name, offset, length)` invokes [`jswrap_storage_read()`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jswrap_storage.c#L131-L133), which forwards signed `int offset` and `int length` straight into [`jsfReadFile()`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jsflash.c#L1043-L1078):

```c
// src/jswrap_storage.c (RELEASE_2V29, lines 131-133)
JsVar *jswrap_storage_read(JsVar *name, int offset, int length) {
  return jsfReadFile(jsfNameFromVar(name), offset, length);
}
```

```c
// src/jsflash.c (RELEASE_2V29, lines 1043-1078)
JsVar *jsfReadFile(JsfFileName name, int offset, int length) {
  JsfFileHeader header;
  uint32_t addr = jsfFindFile(name, &header);
  if (!addr) return 0;
  // clip requested read lengths
  if (offset<0) offset=0;
  int fileLen = (int)jsfGetFileSize(&header);
  if (length<=0) length=fileLen;
  if (offset>fileLen) offset=fileLen;
  if (offset+length>fileLen) length=fileLen-offset;   // ← 32-bit signed integer overflow!
  if (length<=0) return jsvNewFromEmptyString();
  // now increment address by offset
  addr += (uint32_t)offset;
  return jsvAddressToVar(addr, (uint32_t)length);
}

JsVar* jsvAddressToVar(size_t addr, uint32_t length) {
  if (length<=0) return jsvNewFromEmptyString();
  size_t mappedAddr = jshFlashGetMemMapAddress((size_t)addr);
#ifdef SPIFLASH_BASE
  if (!mappedAddr) {
    return jsvNewFlashString((char*)(size_t)addr, (size_t)length);
  }
#endif
#ifdef LINUX
  uint32_t alignedSize = jsfAlignAddress((uint32_t)length);
  char *d = (char*)malloc(alignedSize);
  jshFlashRead(d, (size_t)addr, alignedSize);
  JsVar *v = jsvNewStringOfLength((uint32_t)length, d);
  free(d);
  return v;
#else
  return jsvNewNativeString((char*)mappedAddr, length);
#endif
}
```

### 3.3 Exact Signed Overflow & Platform Divergence

Suppose `"target"` has `fileLen = 4` (`"test"`), and the caller invokes `s.read("target", 1, 2147483647)`:

1. `offset = 1` passes `offset < 0` and `offset > fileLen` (`1 <= 4`).
2. `length = 2147483647` (`INT_MAX = 0x7FFFFFFF`) passes `length <= 0`.
3. At line 1052, `offset + length` evaluates in 32-bit signed `int`:
   ```text
   offset + length = 0x00000001 + 0x7FFFFFFF = 0x80000000 = -2147483648
   (-2147483648 > 4)  →  false
   ```
4. The clamp is skipped entirely; `length` stays `0x7FFFFFFF` (or any `length > INT_MAX - offset`), and `jsvAddressToVar(addr + 1, length)` executes with the unclamped length:
   - **On MCU boards (memory-mapped or SPI flash)**: `jsvNewNativeString((char*)mappedAddr, length)` or `jsvNewFlashString(...)` returns a zero-copy string view spanning directly past `"target"` into every subsequent `JsfFileHeader`, file body, and erased `0xFF` flash page (even into other flash regions past the storage bank).
   - **On Linux builds**: `jshFlashRead()` clamps/reads from the emulated flash backing store (`espruino.flash`) and `jsvNewStringOfLength()` fills available `JsVar` cells with the out-of-bounds flash bytes.

### 3.4 Dynamic Verification

Running the minimal reproducer against `Espruino 2v29`:

```javascript
var s = require("Storage");
s.write("target", "test");
s.write("PASSWORD", "test12345!@#$%");
var leaked = s.read("target", 1, 2147483647);
print(leaked);
```

![Espruino Bug 2 Storage.read Flash OOB Read](en/0-Day%20Analysis/images/espruino/bug2-storage-read.png)

Dissecting the captured output byte-for-byte directly validates the flash layout diagram from Section 3.1:
- `est` → bytes `1..3` of `"target"` (`"test"` starting at `offset = 1`)
- `PASSWORD` → `JsfFileHeader.name` of the immediately following file in flash (NUL padding bytes omitted/non-printable in terminal output)
- `test12345!@#$%` → payload of the `"PASSWORD"` file read across the file boundary
- `...` → subsequent erased flash bytes (`0xFF`, rendered as UTF-8 replacement glyphs by the terminal)

### 3.5 Upstream Patch Analysis (`a596a89e45`) & Variant Audit

The maintainer fixed [Issue #2776](https://github.com/espruino/Espruino/issues/2776) on November 4, 2026 in commit [`a596a89e45`](https://github.com/espruino/Espruino/commit/a596a89e45) by rewriting the addition as a subtraction:

```diff
--- a/src/jsflash.c
+++ b/src/jsflash.c
@@ -1049,7 +1049,7 @@ JsVar *jsfReadFile(JsfFileName name, int offset, int length) {
   int fileLen = (int)jsfGetFileSize(&header);
   if (length<=0) length=fileLen;
   if (offset>fileLen) offset=fileLen;
-  if (offset+length>fileLen) length=fileLen-offset;
+  if (length > fileLen-offset) length=fileLen-offset;
   if (length<=0) return jsvNewFromEmptyString();
   // now increment address by offset
   addr += (uint32_t)offset;
```

Because lines 1048–1051 enforce `0 <= offset <= fileLen` (and `fileLen <= 0x00FFFFFF`), `fileLen - offset` is guaranteed to lie in `[0, 0x00FFFFFF]` with zero risk of signed underflow or overflow.

**Variant Audit (`src/jsflash.c` & `src/jswrap_storage.c`)**:

| Function & Location | Bounds Check Pattern | Assessment |
| --- | --- | --- |
| [`jsfReadFile()`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jsflash.c#L1052) (`src/jsflash.c:1052`) | `offset + length > fileLen` *(signed `int`)* | **Vulnerable** — patched to `length > fileLen - offset` in `a596a89e45` |
| [`jsfWriteFile()`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jsflash.c#L1132) (`src/jsflash.c:1132`) | `(uint32_t)offset + (uint32_t)dLen > jsfGetFileSize(&header)` | Avoids signed `INT_MAX` wrap, but unsigned `uint32_t` addition can still wrap if `offset` approaches `UINT_MAX`; subtraction form is cleaner |
| [`jswrap_storagefile_read_internal()`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jswrap_storage.c#L712) (`src/jswrap_storage.c:712`) | `int remaining = fileLen - offset;` | Safe — already uses subtraction |

### 3.6 Threat Model & Scope

CVSS scores CVE-2026-138305 at **Low (3.3)** because Espruino's `Storage` subsystem does not isolate files between arbitrary JS scripts—any code that can call `Storage.read()` directly could normally read other filenames by name. The security boundary becomes relevant when:
- An application exposes a restricted wrapper around `Storage.read("public_file", userOffset, userLen)` that fixes the filename while letting untrusted input specify `offset` and `length`.
- On MCU builds with memory-mapped flash, reading beyond the storage partition can also expose raw flash contents outside `Storage` files (such as bootloader or firmware regions).

---

## 4. Disclosure Timeline

| Date | Event |
| --- | --- |
| 2026-10-26 | Espruino `2v29` audit started (AFL++ + ASAN fuzzing and source review) |
| 2026-10-29 | Reported Bug 1 ([Issue #2775](https://github.com/espruino/Espruino/issues/2775)) and Bug 2 ([Issue #2776](https://github.com/espruino/Espruino/issues/2776)) to Espruino maintainer |
| 2026-11-04 | Maintainer patched both issues upstream ([`54983bbe8f`](https://github.com/espruino/Espruino/commit/54983bbe8f), [`a596a89e45`](https://github.com/espruino/Espruino/commit/a596a89e45)) |
| 2026-11-29 | `CVE-2026-138304` and `CVE-2026-138305` assigned |

## References

- [Espruino Issue #2775](https://github.com/espruino/Espruino/issues/2775) & [Fix Commit `54983bbe8f`](https://github.com/espruino/Espruino/commit/54983bbe8f) (`CVE-2026-138304`)
- [Espruino Issue #2776](https://github.com/espruino/Espruino/issues/2776) & [Fix Commit `a596a89e45`](https://github.com/espruino/Espruino/commit/a596a89e45) (`CVE-2026-138305`)
- [CVE-2026-138304](https://www.cve.org/CVERecord?id=CVE-2026-138304) · [CVE-2026-138305](https://www.cve.org/CVERecord?id=CVE-2026-138305)
- [CWE-787: Out-of-bounds Write](https://cwe.mitre.org/data/definitions/787.html) · [CWE-190: Integer Overflow](https://cwe.mitre.org/data/definitions/190.html)
