---
title: "mujs ≤ 1.3.11 — Uncontrolled C-Stack Recursion in itflatten() (CVE-2026-150743)"
severity: Medium
type: CWE-674 (Uncontrolled Recursion)
cve: CVE-2026-150743
affected_component: "mujs / MuPDF — jsproperty.c"
affected_version: "≤ 1.3.11"
patched_version: "Commit e9090f1 (2026-11-18)"
affected_file: jsproperty.c
affected_function: "itflatten() (line 266)"
reporter: Hyeontaek Lim (Captainjack)
date: 2026-11-02
lang: en
tags:
  - 0-day
  - mujs
  - mupdf
  - stack-exhaustion
---

| | |
| --- | --- |
| **Severity** | Medium (DoS) |
| **Type** | CWE-674 (Uncontrolled Recursion) |
| **CVE / VDB** | [CVE-2026-150743](https://www.cve.org/CVERecord?id=CVE-2026-150743) / [VDB-457105](https://vuldb.com/vuln/457105) |
| **Status** | Fixed upstream ([commit `e9090f1`](https://github.com/ArtifexSoftware/mujs/commit/e9090f1829b31d4d89ea2536a67ac39cf31dba68)) |
| **Affected** | `mujs` ≤ 1.3.11 (embedded in MuPDF & Sumatra PDF) |
| **Affected file** | `jsproperty.c` → `itflatten()` (line 266) |
| **Impact** | Denial of Service (native stack exhaustion / SIGSEGV) |
| **Attack vector** | Crafted JavaScript or PDF with embedded JavaScript (via MuPDF) |
| **Reference** | [Ghostscript Bug #710066](https://bugs.ghostscript.com/show_bug.cgi?id=710066) |

## Executive Summary

In `mujs` ≤ `1.3.11`—the lightweight C JavaScript interpreter embedded in **MuPDF** and **Sumatra PDF**—`itflatten()` recursively traverses an object's prototype chain without any depth check. Because JavaScript code can build an arbitrarily long prototype chain iteratively via `Object.create()` (never touching the JS call stack limit `JS_ENVLIMIT`), enumerating the object with `for-in` drives unbounded native C recursion in `itflatten()`, exhausting the OS stack and crashing the host process (`SIGSEGV`).

A codebase-wide audit of all six `->prototype` walkers in `mujs` confirms `itflatten()` was the sole unbounded recursive path. Artifex resolved [Bug #710066](https://bugs.ghostscript.com/show_bug.cgi?id=710066) in commit [`e9090f1`](https://github.com/ArtifexSoftware/mujs/commit/e9090f1829b31d4d89ea2536a67ac39cf31dba68) by converting `itflatten()` to an iterative `while (obj)` loop.

---

## 1. Target Internals: `js_Object`, AA-Tree Properties & Prototype Chains

In [`jsi.h:370-438`](https://github.com/ArtifexSoftware/mujs/blob/1.3.11/jsi.h#L370-L438), `mujs` represents every JavaScript object with two distinct data structures:

```c
// jsi.h (mujs v1.3.11, lines 370-376, 424-438)
struct js_Object {
    enum js_Class type;
    int extensible;
    js_Property *properties;   // balanced AA-tree of own properties (height O(log P))
    int count;
    js_Object *prototype;      // singly linked list of parent prototypes (length O(N))
    ...
};

struct js_Property {
    js_Property *left, *right;
    int level;                 // AA-tree balancing level
    int atts;
    js_Value value;
    js_Object *getter, *setter;
    char name[1];
};

struct js_Iterator {
    js_Iterator *next;
    char name[1];
};
```

```text
js_Object prototype chain (unbalanced singly linked list — depth N)
┌─────────────┐   prototype   ┌─────────────┐   prototype        ┌─────────────┐
│  obj_N      ├──────────────►│  obj_(N-1)  ├──────────────► ... │  obj_0      ├──► NULL
└──────┬──────┘               └──────┬──────┘                    └──────┬──────┘
       │ properties                  │ properties                       │ properties
       ▼                             ▼                                  ▼
   AA-tree O(log P)              AA-tree O(log P)                   AA-tree O(log P)
```

This asymmetry is the core of the bug: `properties` is self-balancing (`O(log P)` depth), whereas `prototype` is an arbitrary-length linked list (`O(N)` depth).

---

## 2. Entrypoint → Sink Walkthrough

When a `for (var k in o)` loop runs (`OP_ITERATOR`), `mujs` calls [`jsV_newiterator(J, obj, 0)`](https://github.com/ArtifexSoftware/mujs/blob/1.3.11/jsproperty.c#L276-L289), which dispatches to [`itflatten()`](https://github.com/ArtifexSoftware/mujs/blob/1.3.11/jsproperty.c#L252-L274):

```c
// jsproperty.c (mujs v1.3.11, lines 252-274)
static js_Iterator *itwalk(js_State *J, js_Iterator *iter, js_Property *prop, js_Object *seen)
{
    if (prop->right != &sentinel)
        iter = itwalk(J, iter, prop->right, seen);
    if (!(prop->atts & JS_DONTENUM)) {
        if (!seen || !jsV_getenumproperty(J, seen, prop->name)) {
            iter = itnewnode(J, prop->name, iter);
        }
    }
    if (prop->left != &sentinel)
        iter = itwalk(J, iter, prop->left, seen);
    return iter;
}

static js_Iterator *itflatten(js_State *J, js_Object *obj)
{
    js_Iterator *iter = NULL;
    if (obj->prototype)
        iter = itflatten(J, obj->prototype);   // non-tail C recursion over O(N) chain
    if (obj->properties != &sentinel)
        iter = itwalk(J, iter, obj->properties, obj->prototype);
    return iter;
}
```

Why the compiler cannot optimize this away:
1. `itflatten()` performs work (`itwalk()`) **after** the recursive call `itflatten(J, obj->prototype)` returns, so tail-call optimization (TCO) is impossible.
2. Every link in `obj->prototype` pushes a fresh native stack frame (`~40 B` at `-O0`, `~14 B/step` averaged under `-O2` unrolling) until the stack pointer crosses the OS guard page.

### Comparison with Existing Guards in `mujs`

| Subsystem | Guard Macro (`jsi.h` / `regexp.c`) | Limit | Protected? |
| --- | --- | --- | --- |
| Value stack | `JS_STACKSIZE` | 4096 | Yes |
| JS call stack | `JS_ENVLIMIT` | 1024 | Yes |
| Parser AST recursion | `JS_ASTLIMIT` | 400 | Yes |
| Regex recursion | `REG_MAXREC` | 4096 | Yes |
| **Prototype flattening** | **`itflatten()`** | **None** | **No** |

---

## 3. Discovery (libFuzzer) & Reproduction Thresholds

Because `mujs` ships without an in-repo fuzz harness and is not enrolled in OSS-Fuzz, I wrote a minimal `libFuzzer` target exercising `js_dostring()` under ASAN:

```c
// fuzz_eval.c — custom libFuzzer harness for mujs
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "mujs.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1 || size > 8192) return 0;
    char *code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = 0;

    js_State *J = js_newstate(NULL, NULL, 0);
    if (J) {
        js_dostring(J, code);
        js_freestate(J);
    }
    free(code);
    return 0;
}
```

Fuzzing surfaced an ASAN `stack-overflow` inside `itflatten()` (`jsproperty.c:269-270`), which reduced to a 4-line deterministic PoC:

```javascript
var o = {};
for (var i = 0; i < 200000; i++)
    o = Object.create(o);

for (var k in o) {}  // OP_ITERATOR -> jsV_newiterator() -> itflatten() -> SIGSEGV
```

| Build (Linux 8 MB default stack) | Frame footprint | Approx. crash depth | Notes |
| --- | --- | --- | --- |
| `mujs` standalone (`-O0`) | ~40 B / frame | ~176,000 | Direct unoptimized recursion |
| `MuPDF` (`-O2`) | ~56 B / 4 steps | ~530,000 | GCC 4× recursion unrolling |
| ASAN build | Expanded frames | ~100,000 | Sanitizer redzones enlarge stack frames |

---

## 4. Patch Analysis (`e9090f1`) & Codebase-Wide Variant Audit

Artifex patched [Bug #710066](https://bugs.ghostscript.com/show_bug.cgi?id=710066) in commit [`e9090f1`](https://github.com/ArtifexSoftware/mujs/commit/e9090f1829b31d4d89ea2536a67ac39cf31dba68) by replacing the recursive descent with a `while (obj)` loop:

```diff
--- a/jsproperty.c
+++ b/jsproperty.c
@@ -273,10 +273,11 @@ static js_Iterator *itwalk(js_State *J, js_Iterator *iter, js_Property *prop, js
 static js_Iterator *itflatten(js_State *J, js_Object *obj)
 {
     js_Iterator *iter = NULL;
-    if (obj->prototype)
-        iter = itflatten(J, obj->prototype);
-    if (obj->properties != &sentinel)
-        iter = itwalk(J, iter, obj->properties, obj->prototype);
+    while (obj) {
+        if (obj->properties != &sentinel)
+            iter = itwalk(J, iter, obj->properties, obj->prototype);
+        obj = obj->prototype;
+    }
     return iter;
 }
```

### Variant Audit: All `->prototype` Walkers in `mujs v1.3.11`

| File & Line | Function | Traversal Pattern | Stack Depth |
| --- | --- | --- | --- |
| [`jsproperty.c:193`](https://github.com/ArtifexSoftware/mujs/blob/1.3.11/jsproperty.c#L186-L195) | `jsV_getproperty()` | Iterative `do { ... obj = obj->prototype; } while (obj)` | `O(1)` |
| [`jsproperty.c:216`](https://github.com/ArtifexSoftware/mujs/blob/1.3.11/jsproperty.c#L210-L218) | `jsV_getenumproperty()` | Iterative `do { ... obj = obj->prototype; } while (obj)` | `O(1)` |
| [`jsobject.c:90`](https://github.com/ArtifexSoftware/mujs/blob/1.3.11/jsobject.c#L82-L93) | `Op_isPrototypeOf()` | Iterative `while (V)` | `O(1)` |
| [`jsvalue.c:592`](https://github.com/ArtifexSoftware/mujs/blob/1.3.11/jsvalue.c#L585-L595) | `jsV_instanceof()` | Iterative `while (V)` | `O(1)` |
| [`jsgc.c:100-101`](https://github.com/ArtifexSoftware/mujs/blob/1.3.11/jsgc.c#L56-L102) | `jsG_scanobject()` → `jsG_markobject()` | Non-recursive gray worklist (`J->gcroot`) | `O(1)` |
| [`jsproperty.c:269`](https://github.com/ArtifexSoftware/mujs/blob/1.3.11/jsproperty.c#L266-L274) | **`itflatten()`** | **Direct recursion → patched to `while (obj)`** | **`O(N)` → `O(1)`** |

Post-patch, `itwalk()` remains recursive, which is bounded because `obj->properties` is a balanced AA-tree (`O(log P)`), and shadowing deduplication calls the iterative `jsV_getenumproperty()`.

---

## 5. Exploitability Assessment

### Standard OS Targets (Linux, macOS, Windows, Android / Linux-based MuPDF)

- **Not exploitable for RCE (deterministic DoS only).**
- Each `itflatten()` recursion step moves the stack pointer by only **24–48 bytes** (`sub $0x20, %rsp` + saved `%rbp` + return address = 48 B at `-O0`, or 24–32 B at `-O3`). Unlike Stack Clash primitives that jump over guard mappings via large `alloca()`/VLA allocations, a fixed 48-byte stride cannot skip a 4 KB–1 MB OS guard page. The process deterministically faults with `SIGSEGV` before touching any adjacent writable segment.
- In **MuPDF** and downstream PDF viewers (e.g., Sumatra PDF), opening a crafted PDF with embedded JavaScript immediately crashes the viewer.

### Guard-Page-Less Embedded / RTOS Targets (Bare-Metal, FreeRTOS without MPU)

- **Naive return-address overwrite by `itflatten()` frames alone does not yield RCE**: each pushed frame contains only non-attacker-controlled engine values — fixed return address inside `itflatten`, saved frame pointer, `js_State *J`, `js_Object *obj`, and `iter = NULL`. Because `obj + 0` begins with `enum js_Class type` rather than attacker-chosen machine code, colliding a frame onto an adjacent task's saved `LR` produces a crash rather than direct shellcode execution.
- **Unwinding write primitive (`Stack-into-Heap` → `itnewnode()` self-frame overwrite)**:
  - On bare-metal/RTOS layouts where the heap grows upward toward a guard-less descending stack (or where a task stack sits immediately above an available heap region), tuning prototype chain depth allows `itflatten()` frames to descend into heap memory and stop cleanly at `obj->prototype == NULL`.
  - During unwinding, `itwalk()` invokes [`itnewnode()`](https://github.com/ArtifexSoftware/mujs/blob/1.3.11/jsproperty.c#L244-L250) → `js_malloc()` and copies attacker-controlled JS property names (`memcpy(node->name, name, strlen(name) + 1)`) directly across the overlapping active `itflatten()` stack frames (subject to valid UTF-8 / no embedded NUL constraints, though the trailing `\x00` can populate a zero MSB).
  - Separately, if an adjacent RTOS TCB sits below `stack_lo`, overwriting `pxTopOfStack` with an `obj` pointer (`js_Object *`) could pivot context restoration into attacker-controlled object fields.

#### Experimental Validation (QEMU ARM Cortex-M3, `mps2-an385`, No MPU)

To test whether `itnewnode()` heap allocations actually collide with and overwrite live `itflatten()` `LR` slots when guard pages are absent, I built `mujs` on **QEMU `mps2-an385` (ARM Cortex-M3)** using a single-SRAM `newlib _sbrk` heap-below-stack layout with MPU disabled, triggering pure JavaScript (`depth = 2000`, 1 property with a 40-byte controlled name per object):

```text
Low Address                                           High Address
┌───────────────────┬────────────────────────┬───────────────────┐
│ Heap (newlib sbrk)│ ← collision (no MPU) → │ Stack (grows ↓)   │
│ grows ↑           │                        │ itflatten() frames│
└───────────────────┴────────────────────────┴───────────────────┘
```

Observed diagnostic output from the Cortex-M3 HardFault handler:

```text
=== HARDFAULT ===
MSP=0x2005FEC8
sbrk_max=0x20060000
sbrk_cross=1
R0=0x200288A8 R1=0xA3696690 R2=0x41414141 R3=0x00000001
R12=0x836BEE35 LR=0x00000E5B PC=0x0001A90A PSR=0x61000200

>>> R2=0x41414141 CONTAINS PROPERTY NAME BYTES! <<<

--- PROP-IN-LR SCAN (itflatten frames, 16B stride) ---
  FOUND @0x2005005C LR=0x42424242 (PROP BYTES!)
  FOUND @0x2005006C LR=0x46464646 (PROP BYTES!)
  FOUND @0x2005007C LR=0x4A4A4A4A (PROP BYTES!)
Result: 1221/4080 potential LR slots contain property name bytes
```

Varying the JS property name pattern produced a direct 1:1 correlation in the faulting address (`"AAAA"` → `0x41414141`, `"BBBB"` → `0x42424242`, `"CCCC"` → `0x43434343`), confirming that `itnewnode()` overwrites active `itflatten()` return-address slots in a guard-less single-SRAM `_sbrk` configuration.

- **Scope caveats & practical verdict**:
  - The Cortex-M3 test relied on a **`newlib _sbrk` single-SRAM heap-stack layout with no MPU guard**. Typical FreeRTOS deployments using static-array heaps (`heap_1`–`heap_5`) or hardware MPU stack guards do not exhibit `_sbrk` collision, and end-to-end deterministic shellcode execution under UTF-8/NUL byte restrictions was not pursued further.
  - Across real-world desktop, mobile, and Linux-based embedded deployments of MuJS/MuPDF (all of which enforce MMU guard pages), the realistic impact remains **Availability (DoS)**. Control-flow corruption is restricted strictly to specialized guard-less bare-metal/RTOS builds with overlapping heap-stack memory layout.

## Timeline

| Date | Event |
| --- | --- |
| 2026-11-02 | Vulnerability identified during `mujs` audit |
| 2026-11-16 | Reported via Ghostscript Bugzilla ([Bug #710066](https://bugs.ghostscript.com/show_bug.cgi?id=710066)) |
| 2026-11-18 | Fixed upstream in commit [`e9090f1`](https://github.com/ArtifexSoftware/mujs/commit/e9090f1829b31d4d89ea2536a67ac39cf31dba68) |
| 2026-11-24 | Submitted to VulDB (`#1115409`) |
| 2026-12-13 | **CVE-2026-150743** assigned ([VDB-457105](https://vuldb.com/vuln/457105)) |

## References

- [CVE-2026-150743](https://www.cve.org/CVERecord?id=CVE-2026-150743) · [VulDB VDB-457105](https://vuldb.com/vuln/457105)
- [Ghostscript Bug #710066](https://bugs.ghostscript.com/show_bug.cgi?id=710066)
- [Upstream fix commit `e9090f1`](https://github.com/ArtifexSoftware/mujs/commit/e9090f1829b31d4d89ea2536a67ac39cf31dba68)
- [CWE-674: Uncontrolled Recursion](https://cwe.mitre.org/data/definitions/674.html)
