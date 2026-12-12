---
title: "mujs ≤ 1.3.11 — Uncontrolled C-Stack Recursion in itflatten() (CWE-674)"
severity: High
type: CWE-674 (Uncontrolled Recursion)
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
| **Severity** | High |
| **Type** | CWE-674 (Uncontrolled Recursion) |
| **Status** | Fixed upstream ([commit `e9090f1`](https://github.com/ArtifexSoftware/mujs/commit/e9090f1829b31d4d89ea2536a67ac39cf31dba68)), CVE pending |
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

## 3. Reproduction & Measured Thresholds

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
- **Theoretical conditional RCE requires heap/stack adjacency plus an unwinding write primitive**:
  1. **Stack-into-Free-Chunk → `itnewnode()` self-frame overwrite**: On RTOSes where task stacks are carved directly out of the heap (e.g., `pvPortMalloc` in FreeRTOS without MPU stack guards), if a free heap chunk sits immediately below `stack_lo`, tuning prototype chain depth can land active `itflatten()` frames in the upper tail of the free chunk without corrupting the allocator header at its base. Once recursion stops at `obj->prototype == NULL`, unwinding invokes `itwalk()` → [`itnewnode()`](https://github.com/ArtifexSoftware/mujs/blob/1.3.11/jsproperty.c#L244-L250) → `js_malloc()` and copies an attacker-controlled JS property name (`memcpy(node->name, name, strlen(name) + 1)`) across the live `itflatten()` stack frame (constrained to valid UTF-8 and no embedded NUL bytes, though the trailing `\x00` can populate a zero MSB).
  2. **Adjacent RTOS TCB stack-pointer pivot**: If another task's TCB sits directly below `stack_lo`, overwriting `pxTopOfStack` with an `obj` pointer (`js_Object *`) could redirect context restoration on the next scheduler switch into attacker-controlled object fields (such as `u.s.shrstr[16]` or `u.number`).
- **Practical verdict**: Across real-world desktop, mobile, and Linux-based embedded deployments of MuJS/MuPDF (all of which enforce MMU guard pages), the realistic impact remains **Availability (DoS)**. Control-flow hijacking is restricted strictly to specialized guard-less bare-metal/RTOS builds with deterministic heap-stack layout adjacency.

## Timeline

| Date | Event |
| --- | --- |
| 2026-11-02 | Vulnerability identified during `mujs` audit |
| 2026-11-16 | Reported via Ghostscript Bugzilla ([Bug #710066](https://bugs.ghostscript.com/show_bug.cgi?id=710066)) |
| 2026-11-18 | Fixed upstream in commit [`e9090f1`](https://github.com/ArtifexSoftware/mujs/commit/e9090f1829b31d4d89ea2536a67ac39cf31dba68) |
| 2026-11-24 | VulDB submission (CVE pending) |

## References

- [Ghostscript Bug #710066](https://bugs.ghostscript.com/show_bug.cgi?id=710066)
- [Upstream fix commit `e9090f1`](https://github.com/ArtifexSoftware/mujs/commit/e9090f1829b31d4d89ea2536a67ac39cf31dba68)
- [CWE-674: Uncontrolled Recursion](https://cwe.mitre.org/data/definitions/674.html)
