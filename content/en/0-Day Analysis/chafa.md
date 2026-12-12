---
title: "Chafa v1.18.1 — 32-bit Signed Integer Overflow to Heap OOB Write in Sixel Canvas"
severity: High
type: CWE-190 (Integer Overflow) → CWE-122 (Heap-based Buffer Overflow)
affected_component: "libchafa / chafa CLI — chafa-sixel-canvas.c"
affected_version: "≤ 1.18.1"
patched_version: "1.18.2"
affected_file: chafa/internal/chafa-sixel-canvas.c
affected_function: "build_sixel_row_worker() (line 387)"
reporter: Hyeontaek Lim (Captainjack)
date: 2026-04-14
lang: en
tags:
  - 0-day
  - chafa
  - integer-overflow
  - heap-overflow
---

| | |
| --- | --- |
| **Severity** | High |
| **Type** | CWE-190 (Integer Overflow) → CWE-122 (Heap-based Buffer Overflow) |
| **Affected** | `libchafa` / `chafa` ≤ 1.18.1 |
| **Patched** | 1.18.2 ([v1.18.2 release](https://github.com/hpjansson/chafa/releases/tag/1.18.2)) |
| **Affected file** | `chafa/internal/chafa-sixel-canvas.c` → `build_sixel_row_worker()` (line 387) |
| **Status** | Patched upstream, CVE pending |

## Executive Summary

In Chafa ≤ `1.18.1`, `build_sixel_row_worker()` computes the heap output buffer size for Sixel ANSI encoding in 32-bit signed `gint` arithmetic before implicitly widening the result to 64-bit `gsize` in `g_malloc()`. Because `chafa_canvas_config_set_geometry()` enforces no upper bound on `width`, passing a large canvas width causes `256 * (ctx->sixel_canvas->width + 5) * n_sixel_rows + 1` to wrap in 32-bit signed arithmetic—either sign-extending to an ~18 EB allocation abort (DoS) or wrapping past `2^32` into a tiny positive size (e.g., `513` bytes) while `build_sixel_row_ansi()` writes gigabytes of Sixel commands past the heap chunk.

Chafa `v1.18.2` fixed this bug alongside a broader family of 32-bit dimension multiplications across `chafa-sixel-canvas.c`, `chafa-indexed-image.c`, `chafa-canvas.c`, and `chafa-iterm2-canvas.c`.

---

## 1. Target Internals: Sixel Pipeline & Multi-Threaded Batching

### How Chafa Encodes Sixel Graphics

DEC Sixel encodes raster graphics in horizontal bands of **6 vertical pixels** (`SIXEL_CELL_HEIGHT = 6`). For each 6-pixel band and each active palette pen (`0..255`), the encoder emits pen selection (`#<pen>`), 6-bit pixel bitmasks encoded as printable ASCII (`0x3F + bitmask`, range `?`..`~`), RLE runs (`!<count><char>`), carriage returns (`$`) between pens, and graphics newlines (`-`) between bands.

In [`chafa_sixel_canvas_build_ansi()`](https://github.com/hpjansson/chafa/blob/1.18.1/chafa/internal/chafa-sixel-canvas.c#L482-L510), Chafa splits the image height into horizontal batches and dispatches them across its worker thread pool:

```c
// chafa/internal/chafa-sixel-canvas.c (v1.18.1, lines 499-507)
ctx.sixel_canvas = sixel_canvas;
ctx.ptenc = &ptenc;

build_sixel_palette (sixel_canvas, &ptenc);   // writes palette RGB to a fixed stack buffer

chafa_process_batches (&ctx,
                       (GFunc) build_sixel_row_worker,
                       (GFunc) build_sixel_row_post,
                       sixel_canvas->image->height,
                       chafa_get_n_actual_threads (),
                       SIXEL_CELL_HEIGHT);
```

Each worker (`build_sixel_row_worker`) independently allocates a worst-case scratch buffer `sixel_ansi` sized for `n_sixel_rows` bands × up to 256 palette pens × `(width + 5)` bytes per pass, writes encoded Sixel sequences into `sixel_ansi`, and hands the completed buffer to `build_sixel_row_post()` for sequential output.

---

## 2. Entrypoint → Sink Walkthrough

### Step 1: Unclamped Geometry Entrypoint ([`chafa-canvas-config.c:210-219`](https://github.com/hpjansson/chafa/blob/1.18.1/chafa/chafa-canvas-config.c#L210-L219))

```c
// chafa/chafa-canvas-config.c (v1.18.1, lines 210-219)
void
chafa_canvas_config_set_geometry (ChafaCanvasConfig *config, gint width, gint height)
{
    g_return_if_fail (config != NULL);
    g_return_if_fail (config->refs > 0);
    g_return_if_fail (width > 0);
    g_return_if_fail (height > 0);

    config->width = width;
    config->height = height;
}
```

Neither the CLI `--size` parser nor `chafa_canvas_config_set_geometry()` clamps `width` or `height` to a safe maximum, so an arbitrary positive 32-bit `gint` flows straight into `sixel_canvas->width`.

### Step 2: 32-Bit Signed Multiplication Before `g_malloc()` ([`chafa-sixel-canvas.c:375-406`](https://github.com/hpjansson/chafa/blob/1.18.1/chafa/internal/chafa-sixel-canvas.c#L375-L406))

```c
// chafa/internal/chafa-sixel-canvas.c (v1.18.1, lines 375-406)
static void
build_sixel_row_worker (ChafaBatchInfo *batch, const BuildSixelsCtx *ctx)
{
    SixelRow srow;
    gchar *sixel_ansi, *p;
    gint n_sixel_rows;
    gint i;

    n_sixel_rows = (batch->n_rows + SIXEL_CELL_HEIGHT - 1) / SIXEL_CELL_HEIGHT;
    srow.data = g_malloc (sizeof (SixelData) * ctx->sixel_canvas->width);
    chafa_bitfield_init (&srow.filter_bits, ((ctx->sixel_canvas->width + FILTER_BANK_WIDTH - 1) / FILTER_BANK_WIDTH) * 256);

    sixel_ansi = p = g_malloc (256 * (ctx->sixel_canvas->width + 5) * n_sixel_rows + 1);

    for (i = 0; i < n_sixel_rows; i++)
    {
        ...
        p = build_sixel_row_ansi (ctx->sixel_canvas, &srow, p, ...);
        if (!is_global_last_row)
            *(p++) = '-';
    }
```

Contrast line 384 with line 387:
- **Line 384**: `sizeof (SixelData)` has type `size_t` (`gsize`), promoting the multiplication to 64-bit unsigned.
- **Line 387**: Every operand (`256`, `ctx->sixel_canvas->width`, `5`, `n_sixel_rows`, `1`) is a 32-bit signed `int`/`gint`. The full arithmetic evaluates in 32-bit signed space and only widens to `gsize` on the function call boundary to `g_malloc()`.

### Step 3: Exact Overflow Regimes (`n_sixel_rows = 2`, factor `256 * 2 = 512`)

| Scenario | `width` | Mathematical Value | 32-bit Signed Result | Widened `gsize` passed to `g_malloc()` | Effect |
| --- | ---: | ---: | ---: | --- | --- |
| Normal | `1,000` | `514,561` | `514,561` | `514,561` B | Safe |
| Negative wrap | `4,200,000` | `2,150,402,561` | `-2,144,564,735` | `0xFFFFFFFF802C0A01` (~18 EB) | Immediate OOM abort (DoS) |
| Positive wrap | `8,388,604` (`2^23 - 4`) | `4,294,967,809` (`2^32 + 513`) | `513` | **`513` B** | **Heap OOB write** (`build_sixel_row_ansi` writes past 513 B chunk) |

### Data Written Past the Chunk

`build_sixel_row_ansi()` writes exclusively printable ASCII Sixel grammar bytes into `sixel_ansi` (distinct from `build_sixel_palette()`, which writes RGB palette definitions into its own stack buffer):

| Token | Byte range | Origin in `build_sixel_row_ansi()` |
| --- | --- | --- |
| `$` | `0x24` | Carriage return between color passes |
| `-` | `0x2D` | Graphics newline between 6-pixel bands |
| `#<pen>` | `0x23`, `'0'..'9'` | Palette pen index `0..255` (`format_pen()`) |
| `!<n>` | `0x21`, `'0'..'9'` | RLE repeat count (`format_schar_reps()`) |
| `?`–`~` | `0x3F..0x7E` | 6-bit pixel bitmasks (`0x3F + bits`) from quantized input image |

---

## 3. Reproduction Overview

Compile Chafa `v1.18.1` with AddressSanitizer enabled:

```bash
./autogen.sh
CFLAGS="-fsanitize=address -g -O0" LDFLAGS="-fsanitize=address" ./configure
make -j$(nproc)
```

Invoking `chafa --format sixel --size <wrapped-width>x12 <image>` triggers an AddressSanitizer `heap-buffer-overflow WRITE` inside `build_sixel_row_ansi()`. *(Exact PoC generator withheld pending CVE assignment.)*

---

## 4. Patch Analysis (v1.18.2) & Sibling-Canvas Variant Audit

Chafa [`v1.18.2`](https://github.com/hpjansson/chafa/compare/1.18.1...1.18.2) treated this as a codebase-wide 32-bit dimension-overflow class and promoted operands to `gsize` across multiple renderers:

```diff
--- a/chafa/internal/chafa-sixel-canvas.c (v1.18.1)
+++ b/chafa/internal/chafa-sixel-canvas.c (v1.18.2)
@@ -381,10 +381,10 @@ build_sixel_row_worker (ChafaBatchInfo *batch, const BuildSixelsCtx *ctx)
     n_sixel_rows = (batch->n_rows + SIXEL_CELL_HEIGHT - 1) / SIXEL_CELL_HEIGHT;
-    srow.data = g_malloc (sizeof (SixelData) * ctx->sixel_canvas->width);
+    srow.data = g_malloc (sizeof (SixelData) * (gsize) ctx->sixel_canvas->width);
     chafa_bitfield_init (&srow.filter_bits, ((ctx->sixel_canvas->width + FILTER_BANK_WIDTH - 1) / FILTER_BANK_WIDTH) * 256);

-    sixel_ansi = p = g_malloc (256 * (ctx->sixel_canvas->width + 5) * n_sixel_rows + 1);
+    sixel_ansi = p = g_malloc (256 * ((gsize) ctx->sixel_canvas->width + 5) * n_sixel_rows + 1);
```

| File & Lines | Vulnerable v1.18.1 Expression | v1.18.2 Status |
| --- | --- | --- |
| [`chafa-sixel-canvas.c:384,387,396`](https://github.com/hpjansson/chafa/blob/1.18.1/chafa/internal/chafa-sixel-canvas.c#L384-L397) | `256 * (width + 5) * n_sixel_rows + 1`, `image->width * row` | Patched with `(gsize)` casts |
| [`chafa-indexed-image.c:84,161,384,539`](https://github.com/hpjansson/chafa/blob/1.18.1/chafa/internal/chafa-indexed-image.c#L81-L86) | `dest_width * first_row`, `dest_width * dest_height` | Patched with `(gsize)` casts |
| [`chafa-canvas.c:1452,1552,1952`](https://github.com/hpjansson/chafa/blob/1.18.1/chafa/chafa-canvas.c#L1452) | `config.width * config.height`, `y * width + x` | Patched with `(gsize)` casts |
| [`chafa-iterm2-canvas.c:123`](https://github.com/hpjansson/chafa/blob/1.18.1/chafa/internal/chafa-iterm2-canvas.c#L123) | `width * height * sizeof (guint32)` (left-to-right `gint * gint`) | Updated in `v1.18.2` |
| [`chafa-sixel-canvas.c:385`](https://github.com/hpjansson/chafa/blob/1.18.2/chafa/internal/chafa-sixel-canvas.c#L385) | `((width + FILTER_BANK_WIDTH - 1) / FILTER_BANK_WIDTH) * 256` | Still 32-bit `gint` *(requires much larger `width` due to division)* |

**Defense-in-depth note**: Casting to `gsize` eliminates 32-bit wraparound on 64-bit platforms (`sizeof(gsize) == 8`), while on 32-bit builds `gsize` remains 32-bit; clamping maximum geometry in `chafa_canvas_config_set_geometry()` provides architecture-independent protection.

---

## 5. Exploitability Assessment

- **Required attack surface**: An attacker must control the output canvas geometry (`--size` or `chafa_canvas_config_set_geometry()`), not merely an image file—applicable to preview wrappers, thumbnailers, or web services forwarding user dimensions to `libchafa`.
- **Practical RCE constraints**: The overflow is a **wild, linear write** (continuing for megabytes/gigabytes until hitting an unmapped page) restricted strictly to printable ASCII bytes (`0x21..0x7E`, no NULs or raw binary addresses). On modern 64-bit Linux with glibc hardening and ASLR, **this is not practically viable for reliable standalone RCE**. The realistic impact is Denial of Service (OOM or heap-corruption crash), though because `build_sixel_row_worker()` executes concurrently across threads sharing a heap arena, adjacent worker objects can be corrupted before the thread hits an unmapped page.

## Timeline

| Date | Event |
| --- | --- |
| 2026-04-14 | Vulnerability reported |
| 2026-04 | Fixed in Chafa `v1.18.2` |
| TBD | CVE assignment pending |

## References

- [Chafa v1.18.1 → v1.18.2 Compare](https://github.com/hpjansson/chafa/compare/1.18.1...1.18.2)
- [Chafa v1.18.2 Release](https://github.com/hpjansson/chafa/releases/tag/1.18.2)
- [CWE-190: Integer Overflow or Wraparound](https://cwe.mitre.org/data/definitions/190.html)
- [CWE-122: Heap-based Buffer Overflow](https://cwe.mitre.org/data/definitions/122.html)
