---
title: "Chafa v1.18.1 — Sixel 캔버스 32비트 부호 있는 정수 오버플로 → Heap OOB Write"
severity: High
type: CWE-190 (Integer Overflow) → CWE-122 (Heap-based Buffer Overflow)
affected_component: "libchafa / chafa CLI — chafa-sixel-canvas.c"
affected_version: "≤ 1.18.1"
patched_version: "1.18.2"
affected_file: chafa/internal/chafa-sixel-canvas.c
affected_function: "build_sixel_row_worker() (line 387)"
reporter: Hyeontaek Lim (Captainjack)
date: 2026-04-14
lang: ko
tags:
  - 0-day
  - chafa
  - integer-overflow
  - heap-overflow
---

| | |
| --- | --- |
| **심각도** | High |
| **유형** | CWE-190 (Integer Overflow) → CWE-122 (Heap-based Buffer Overflow) |
| **영향 버전** | `libchafa` / `chafa` ≤ 1.18.1 |
| **패치 버전** | 1.18.2 ([v1.18.2 릴리스](https://github.com/hpjansson/chafa/releases/tag/1.18.2)) |
| **취약 파일** | `chafa/internal/chafa-sixel-canvas.c` → `build_sixel_row_worker()` (line 387) |
| **상태** | 업스트림 패치 완료, CVE 대기 중 |

## 요약

Chafa ≤ `1.18.1`의 `build_sixel_row_worker()`는 Sixel ANSI 출력 버퍼 크기를 32비트 부호 있는 `gint`로 계산한 뒤 `g_malloc()`의 64비트 `gsize` 인자로 넘긴다. `chafa_canvas_config_set_geometry()`에 `width` 상한 검사가 없으므로 큰 너비를 전달하면 `256 * (ctx->sixel_canvas->width + 5) * n_sixel_rows + 1`이 32비트에서 오버플로해 음수 래핑(OOM 중단) 또는 `2^32` 초과 작은 양수 래핑(513바이트 과소 할당 후 대규모 Heap OOB Write)으로 이어진다.

Chafa `v1.18.2`에서 이 결함과 함께 여러 렌더러 전반의 32비트 크기 곱셈이 `(gsize)` 승격으로 일괄 패치되었다.

---

## 1. 타겟 내부 구조: Sixel 인코딩과 멀티스레드 배치 처리

DEC Sixel은 이미지를 **세로 6픽셀 밴드**(`SIXEL_CELL_HEIGHT = 6`) 단위로 쪼개 팔레트 펜(`#<pen>`), 6비트 픽셀 비트마스크(`?`..`~`), RLE(`!<count><char>`), 줄바꿈(`$`/`-`)으로 인코딩한다.

[`chafa_sixel_canvas_build_ansi()`](https://github.com/hpjansson/chafa/blob/1.18.1/chafa/internal/chafa-sixel-canvas.c#L482-L510)는 팔레트 헤더(`build_sixel_palette()`)를 먼저 기록한 뒤, 이미지 높이를 배치로 분할해 워커 스레드 풀에 `build_sixel_row_worker()`를 분배한다.

```c
// chafa/internal/chafa-sixel-canvas.c (v1.18.1, lines 499-507)
ctx.sixel_canvas = sixel_canvas;
ctx.ptenc = &ptenc;

build_sixel_palette (sixel_canvas, &ptenc);

chafa_process_batches (&ctx,
                       (GFunc) build_sixel_row_worker,
                       (GFunc) build_sixel_row_post,
                       sixel_canvas->image->height,
                       chafa_get_n_actual_threads (),
                       SIXEL_CELL_HEIGHT);
```

각 워커는 `n_sixel_rows` × 최대 256색 × `(width + 5)` 크기의 최악 조건 출력 버퍼 `sixel_ansi`를 힙에 할당해 인코딩 결과를 채운 뒤 `build_sixel_row_post()`로 넘긴다.

---

## 2. 진입점 → 취약 지점 단계별 추적

### 1단계: 상한 검증 없는 지오메트리 진입점 ([`chafa-canvas-config.c:210-219`](https://github.com/hpjansson/chafa/blob/1.18.1/chafa/chafa-canvas-config.c#L210-L219))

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

### 2단계: `g_malloc()` 직전 32비트 부호 있는 곱셈 ([`chafa-sixel-canvas.c:375-406`](https://github.com/hpjansson/chafa/blob/1.18.1/chafa/internal/chafa-sixel-canvas.c#L375-L406))

```c
// chafa/internal/chafa-sixel-canvas.c (v1.18.1, lines 375-406)
    n_sixel_rows = (batch->n_rows + SIXEL_CELL_HEIGHT - 1) / SIXEL_CELL_HEIGHT;
    srow.data = g_malloc (sizeof (SixelData) * ctx->sixel_canvas->width);
    chafa_bitfield_init (&srow.filter_bits, ((ctx->sixel_canvas->width + FILTER_BANK_WIDTH - 1) / FILTER_BANK_WIDTH) * 256);

    sixel_ansi = p = g_malloc (256 * (ctx->sixel_canvas->width + 5) * n_sixel_rows + 1);
```

384행은 `sizeof(SixelData)`가 `size_t`라 64비트로 승격되지만, 387행은 모든 피연산자가 32비트 `int`/`gint`여서 32비트 오버플로 후 `gsize`로 확장된다.

### 3단계: 오버플로 구간 비교 (`n_sixel_rows = 2`, 배수 `512`)

| 시나리오 | `width` | 수학적 값 | 32비트 signed 결과 | `g_malloc()` 전달 `gsize` | 결과 |
| --- | ---: | ---: | ---: | --- | --- |
| 정상 | `1,000` | `514,561` | `514,561` | `514,561` B | 정상 |
| 음수 래핑 | `4,200,000` | `2,150,402,561` | `-2,144,564,735` | `0xFFFFFFFF802C0A01` (~18 EB) | 즉시 OOM 중단 (DoS) |
| 양수 래핑 | `8,388,604` (`2^23 - 4`) | `4,294,967,809` (`2^32 + 513`) | `513` | **513 B** | **Heap OOB Write** (513 B 버퍼 너머 기록) |

### 초과 기록되는 바이트 특성

`build_sixel_row_ansi()`가 `sixel_ansi`에 쓰는 바이트는 모두 출력 가능한 ASCII 범위(`0x21..0x7E`)다.

| 토큰 | 바이트 범위 | 생성 위치 |
| --- | --- | --- |
| `$` | `0x24` | 색상 패스 간 캐리지 리턴 |
| `-` | `0x2D` | 6픽셀 밴드 간 그래픽 줄바꿈 |
| `#<pen>` | `0x23`, `'0'..'9'` | 팔레트 펜 번호 `0..255` (`format_pen()`) |
| `!<n>` | `0x21`, `'0'..'9'` | RLE 반복 횟수 (`format_schar_reps()`) |
| `?`–`~` | `0x3F..0x7E` | 입력 이미지에서 양자화된 6비트 픽셀 비트마스크 |

---

## 3. 재현 개요

ASAN 빌드 후 양수 래핑 너비로 Sixel 렌더링 시 `build_sixel_row_ansi()`에서 즉시 `heap-buffer-overflow WRITE`가 발생한다. *(정확한 PoC 생성기는 CVE 할당 후 공개 예정)*

```bash
./autogen.sh
CFLAGS="-fsanitize=address -g -O0" LDFLAGS="-fsanitize=address" ./configure
make -j$(nproc)
```

---

## 4. 패치 분석 (v1.18.2) 및 형제 렌더러 변종 감사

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

| 파일 및 위치 | v1.18.1 취약 식 | v1.18.2 상태 |
| --- | --- | --- |
| [`chafa-sixel-canvas.c:384,387,396`](https://github.com/hpjansson/chafa/blob/1.18.1/chafa/internal/chafa-sixel-canvas.c#L384-L397) | `256 * (width + 5) * n_sixel_rows + 1`, `image->width * row` | `(gsize)` 캐스팅 수정 |
| [`chafa-indexed-image.c:84,161,384,539`](https://github.com/hpjansson/chafa/blob/1.18.1/chafa/internal/chafa-indexed-image.c#L81-L86) | `dest_width * first_row`, `dest_width * dest_height` | `(gsize)` 캐스팅 수정 |
| [`chafa-canvas.c:1452,1552,1952`](https://github.com/hpjansson/chafa/blob/1.18.1/chafa/chafa-canvas.c#L1452) | `config.width * config.height`, `y * width + x` | `(gsize)` 캐스팅 수정 |
| [`chafa-iterm2-canvas.c:123`](https://github.com/hpjansson/chafa/blob/1.18.1/chafa/internal/chafa-iterm2-canvas.c#L123) | `width * height * sizeof (guint32)` (좌결합 `gint * gint`) | `v1.18.2`에서 보강 |
| [`chafa-sixel-canvas.c:385`](https://github.com/hpjansson/chafa/blob/1.18.2/chafa/internal/chafa-sixel-canvas.c#L385) | `((width + FILTER_BANK_WIDTH - 1) / FILTER_BANK_WIDTH) * 256` | 32비트 `gint` 유지 *(나눗셈 선행으로 훨씬 큰 `width` 필요)* |

32비트 플랫폼에서는 `gsize` 역시 32비트이므로 `chafa_canvas_config_set_geometry()` 단계에 명시적 최대치 상한을 두는 것이 아키텍처 독립적인 방어다.

---

## 5. 악용 가능성 평가

- **공격 전제**: 이미지 파일뿐 아니라 출력 캔버스 너비(`--size` 또는 `libchafa` geometry 설정)까지 외부 입력으로 전달되는 환경이어야 한다.
- **실전 RCE 한계**: 쓰기가 멈추지 않고 매핑되지 않은 페이지에 닿을 때까지 선형으로 길게 이어지며, 기록 바이트도 출력 가능한 ASCII(`0x21..0x7E`, NUL·임의 주소 바이트 불가)로 제한된다. 따라서 현대 64비트 Linux(glibc 강화 + ASLR) 환경에서 **안정적인 단독 RCE로 이어지기는 사실상 어렵다**. 실질적 영향은 크래시(DoS)이며, 멀티스레드 워커 풀(`build_sixel_row_worker`)이 힙 아레나를 공유하므로 폴트 직전 다른 워커의 힙 객체가 손상될 여지가 있다.

## 타임라인

| 날짜 | 이벤트 |
| --- | --- |
| 2026-04-14 | 취약점 제보 |
| 2026-04 | Chafa `v1.18.2` 패치 릴리스 |
| TBD | CVE 대기 중 |

## 참고 자료

- [Chafa v1.18.1 → v1.18.2 비교](https://github.com/hpjansson/chafa/compare/1.18.1...1.18.2)
- [Chafa v1.18.2 릴리스](https://github.com/hpjansson/chafa/releases/tag/1.18.2)
- [CWE-190: Integer Overflow or Wraparound](https://cwe.mitre.org/data/definitions/190.html)
- [CWE-122: Heap-based Buffer Overflow](https://cwe.mitre.org/data/definitions/122.html)
