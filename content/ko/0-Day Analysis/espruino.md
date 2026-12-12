---
title: "Espruino 2v29 — RegExp 스택 버퍼 오버플로 (CVE-2026-138304) 및 Storage.read 플래시 OOB Read (CVE-2026-138305)"
severity: Medium
type: "CWE-787 (Out-of-bounds Write), CWE-190 (Integer Overflow) → CWE-125 (Out-of-bounds Read)"
cve: "CVE-2026-138304, CVE-2026-138305"
affected_component: "Espruino (마이크로컨트롤러용 C99 JavaScript 인터프리터)"
affected_version: "≤ 2v29"
patched_version: "Commits 54983bbe8f & a596a89e45 (2026-11-04)"
affected_file: "src/jswrap_regexp.c, src/jsflash.c"
reporter: Hyeontaek Lim (Captainjack)
date: 2026-10-29
lang: ko
tags:
  - 0-day
  - espruino
  - stack-overflow
  - integer-overflow
  - fuzzing
---

| | |
| --- | --- |
| **대상** | Espruino `2v29` — 마이크로컨트롤러용 C99 JS 인터프리터 (Bangle.js, Puck.js, nRF52, ESP32) |
| **Bug 1** | CWE-787 Stack Buffer Overflow · `CVE-2026-138304` · Medium (CVSS 5.3) · [Issue #2775](https://github.com/espruino/Espruino/issues/2775) · 패치 [`54983bbe8f`](https://github.com/espruino/Espruino/commit/54983bbe8f) |
| **Bug 2** | CWE-190 Integer Overflow → CWE-125 Flash OOB Read · `CVE-2026-138305` · Low (CVSS 3.3) · [Issue #2776](https://github.com/espruino/Espruino/issues/2776) · 패치 [`a596a89e45`](https://github.com/espruino/Espruino/commit/a596a89e45) |
| **취약 파일** | `src/jswrap_regexp.c` (`matchhere`), `src/jsflash.c` (`jsfReadFile`) |

## 요약

<strong>Espruino <code>2v29</code></strong>에 대해 AFL++ 퍼징과 수동 소스 감사를 병행한 결과, 정규식 엔진과 플래시 스토리지 API 두 곳에서 메모리 안전성 취약점을 발견했다.

1. **CVE-2026-138304 (`src/jswrap_regexp.c:matchhere`)**: 여는 캡처 괄호 `(`를 처리할 때 `info.groups < MAX_GROUPS` 경계 검사 *이전에* `info.groupStart[info.groups]`와 `info.groupEnd[info.groups]`에 먼저 기록한다. 10번째 괄호(`info.groups == 9`)에서 첫 쓰기가 구조체 내부의 `info.groupEnd[0]`을 덮어쓰고, 두 번째 쓰기가 스택에 배치된 `matchInfo` 구조체 끝을 넘어 `sizeof(size_t)` 바이트를 초과 기록한다.
2. **CVE-2026-138305 (`src/jsflash.c:jsfReadFile`)**: `Storage.read(name, offset, length)`의 길이 클램핑이 32비트 부호 있는 `int` 덧셈(`offset + length > fileLen`)으로 작성되어 있다. `offset >= 1`, `length = INT_MAX`를 전달하면 덧셈이 음수로 감겨 파일 경계 검사를 우회하고, 단일 플래시 영역에 연속 저장된 인접 파일 데이터까지 읽어 반환한다.

두 건 모두 2026년 10월 29일 제보되었으며, 2026년 11월 4일 업스트림 커밋 [`54983bbe8f`](https://github.com/espruino/Espruino/commit/54983bbe8f)과 [`a596a89e45`](https://github.com/espruino/Espruino/commit/a596a89e45)로 패치되었다.

---

## 1. 타겟 내부 구조 및 감사 방법론

### Espruino 메모리 모델과 공격 표면

Espruino는 수십 KB RAM 환경의 마이크로컨트롤러(Bangle.js 스마트워치, Puck.js BLE 비콘 등)를 겨냥한 약 232k LOC 규모의 C99 JavaScript 인터프리터다. 데스크톱 JS 엔진(V8, QuickJS 등)과 달리 런타임 객체·문자열·배열 대부분을 일반 `malloc()` 대신 **고정 크기 셀 풀**(`JsVar`, MCU 기준 10~16바이트)에 저장한다 ([`src/jsvar.h:217-240`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jsvar.h#L217-L240)).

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

이 구조 덕분에 전형적인 glibc 힙 메타데이터 손상 버그는 상대적으로 드물며, 대신 **재귀 파서/매처의 스택 고정 배열·`alloca()` 버퍼**와 **JS 정수(`JsVarInt`)와 원시 플래시 주소가 맞닿는 부호 있는 정수 경계 검사**가 핵심 공격 표면이 된다.

### 퍼징 + 수동 감사 병행 전략

1. **AFL++ Persistent Mode + ASAN**: Linux 타겟을 ASAN과 AFL++ 계측으로 빌드해 JS 파서와 표준 내장 객체를 집중 퍼징했다. 초반 `jswrap_regexp.c` 크래시 대부분은 이미 알려진 깊은 중첩 스택 소진(#1487)이었으나, 트리아지 과정에서 `matchhere()`의 `stack-buffer-overflow WRITE of size 8` 패턴을 분리해 냈다. 원인 확정 후에는 퍼저가 같은 얕은 크래시에 계속 막히지 않도록 로컬 패치를 적용해 더 깊은 경로를 탐색했다.
2. **수동 코드 리뷰**: 병행해서 `require()` → `Storage.read()` → `jsfReadFile()` 모듈 로딩 경로를 추적하던 중 `src/jsflash.c:1052`의 부호 있는 정수 오버플로를 발견했다.

---

## 2. Bug 1 심층 분석 — RegExp 캡처 그룹 스택 OOB Write (CVE-2026-138304)

### 2.1 실행 경로 (`RegExp.exec` → `match` → `matchhere`)

JavaScript에서 `"x".match(/.../)` 또는 `/.../.exec("x")`를 호출하면 [`jswrap_regexp_exec()`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jswrap_regexp.c#L389-L439)로 진입해 정규식 문자열을 `alloca(regexLen + 1)`로 스택에 복사한 뒤 `match()` → `matchhere()`를 호출한다.

핵심은 `matchhere()`가 `matchInfo info`를 **값 복사**(by value)로 받는다는 점이다. 백트래킹 실패 시 이전 캡처 상태를 손쉽게 되돌리기 위해 재귀 호출마다 스택에 새로운 `matchInfo` 복사본을 생성한다.

### 2.2 `matchInfo` 구조체 레이아웃과 정확한 오버플로 메커니즘

[`src/jswrap_regexp.c:28-40`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jswrap_regexp.c#L28-L40):

```c
#define MAX_GROUPS 9
#define NO_RANGE  256

typedef struct {
  JsVar *sourceStr;
  size_t startIndex;
  bool ignoreCase;
  bool rangeMatch;
  short rangeFirstChar;
  int groups;
  size_t groupStart[MAX_GROUPS];   // 유효 인덱스: 0..8
  size_t groupEnd[MAX_GROUPS];     // 유효 인덱스: 0..8
} matchInfo;
```

아키텍처별 정확한 바이트 오프셋 (`x86_64` 총 **168 B / `0xA8`**, `ARM32 Cortex-M` 총 **88 B / `0x58`**):

| 필드 | x86_64 오프셋 (크기) | ARM32 Cortex-M 오프셋 (크기) | `info.groups == 9` 시 동작 |
| --- | --- | --- | --- |
| `sourceStr` | `+0x00` (8 B) | `+0x00` (4 B) | 변화 없음 |
| `startIndex` | `+0x08` (8 B) | `+0x04` (4 B) | 변화 없음 |
| `ignoreCase` / `rangeMatch` / `rangeFirstChar` | `+0x10..+0x13` (4 B) | `+0x08..+0x0B` (4 B) | 변화 없음 |
| `groups` | `+0x14` (4 B) | `+0x0C` (4 B) | `9`로 고정(clamped) |
| `groupStart[0..8]` | `+0x18..+0x5F` (72 B) | `+0x10..+0x33` (36 B) | 정상 범위 `0..8` |
| `groupEnd[0..8]` | `+0x60..+0xA7` (72 B) | `+0x34..+0x57` (36 B) | **`groupStart[9]`가 `groupEnd[0]`을 덮어씀** (`+0x60` / `+0x34`) |
| *(구조체 끝 너머)* | **`+0xA8` (8 B OOB)** | **`+0x58` (4 B OOB)** | **`groupEnd[9]`가 `matchInfo` 너머 스택에 초과 쓰기** |

문제의 `(` 분기 ([`src/jswrap_regexp.c:215-223`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jswrap_regexp.c#L215-L223)):

```c
  if (regexp[0] == '(') {
    info.groupStart[info.groups] = jsvStringIteratorGetIndex(txtIt); // (1) groups==9에서 OOB 쓰기
    info.groupEnd[info.groups] = info.groupStart[info.groups];       // (2) matchInfo 너머 스택 쓰기!
    if (info.groups<MAX_GROUPS) info.groups++;                       // (3) 경계 검사가 쓰기 뒤에 위치
    if (!jspCheckStackPosition()) return 0;
    return matchhere(regexp+1, txtIt, info);
  }
```

### 2.3 단계별 실행 추적 (`"x".match(/((((((((((/)`)

| `(` 순번 | 진입 시 `info.groups` | `groupStart[groups]` 기록 위치 | `groupEnd[groups]` 기록 위치 | 검사 후 `info.groups` |
| ---: | ---: | --- | --- | ---: |
| 1 | `0` | `+0x18` (`groupStart[0]`) | `+0x60` (`groupEnd[0]`) | `1` |
| 2..8 | `1..7` | `+0x20..+0x50` | `+0x68..+0x98` | `2..8` |
| 9 | `8` | `+0x58` (`groupStart[8]`) | `+0xA0` (`groupEnd[8]`) | `9` *(상한 도달)* |
| **10** | **`9`** | **`+0x60` (`groupEnd[0]` 손상)** | **`+0xA8` (`matchInfo` 너머 8 B 쓰기!)** | **`9` *(고정)*** |

```text
matchInfo (x86_64, 168 bytes = 0xA8)
+0x00 ┌───────────────────────────────────────┐
      │ sourceStr, startIndex, flags, groups  │  24 B
+0x18 ├───────────────────────────────────────┤
      │ groupStart[0] ... groupStart[8]       │  72 B
+0x60 ├───────────────────────────────────────┤  <── 쓰기 #1: groupStart[9] → groupEnd[0] 덮어쓰기
      │ groupEnd[0]   ... groupEnd[8]         │  72 B
+0xA8 ╞═══════════════════════════════════════╡  <── 쓰기 #2: groupEnd[9] → matchInfo 너머 8 B OOB!
      │ 인접 스택 프레임 / ASAN Redzone       │
      └───────────────────────────────────────┘
```

### 2.4 동적 검증 (실제 ASAN 출력 분석)

패치 전 `2v29` ASAN 빌드에서 `"x".match(/((((((((((/);`를 실행하면 즉시 `stack-buffer-overflow WRITE of size 8`이 발생한다.

![Espruino Bug 1 ASAN Stack Buffer Overflow](../en/0-Day%20Analysis/images/espruino/bug1-asan.png)

실제 ASAN 프레임 리포트 핵심 발췌:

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

실측 수치가 정적 레이아웃 분석과 1바이트 오차 없이 일치한다.
- `[32, 200)`의 크기는 **`200 - 32 = 168`바이트** = `sizeof(matchInfo)`.
- 크래시가 난 8바이트 쓰기의 프레임 오프셋 **`200`** = `32 + 168` (`info + 0xA8`) = **`info.groupEnd[9]`**.
- 뒤이어 보이는 `'info.tr255'`, `'info.tr254'`, `'info.tr253'`(각 168바이트)은 컴파일러가 값 전달(`byval`) 재귀 호출을 인라이닝하면서 같은 프레임에 여러 개의 `matchInfo` 임시 복사본을 배치한 결과다.

### 2.5 기존 이슈 #1487과의 차이

| 항목 | 기존 이슈 [#1487](https://github.com/espruino/Espruino/issues/1487) (2018) | CVE-2026-138304 ([Issue #2775](https://github.com/espruino/Espruino/issues/2775)) |
| --- | --- | --- |
| **트리거** | 수천 개 중첩 괄호로 콜 스택 소진 | 단 10개의 `(` 캡처 그룹 |
| **근본 원인** | 재귀 깊이 검사 누락 | 배열 쓰기 뒤에 경계 검사 배치 |
| **`jspCheckStackPosition()`** | 남은 스택 512 B 미만 시 차단 (`src/jsparse.c:221`) | 10단계 재귀는 여유 스택이 충분해 우회됨 |
| **취약점 유형** | CWE-674 (스택 소진) | CWE-787 (스택 버퍼 오버플로 쓰기) |

### 2.6 업스트림 패치 분석 (`54983bbe8f`) 및 변종 감사

메인테이너는 2026년 11월 4일 커밋 [`54983bbe8f`](https://github.com/espruino/Espruino/commit/54983bbe8f)에서 9개 초과 그룹을 조용히 무시하는 대신 명시적 JS 예외(`Too many groups`)를 던지고 즉시 중단하도록 수정했다.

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

**`src/jswrap_regexp.c` 내 관련 경로 변종 점검**:
- 닫는 `)` 분기(`lines 224-229`): `if (info.groups > 0)` 검사 후 `info.groupEnd[info.groups - 1]`에 접근하므로 패치 후 항상 `0..8` 범위 보장.
- 결과 배열 생성 `matchfound()`(`lines 51-55`): `for (i = 0; i < info.groups; i++)`로 안전.
- `jswrap_regexp_exec()`의 `alloca(regexLen + 1)`(`line 416`): 긴 정규식 문자열을 스택에 복사하므로 스택 공간이 작은 MCU에서는 별도 하드닝 포인트로 남아 있다.

### 2.7 악용 가능성 평가

- **쓰기 제약**: 오프셋이 `+sizeof(matchInfo)` 직후 단 1슬롯(`sizeof(size_t)`)으로 고정되어 있고, 쓰이는 값도 임의 바이트가 아니라 대상 문자열 내 현재 인덱스(`jsvStringIteratorGetIndex(txtIt)`, 문자열 길이 이하의 작은 정수)로 제한된다.
- **실질적 영향**: `info.byval` 직후에는 리턴 주소가 아니라 인접 로컬 변수나 컴파일러가 배치한 `matchInfo` 복사본이 놓이며, 문자열 인덱스로는 64비트 코드/스택 주소나 32비트 MCU SRAM 주소(`0x20000000~`)를 구성할 수 없다. 따라서 **실전 환경에서 임의 코드 실행(RCE)으로 이어지기는 사실상 불가능하며**, 실질적 영향은 인접 스택 변수 손상 및 프로세스 크래시(DoS) 수준이다 (CVSS Medium 5.3 평가와도 부합).

---

## 3. Bug 2 심층 분석 — `Storage.read()` 부호 있는 정수 오버플로 (CVE-2026-138305)

### 3.1 Espruino 플래시 스토리지 온-디스크 구조

Espruino `Storage`는 단일 플래시 뱅크(Linux에서는 `espruino.flash`)에 파일들을 연속 배치한다. 각 파일은 **32바이트 `JsfFileHeader`** ([`src/jsflash.h:27-45`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jsflash.h#L27-L45)) 뒤에 곧바로 파일 본문이 이어지는 구조다.

```c
// src/jsflash.h (RELEASE_2V29, lines 27-37)
typedef union {
  uint32_t firstChars;   // 삭제/교체된 파일은 0으로 표기
  char c[28];            // 0-패딩된 파일명 (최대 28자)
} JsfFileName;

typedef struct {
  uint32_t size;         // 하위 24비트: 파일 크기 | 상위 8비트: JsfFileFlags
  JsfFileName name;      // 28바이트
} JsfFileHeader;         // 총 32바이트 (8바이트 정렬)
```

```text
Flash Storage Bank (연속 메모리 / SPI 플래시)
┌──────────────────────┬────────────────┬──────────────────────┬──────────────────────┬─────────────┐
│ JsfFileHeader (32 B) │ "target" 본문  │ JsfFileHeader (32 B) │ "PASSWORD" 본문      │ 빈 플래시   │
│ size=4, name="target"│ "test" (4 B)   │ size=14,             │ "test12345!@#$%"     │ 0xFF 0xFF...│
│                      │                │ name="PASSWORD\0..." │                      │             │
└──────────────────────┴────────────────┴──────────────────────┴──────────────────────┴─────────────┘
                       ▲  ▲
                       │  └── addr + offset (offset = 1 → "est"부터 읽기 시작)
                       └───── jsfFindFile("target") 반환 주소
```

### 3.2 진입점 → 취약 지점 코드 추적

`require("Storage").read(name, offset, length)`는 [`jswrap_storage_read()`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jswrap_storage.c#L131-L133)에서 별도 검증 없이 부호 있는 `int` 인자를 [`jsfReadFile()`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jsflash.c#L1043-L1078)로 넘긴다.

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
  if (offset+length>fileLen) length=fileLen-offset;   // ← 32비트 부호 있는 정수 오버플로!
  if (length<=0) return jsvNewFromEmptyString();
  // now increment address by offset
  addr += (uint32_t)offset;
  return jsvAddressToVar(addr, (uint32_t)length);
}
```

### 3.3 오버플로 계산 및 MCU vs Linux 동작 차이

`"target"`(`fileLen = 4`)에 대해 `s.read("target", 1, 2147483647)`를 호출하면:
- `offset + length = 1 + 2147483647 = -2147483648` (32비트 부호 래핑)
- `(-2147483648 > 4)`가 `false`가 되어 클램핑을 그대로 통과하고, `length = 0x7FFFFFFF`가 `jsvAddressToVar(addr + 1, length)`에 전달된다.
  - **MCU 보드**: `jsvNewNativeString()` / `jsvNewFlashString()`이 메모리 맵 플래시 주소를 그대로 가리키는 문자열을 반환해 뒤쪽 모든 파일과 플래시 영역을 경계 없이 노출한다.
  - **Linux 빌드**: `jshFlashRead()`가 `espruino.flash`에서 파일 경계를 넘어 인접 레코드와 빈 플래시(`0xFF`)까지 읽어 반환한다.

### 3.4 동적 검증

```javascript
var s = require("Storage");
s.write("target", "test");
s.write("PASSWORD", "test12345!@#$%");
var leaked = s.read("target", 1, 2147483647);
print(leaked);
```

![Espruino Bug 2 Storage.read Flash OOB Read](../en/0-Day%20Analysis/images/espruino/bug2-storage-read.png)

실제 출력을 바이트 단위로 해부하면 3.1절의 플래시 배치 구조가 그대로 드러난다.
- `est` → `"target"` 파일의 `offset = 1`부터 끝까지
- `PASSWORD` → 바로 뒤 파일의 `JsfFileHeader.name`
- `test12345!@#$%` → 인접 파일 `"PASSWORD"`의 본문 데이터
- `...` → 그 뒤의 지워진 플래시 영역(`0xFF`)

### 3.5 업스트림 패치 분석 (`a596a89e45`) 및 변종 감사

메인테이너는 2026년 11월 4일 커밋 [`a596a89e45`](https://github.com/espruino/Espruino/commit/a596a89e45)에서 덧셈 비교를 뺄셈 비교로 수정했다.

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

**`src/jsflash.c` 및 `src/jswrap_storage.c` 변종 감사**:

| 함수 및 위치 | 경계 검사 패턴 | 평가 |
| --- | --- | --- |
| [`jsfReadFile()`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jsflash.c#L1052) (`src/jsflash.c:1052`) | `offset + length > fileLen` *(signed `int`)* | **취약** — `a596a89e45`에서 `length > fileLen - offset`으로 수정 |
| [`jsfWriteFile()`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jsflash.c#L1132) (`src/jsflash.c:1132`) | `(uint32_t)offset + (uint32_t)dLen > jsfGetFileSize(&header)` | `INT_MAX` 부호 오버플로는 회피하지만 `UINT_MAX` 부근 unsigned 래핑 여지가 있어 뺄셈 형태가 더 안전 |
| [`jswrap_storagefile_read_internal()`](https://github.com/espruino/Espruino/blob/RELEASE_2V29/src/jswrap_storage.c#L712) (`src/jswrap_storage.c:712`) | `int remaining = fileLen - offset;` | 안전 (이미 뺄셈 형태 사용) |

### 3.6 위협 모델 및 영향

`Storage` 자체가 임의 JS 코드 간 파일별 권한 분리를 두지 않기 때문에 CVSS는 **Low**(3.3)로 산정되었다. 실질적 보안 경계는 특정 파일명만 고정하고 `offset`/`length`를 외부 입력으로 받는 래퍼 API나, MCU 메모리 맵 플래시에서 Storage 파티션 바깥(부트로더·펌웨어 영역)까지 경계를 넘어 읽히는 시나리오에서 의미가 있다.

---

## 4. 타임라인

| 날짜 | 이벤트 |
| --- | --- |
| 2026-10-26 | Espruino `2v29` 감사 시작 (AFL++ + ASAN 퍼징 및 수동 코드 리뷰) |
| 2026-10-29 | Bug 1([Issue #2775](https://github.com/espruino/Espruino/issues/2775)), Bug 2([Issue #2776](https://github.com/espruino/Espruino/issues/2776)) 업스트림 제보 |
| 2026-11-04 | 메인테이너 양쪽 취약점 패치 커밋 ([`54983bbe8f`](https://github.com/espruino/Espruino/commit/54983bbe8f), [`a596a89e45`](https://github.com/espruino/Espruino/commit/a596a89e45)) |
| 2026-11-29 | `CVE-2026-138304`, `CVE-2026-138305` 할당 |

## 참고 자료

- [Espruino Issue #2775](https://github.com/espruino/Espruino/issues/2775) · [패치 커밋 `54983bbe8f`](https://github.com/espruino/Espruino/commit/54983bbe8f) (`CVE-2026-138304`)
- [Espruino Issue #2776](https://github.com/espruino/Espruino/issues/2776) · [패치 커밋 `a596a89e45`](https://github.com/espruino/Espruino/commit/a596a89e45) (`CVE-2026-138305`)
- [CVE-2026-138304](https://www.cve.org/CVERecord?id=CVE-2026-138304) · [CVE-2026-138305](https://www.cve.org/CVERecord?id=CVE-2026-138305)
- [CWE-787: Out-of-bounds Write](https://cwe.mitre.org/data/definitions/787.html) · [CWE-190: Integer Overflow](https://cwe.mitre.org/data/definitions/190.html)
