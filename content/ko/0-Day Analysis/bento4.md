---
title: "Bento4 v1.6.0-641 — Raw AC-4 TOC 파서의 Heap OOB Read (CVE-2026-38232)"
severity: Moderate
type: CWE-125 (Out-of-bounds Read)
cve: CVE-2026-38232
affected_component: "Bento4 / mp4mux — Ap4Ac4Parser.cpp, Ap4Utils.cpp"
affected_version: "v1.6.0-641"
patched_version: "PR #1062 (2026-04-27) & AP4_BitReader::ReadCache() 가드"
affected_file: "Source/C++/Codecs/Ap4Ac4Parser.cpp, Source/C++/Core/Ap4Utils.cpp"
affected_function: "AP4_Ac4Header::AP4_Ac4Header() / AP4_BitReader::ReadCache()"
reporter: Hyeontaek Lim (Captainjack)
date: 2026-06-05
lang: ko
tags:
  - 0-day
  - bento4
  - heap-oob-read
  - media-parser
---

| | |
| --- | --- |
| **심각도** | Moderate |
| **유형** | CWE-125 (Heap Out-of-bounds Read) |
| **CVE** | CVE-2026-38232 |
| **영향 버전** | `Bento4` v1.6.0-641 (`mp4mux` 및 AC-4 파서) |
| **패치** | [PR #1062](https://github.com/axiomatic-systems/Bento4/pull/1062) (2026-04-27) 및 `ReadCache()` 경계 가드 |
| **취약 파일** | `Source/C++/Codecs/Ap4Ac4Parser.cpp`, `Source/C++/Core/Ap4Dac4Atom.cpp`, `Source/C++/Core/Ap4Utils.cpp` |
| **참고** | [axiomatic-systems/Bento4#1060](https://github.com/axiomatic-systems/Bento4/issues/1060) |

## 요약

CVE-2026-38232는 Bento4 `v1.6.0-641`의 Raw Dolby AC-4 비트스트림 파서에서 발생하는 힙 경계 초과 읽기(CWE-125) 취약점이다. `mp4mux`가 조작된 `.ac4` 파일을 처리할 때 `AP4_Ac4Header::AP4_Ac4Header()`가 TOC에서 공격자 제어 값인 `m_NPresentations`를 읽고, 남은 비트 수를 확인하지 않은 채 `ParsePresentationV1Info()`를 반복 호출한다.

당시 `AP4_BitReader::ReadCache()`에도 버퍼 크기 검증이 전혀 없어, 페이로드가 잘린 입력을 넣으면 힙에 할당된 프레임 버퍼 뒤쪽을 그대로 읽어 크래시가 발생한다. Axiomatic Systems는 [PR #1062](https://github.com/axiomatic-systems/Bento4/pull/1062)에서 `AP4_BitReader::GetBitsAvailable()` 루프 검사를 추가했고, 최신 `master`에는 `ReadCache()` 자체의 경계 검사까지 보강되었다.

---

## 1. 타겟 내부 구조: AC-4 비트스트림과 `AP4_BitReader`

### Raw AC-4 프레임 비트 레이아웃

Dolby AC-4 raw 프레임은 16비트 syncword(`0xAC40`/`0xAC41`), 프레임 크기 필드, 그리고 오디오 presentation과 substream group을 정의하는 비트 패킹 TOC 헤더로 구성된다.

```text
Raw AC-4 Sync Frame (비트 단위 TOC 헤더)
┌──────────────┬──────────────┬───────────┬─────────────┬───────────┬─────────────┬──────────────────────────┐
│ syncword     │ frame_size   │ bs_ver    │ seq_counter │ wait/fs/  │ single_pres │ more_pres + variable_bits│
│ 16b (0xAC40) │ 16b (bytes)  │ 2b (+var) │ 10b         │ fr/iframe │ 1b (=0)     │ 1b (=1) + m_NPresentations│
└──────────────┴──────────────┴───────────┴─────────────┴───────────┴─────────────┴──────────────────────────┘
                                                                                  │
                                                                                  ▼
                                                                 N × ac4_presentation_v1_info()  (절단됨!)
```

### `AP4_BitReader` 워드 캐시 동작 ([`Ap4Utils.h:246-279`](https://github.com/axiomatic-systems/Bento4/blob/v1.6.0-641/Source/C++/Core/Ap4Utils.h#L246-L279))

```cpp
// Source/C++/Core/Ap4Utils.h (v1.6.0-641, lines 246-279)
class AP4_BitReader {
    ...
    AP4_DataBuffer m_Buffer;      // sync_frame_size 바이트 크기의 힙 복사본
    unsigned int   m_Position;    // m_Buffer 내 현재 바이트 커서
    BitsWord       m_Cache;       // 32비트 시프트 캐시 워드
    unsigned int   m_BitsCached;  // m_Cache에 남은 유효 비트 수 (0..32)
};
```

`ReadBits(n)` 실행 시 `m_BitsCached < n`이면 `ReadCache()`로 4바이트 빅엔디안 워드를 불러오고 `m_Position += 4`를 수행한다. `v1.6.0-641`에서는 이 과정에서 `m_Position`이 `m_Buffer` 크기를 넘었는지 전혀 검사하지 않았다.

---

## 2. 진입점 → 취약 지점 단계별 추적

### 1단계: 프레임 버퍼 추출 ([`Ap4Ac4Parser.cpp:392-416`](https://github.com/axiomatic-systems/Bento4/blob/v1.6.0-641/Source/C++/Codecs/Ap4Ac4Parser.cpp#L392-L416))

`mp4mux --track ac4:poc.ac4 out.mp4`는 `main()` → `AddAc4Track()` → `AP4_Ac4Parser::FindFrame()`을 거쳐 AC-4 sync 헤더의 `sync_frame_size`만큼 정확히 힙 버퍼를 할당하고 `AP4_Ac4Header` 생성자에 넘긴다.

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

### 2단계: 무검증 Presentation 루프 ([`Ap4Ac4Parser.cpp:80-142`](https://github.com/axiomatic-systems/Bento4/blob/v1.6.0-641/Source/C++/Codecs/Ap4Ac4Parser.cpp#L80-L142))

`AP4_Ac4Header` 생성자에서 `AP4_Ac4VariableBits(bits, 2) + 2`로 가변 비트 정수를 읽어 `m_NPresentations`(예: 511)에 대입한 뒤, 남은 입력 크기와 무관하게 루프를 돈다.

```cpp
// Source/C++/Codecs/Ap4Ac4Parser.cpp (v1.6.0-641, lines 80-142)
m_BSinglePresentation = bits.ReadBit();
if (m_BSinglePresentation == 1) {
    m_NPresentations = 1;
    m_BMorePresentations = 0;
} else {
    m_BMorePresentations = bits.ReadBit();
    if (m_BMorePresentations == 1) {
        m_NPresentations = AP4_Ac4VariableBits(bits, 2) + 2;  // 공격자 제어
    } else {
        m_NPresentations = 0;
    }
}
...
for (unsigned int pres_idx = 0; pres_idx < m_NPresentations; pres_idx++) {
    AP4_Dac4Atom::Ac4Dsi::PresentationV1& presentation = m_PresentationV1[pres_idx];
    presentation.ParsePresentationV1Info(bits, ...);          // 남은 비트 수 미확인
}
```

### 3단계: `ParsePresentationV1Info()` 비트 소비와 `ReadCache()` OOB Read ([`Ap4Dac4Atom.cpp:1328-1356`](https://github.com/axiomatic-systems/Bento4/blob/v1.6.0-641/Source/C++/Core/Ap4Dac4Atom.cpp#L1328-L1356), [`Ap4Utils.cpp:444-484`](https://github.com/axiomatic-systems/Bento4/blob/v1.6.0-641/Source/C++/Core/Ap4Utils.cpp#L444-L484))

`ParsePresentationV1Info()`는 매 반복마다 `b_single_substream_group`, `presentation_config_v1`, `ParsePresentationVersion()`, `mdcompat`, `presentation_id`, `ParseDSIFrameRate*()`, `ParseEmdInfo()` 등으로 수십 비트를 소비한다. 입력 페이로드가 소진된 뒤 다음 리필에서 `ReadCache()`가 힙 경계를 넘어선다.

```cpp
// Source/C++/Core/Ap4Utils.cpp (v1.6.0-641, lines 444-456 — 패치 전)
AP4_BitReader::BitsWord
AP4_BitReader::ReadCache() const
{
    const AP4_UI08* out_ptr = m_Buffer.GetData() + m_Position;
    return (((AP4_BitReader::BitsWord) out_ptr[0]) << 24) |  // 447행: 1바이트 Heap OOB Read
           (((AP4_BitReader::BitsWord) out_ptr[1]) << 16) |
           (((AP4_BitReader::BitsWord) out_ptr[2]) <<  8) |
           (((AP4_BitReader::BitsWord) out_ptr[3])      );
}
```

---

## 3. 동적 검증 (실제 ASAN 출력)

[Bento4#1060](https://github.com/axiomatic-systems/Bento4/issues/1060) 제보 시 첨부한 조작 `.ac4` 파일(`m_NPresentations` 크게 선언 후 페이로드 절단)을 ASAN 빌드된 `mp4mux`로 실행한 원본 로그:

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

## 4. 패치 분석 및 변종 감사

### 벤더 패치 (PR #1062 + `ReadCache()` 하위 가드)

[PR #1062](https://github.com/axiomatic-systems/Bento4/pull/1062)에서 `AP4_BitReader::GetBitsAvailable()`을 신설하고 형제 AC-4 루프 3곳에 조기 종료 조건을 추가했다.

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

또한 최신 `master`의 `AP4_BitReader::ReadCache()`에는 하위 레벨 가드가 함께 적용되어 있다.

```cpp
// Source/C++/Core/Ap4Utils.cpp (current master, lines 448-450)
if (m_Position + AP4_WORD_BYTES > m_Buffer.GetBufferSize()) {
    return 0;
}
```

### 변종 감사 및 패치 완전성 검토

| 위치 | 파일 및 함수 | 적용된 수정 |
| --- | --- | --- |
| Raw AC-4 Presentation 루프 | `Ap4Ac4Parser.cpp` → `AP4_Ac4Header` | `if (!bits.GetBitsAvailable()) return;` (PR #1062) |
| Raw AC-4 Substream Group 루프 | `Ap4Ac4Parser.cpp` → `AP4_Ac4Header` | `if (!bits.GetBitsAvailable()) return;` (PR #1062) |
| MP4 `dac4` Atom 루프 | `Ap4Dac4Atom.cpp` → `AP4_Dac4Atom` | `if (!bits.GetBitsAvailable()) return;` (PR #1062) |
| 비트스트림 워드 리필 | `Ap4Utils.cpp` → `AP4_BitReader::ReadCache()` | `if (m_Position + AP4_WORD_BYTES > m_Buffer.GetBufferSize()) return 0;` |

1. **`ReadCache()` 가드가 핵심인 이유**: 루프 진입부에만 `GetBitsAvailable()`을 두면, 1비트가 남은 상태에서 진입한 단일 `ParsePresentationV1Info()` 내부의 수십 비트 연속 읽기를 막지 못한다. `ReadCache()` 자체 가드가 있어야 모든 `AP4_BitReader` 호출 경로가 일괄 보호된다.
2. **`GetBufferSize()` vs `GetDataSize()`**: `ReadCache()`는 유효 데이터 길이(`GetDataSize()`) 대신 할당 용량(`GetBufferSize()`)을 기준으로 삼아 힙 크래시는 막지만, 재사용 버퍼에 잔여 바이트가 남아 있다면 읽힐 여지가 있다. 또한 `m_Position > m_Buffer.GetBufferSize() || m_Buffer.GetBufferSize() - m_Position < AP4_WORD_BYTES` 형태가 `UINT_MAX` 부근 덧셈 래핑도 예방한다.

---

## 5. 악용 가능성 평가

- **쓰기 프리미티브 없음**: 순수 힙 OOB Read(CWE-125)이므로 단독으로 임의 코드 실행(RCE)으로 이어질 수 없다.
- **정보 유출 한계**: 초과 읽기된 바이트는 원문 그대로 출력되지 않고 AC-4 TOC 비트필드(`mdcompat`, `presentation_config_v1` 등)로 파싱되어 `dac4` 메타데이터에 간접 반영되므로 실전 메모리 주소 유출 수단으로는 제약이 크다.
- **실질적 영향**: 외부 `.ac4` 입력을 처리하는 `mp4mux` 또는 미디어 인제스트 파이프라인의 <strong>확정적 DoS(크래시)</strong>가 주된 영향이다.

## 타임라인

| 날짜 | 이벤트 |
| --- | --- |
| 2026-03-18 | [axiomatic-systems/Bento4#1060](https://github.com/axiomatic-systems/Bento4/issues/1060) 제보 |
| 2026-04-27 | 벤더 패치 병합 ([PR #1062](https://github.com/axiomatic-systems/Bento4/pull/1062)) |
| 2026-06-05 | **CVE-2026-38232** 할당 |

## 참고 자료

- [axiomatic-systems/Bento4#1060](https://github.com/axiomatic-systems/Bento4/issues/1060)
- [axiomatic-systems/Bento4 PR #1062](https://github.com/axiomatic-systems/Bento4/pull/1062)
- [CWE-125: Out-of-bounds Read](https://cwe.mitre.org/data/definitions/125.html)
