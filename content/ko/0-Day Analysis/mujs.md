---
title: "mujs ≤ 1.3.11 — itflatten() 프로토타입 체인 무제한 C 스택 재귀 (CWE-674)"
severity: High
type: CWE-674 (Uncontrolled Recursion)
affected_component: "mujs / MuPDF — jsproperty.c"
affected_version: "≤ 1.3.11"
patched_version: "Commit e9090f1 (2026-11-18)"
affected_file: jsproperty.c
affected_function: "itflatten() (line 266)"
reporter: Hyeontaek Lim (Captainjack)
date: 2026-11-02
lang: ko
tags:
  - 0-day
  - mujs
  - mupdf
  - stack-exhaustion
---

| | |
| --- | --- |
| **심각도** | High |
| **유형** | CWE-674 (Uncontrolled Recursion) |
| **상태** | 업스트림 패치 완료 ([commit `e9090f1`](https://github.com/ArtifexSoftware/mujs/commit/e9090f1829b31d4d89ea2536a67ac39cf31dba68)), CVE 대기 중 |
| **영향 버전** | `mujs` ≤ 1.3.11 (MuPDF 및 Sumatra PDF 내장) |
| **취약 파일** | `jsproperty.c` → `itflatten()` (line 266) |
| **영향** | DoS (네이티브 C 스택 소진 / SIGSEGV) |
| **공격 벡터** | 조작된 JavaScript 입력 또는 JS 삽입 PDF (MuPDF 경유) |
| **참고** | [Ghostscript Bug #710066](https://bugs.ghostscript.com/show_bug.cgi?id=710066) |

## 요약

**MuPDF**와 **Sumatra PDF**에 내장되는 경량 C JavaScript 인터프리터 `mujs` ≤ `1.3.11`의 `itflatten()` 함수가 객체의 프로토타입 체인을 깊이 제한 없이 C 레벨 직접 재귀로 순회한다. 일반 반복문에서 `Object.create()`로 깊은 프로토타입 체인을 만들면 JS 호출 스택 제한(`JS_ENVLIMIT`)을 거치지 않으며, 이후 `for-in` 열거 시 `itflatten()`이 네이티브 C 스택을 소진해 호스트 프로세스가 크래시(`SIGSEGV`)한다.

코드베이스 전체의 `->prototype` 순회 경로 6곳을 전수 점검한 결과 `itflatten()`이 유일한 무제한 재귀 경로였으며, Artifex는 2026년 11월 18일 커밋 [`e9090f1`](https://github.com/ArtifexSoftware/mujs/commit/e9090f1829b31d4d89ea2536a67ac39cf31dba68)에서 반복문으로 수정했다.

---

## 1. 타겟 내부 구조: `js_Object`, AA-Tree와 프로토타입 체인

[`jsi.h:370-438`](https://github.com/ArtifexSoftware/mujs/blob/1.3.11/jsi.h#L370-L438)에서 `mujs` 객체는 서로 성격이 다른 두 자료구조를 함께 가진다.

```c
// jsi.h (mujs v1.3.11, lines 370-376, 424-438)
struct js_Object {
    enum js_Class type;
    int extensible;
    js_Property *properties;   // 자체 프로퍼티: 균형 AA-tree (높이 O(log P))
    int count;
    js_Object *prototype;      // 부모 프로토타입: 단일 연결 리스트 (길이 O(N))
    ...
};

struct js_Property {
    js_Property *left, *right;
    int level;
    int atts;
    js_Value value;
    js_Object *getter, *setter;
    char name[1];
};
```

```text
js_Object 프로토타입 체인 (비균형 단일 연결 리스트 — 깊이 N)
┌─────────────┐   prototype   ┌─────────────┐   prototype        ┌─────────────┐
│  obj_N      ├──────────────►│  obj_(N-1)  ├──────────────► ... │  obj_0      ├──► NULL
└──────┬──────┘               └──────┬──────┘                    └──────┬──────┘
       │ properties                  │ properties                       │ properties
       ▼                             ▼                                  ▼
   AA-tree O(log P)              AA-tree O(log P)                   AA-tree O(log P)
```

---

## 2. 진입점 → 취약 지점 단계별 추적

`for (var k in o)` 실행 시(`OP_ITERATOR` → [`jsV_newiterator()`](https://github.com/ArtifexSoftware/mujs/blob/1.3.11/jsproperty.c#L276-L289)) [`itflatten()`](https://github.com/ArtifexSoftware/mujs/blob/1.3.11/jsproperty.c#L252-L274)이 호출된다.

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
        iter = itflatten(J, obj->prototype);   // O(N) 연결 리스트에 대한 비-꼬리 직접 재귀
    if (obj->properties != &sentinel)
        iter = itwalk(J, iter, obj->properties, obj->prototype);
    return iter;
}
```

재귀 호출 뒤에 `itwalk()`가 이어지기 때문에 컴파일러 꼬리 재귀 최적화(TCO)가 적용되지 않으며, 프로토타입 체인 길이 `N`만큼 네이티브 스택 프레임이 그대로 쌓인다.

### `mujs` 내 기존 깊이 제한과의 비교

| 서브시스템 | 제한 매크로 | 상한 | 보호 여부 |
| --- | --- | --- | --- |
| 값 스택 | `JS_STACKSIZE` | 4096 | 보호됨 |
| JS 호출 스택 | `JS_ENVLIMIT` | 1024 | 보호됨 |
| 파서 AST 재귀 | `JS_ASTLIMIT` | 400 | 보호됨 |
| 정규식 재귀 | `REG_MAXREC` | 4096 | 보호됨 |
| **프로토타입 펼치기** | **`itflatten()`** | **없음** | **미보호** |

---

## 3. 재현 및 실측 크래시 임계 깊이

```javascript
var o = {};
for (var i = 0; i < 200000; i++)
    o = Object.create(o);

for (var k in o) {}  // OP_ITERATOR -> jsV_newiterator() -> itflatten() -> SIGSEGV
```

| 빌드 (Linux 8 MB 기본 스택) | 프레임 크기 | 크래시 깊이 | 비고 |
| --- | --- | --- | --- |
| `mujs` 단독 (`-O0`) | ~40 B / 프레임 | ~176,000 | 비최적화 직접 재귀 |
| `MuPDF` (`-O2`) | ~56 B / 4 steps | ~530,000 | GCC 4배 언롤링 적용 |
| ASAN 빌드 | 프레임 확장 | ~100,000 | Redzone으로 스택 소비 증가 |

---

## 4. 패치 분석 (`e9090f1`) 및 코드베이스 변종 감사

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

### 변종 감사: `mujs v1.3.11` 전체 `->prototype` 순회 경로

| 파일 및 위치 | 함수 | 순회 방식 | 스택 사용량 |
| --- | --- | --- | --- |
| [`jsproperty.c:193`](https://github.com/ArtifexSoftware/mujs/blob/1.3.11/jsproperty.c#L186-L195) | `jsV_getproperty()` | 반복문 `do { ... obj = obj->prototype; } while (obj)` | `O(1)` |
| [`jsproperty.c:216`](https://github.com/ArtifexSoftware/mujs/blob/1.3.11/jsproperty.c#L210-L218) | `jsV_getenumproperty()` | 반복문 `do { ... obj = obj->prototype; } while (obj)` | `O(1)` |
| [`jsobject.c:90`](https://github.com/ArtifexSoftware/mujs/blob/1.3.11/jsobject.c#L82-L93) | `Op_isPrototypeOf()` | 반복문 `while (V)` | `O(1)` |
| [`jsvalue.c:592`](https://github.com/ArtifexSoftware/mujs/blob/1.3.11/jsvalue.c#L585-L595) | `jsV_instanceof()` | 반복문 `while (V)` | `O(1)` |
| [`jsgc.c:100-101`](https://github.com/ArtifexSoftware/mujs/blob/1.3.11/jsgc.c#L56-L102) | `jsG_scanobject()` → `jsG_markobject()` | 작업 큐(`J->gcroot`) 푸시, 비재귀 | `O(1)` |
| [`jsproperty.c:269`](https://github.com/ArtifexSoftware/mujs/blob/1.3.11/jsproperty.c#L266-L274) | **`itflatten()`** | **직접 재귀 → `while (obj)` 수정** | **`O(N)` → `O(1)`** |

---

## 5. 악용 가능성 평가

### 일반 OS 환경 (Linux, macOS, Windows, Android·Linux 기반 MuPDF)

- **RCE 불가 (확정적 스택 소진 DoS).**
- `itflatten()`의 1회 재귀당 스택 이동 폭은 **24~48바이트**(`-O0` 기준 `sub $0x20, %rsp` + `push %rbp` + 리턴 주소 = 48B, `-O3` 기준 24~32B)로 고정되어 있다. 대형 `alloca()`/VLA로 가드 페이지를 건너뛰는 Stack Clash 기법과 달리, 48바이트 스텝으로는 4KB~1MB 크기의 OS 스택 가드 페이지를 넘을 수 없어 인접 쓰기 가능 영역에 닿기 전 반드시 `SIGSEGV`로 종료된다.
- **MuPDF** 및 파생 PDF 뷰어에서는 JS가 삽입된 PDF를 여는 것만으로 뷰어 크래시가 재현된다.

### 가드 페이지가 없는 임베디드 / RTOS 환경 (MPU 비활성화 베어메탈·FreeRTOS)

- **`itflatten()` 프레임의 단순 인접 `saved LR` 덮어쓰기만으로는 RCE가 성립하지 않는다**: 각 스택 프레임이 기록하는 값은 `itflatten` 내부의 고정 리턴 주소, 프레임 포인터, `js_State *J`, `js_Object *obj`, `iter(0)`뿐이다. `obj + 0` 역시 공격자 셸코드가 아니라 `enum js_Class type` 헤더이므로 인접 태스크의 리턴 주소를 덮어써도 직접 임의 코드 실행으로 이어지지 않는다.
- **이론상 조건부 RCE가 성립하려면 힙-스택 인접 배치와 언와인딩 쓰기 프리미티브가 결합되어야 한다**:
  1. **Stack-into-Free-Chunk → `itnewnode()` 자기 프레임 덮어쓰기**: FreeRTOS처럼 태스크 스택이 힙(`pvPortMalloc`) 내부에 할당되고 `stack_lo` 바로 아래에 Free 청크가 인접한 경우, 프로토타입 체인 깊이를 정밀 조절해 `itflatten()` 프레임이 Free 청크 상단(페이로드 끝)에만 걸치고 하단 청크 헤더는 살린 채 `obj->prototype == NULL`에서 재귀를 멈출 수 있다. 이어지는 언와인딩 과정에서 `itwalk()` → [`itnewnode()`](https://github.com/ArtifexSoftware/mujs/blob/1.3.11/jsproperty.c#L244-L250) → `js_malloc()`이 해당 Free 청크를 재할당하면, `memcpy(node->name, name, strlen(name) + 1)`로 공격자가 제어하는 JS 프로퍼티 이름 문자열이 활성 `itflatten()` 스택 프레임의 리턴 주소 위에 직접 덮어쓰일 수 있다(내부 NUL 불가·UTF-8 제약 존재, 단 끝 바이트 `\x00` 1바이트는 상위 0x00 주소에 활용 가능).
  2. **인접 RTOS TCB(`pxTopOfStack`) 포인터 피벗**: `stack_lo` 바로 아래에 다른 태스크의 TCB가 존재하고 `itflatten()` 프레임의 `obj` 포인터가 `pxTopOfStack` 위치에 떨어지면, 다음 컨텍스트 스위치 시 스케줄러가 공격자 제어 객체 내부(`u.s.shrstr[16]`, `u.number` 등)를 스택으로 오인해 레지스터를 복원할 여지가 있다.
- **실질적 결론**: MMU 가드 페이지가 동작하는 데스크톱·모바일·Linux 기반 임베디드 MuJS/MuPDF 환경에서는 <strong>100% 가용성 침해(DoS)</strong>에 한정되며, 제어 흐름 탈취(RCE)는 MPU 가드가 비활성화되고 힙-스택 인접 조건이 충족되는 극히 제한적인 베어메탈/RTOS 환경에서만 이론적으로 검토할 수 있다.

## 타임라인

| 날짜 | 이벤트 |
| --- | --- |
| 2026-11-02 | 취약점 발견 |
| 2026-11-16 | Ghostscript Bugzilla 제보 ([Bug #710066](https://bugs.ghostscript.com/show_bug.cgi?id=710066)) |
| 2026-11-18 | 업스트림 패치 ([commit `e9090f1`](https://github.com/ArtifexSoftware/mujs/commit/e9090f1829b31d4d89ea2536a67ac39cf31dba68)) |
| 2026-11-24 | VulDB 등록 (CVE 대기 중) |

## 참고 자료

- [Ghostscript Bug #710066](https://bugs.ghostscript.com/show_bug.cgi?id=710066)
- [패치 커밋 `e9090f1`](https://github.com/ArtifexSoftware/mujs/commit/e9090f1829b31d4d89ea2536a67ac39cf31dba68)
- [CWE-674: Uncontrolled Recursion](https://cwe.mitre.org/data/definitions/674.html)
