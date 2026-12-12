---
title: "Joplin — 제목 길이 검증 누락으로 인한 지속적 OOM DoS (CVE-2025-57798)"
severity: Moderate (5.5)
type: CWE-770 (Allocation of Resources Without Limits or Throttling)
cve: CVE-2025-57798
affected_component: "@joplin/app-desktop"
affected_version: "< 3.3.13"
patched_version: "3.7.0"
reporter: Hyeontaek Lim (Captainjack)
date: 2026-05-15
lang: ko
---

| | |
| --- | --- |
| **심각도** | Moderate (CVSS 5.5) |
| **CVSS 3.1** | `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` |
| **유형** | CWE-770 (Allocation of Resources Without Limits or Throttling) |
| **CVE** | CVE-2025-57798 |
| **영향 버전** | `@joplin/app-desktop` < 3.3.13 |
| **패치 버전** | 3.7.0 |
| **공지** | [GHSA-6jm8-gr87-q69x](https://github.com/laurent22/joplin/security/advisories/GHSA-6jm8-gr87-q69x) |

## 요약

Joplin Desktop(< 3.3.13)은 UI, 로컬 Web Clipper REST API(`localhost:41184`), 그리고 `Folder` 모델 계층 모두에서 폴더·노트 제목의 최대 길이를 제한하지 않는다. 약 50 MB 크기의 제목을 저장하면 먼저 SQLite DB에 그대로 기록된 뒤 Electron 렌더러가 사이드바에 이를 렌더링하는 과정에서 메모리가 9.3 GB 이상으로 급증해 OOM 크래시가 발생한다. 해당 레코드가 DB에 남아 있기 때문에 앱을 재실행해도 시작 직후 크래시가 반복되며, SQLite DB에서 해당 행을 직접 수정·삭제해야 복구할 수 있다.

## 근본 원인 분석

### 1. 로컬 REST API 라우트 (`packages/lib/services/rest/routes/folders.ts`)

`POST /folders` 요청은 페이로드 크기나 `title` 길이를 검증하지 않고 `defaultAction()`으로 바로 전달된다.

```typescript
// packages/lib/services/rest/routes/folders.ts (lines 11, 39)
export default async function(request: Request, id: string = null, link: string = null) {
	...
	return defaultAction(BaseModel.TYPE_FOLDER, request, id, link);
}
```

### 2. 모델 검증 로직 (`packages/lib/models/Folder.ts:872-907`)

`Folder.save()`는 자기 참조(`id === parent_id`), 선행 슬래시 제거, 예약어 검사만 수행하며 `o.title.length` 상한 검사가 빠져 있다.

```typescript
// packages/lib/models/Folder.ts (lines 872-907)
public static async save(o: FolderEntity, options: any = null) {
	if (!options) options = {};

	if (options.userSideValidation === true) {
		if (!('duplicateCheck' in options)) options.duplicateCheck = true;
		if (!('reservedTitleCheck' in options)) options.reservedTitleCheck = true;
		if (!('stripLeftSlashes' in options)) options.stripLeftSlashes = true;

		if (o.id && o.parent_id && o.id === o.parent_id) {
			throw new Error('Parent ID cannot be the same as ID');
		}
	}

	if (options.stripLeftSlashes === true && o.title) {
		while (o.title.length && (o.title[0] === '/' || o.title[0] === '\\')) {
			o.title = o.title.substr(1);
		}
	}

	if (options.reservedTitleCheck === true && o.title) {
		if (o.title === Folder.conflictFolderTitle())
			throw new Error(_('Notebooks cannot be named "%s", which is a reserved title.', o.title));
	}
	// o.title 길이 제한 없이 SQLite에 그대로 저장
```

DB 저장이 먼저 끝난 뒤 렌더러가 사이드바 DOM 레이아웃을 계산하다 OOM으로 종료되므로, 이후 재실행할 때마다 같은 시작 크래시가 재발한다.

## 재현 결과

| 상태 | 측정 메모리 |
| --- | --- |
| 정상 실행(대기) | ~755 MB |
| ~50 MB 제목 저장 직후 (UI / `POST /folders`) | > 9,300 MB → OOM 크래시 |
| 앱 재실행 시 | 저장된 제목 로드 중 시작 시점 크래시 반복 |

1. Joplin 실행 및 `localhost:41184` Web Clipper 서비스 시작:

![서비스 시작](../en/0-Day%20Analysis/images/joplin/1-service-start.png)

2. 정상 상태 메모리(~755 MB):

![정상 메모리](../en/0-Day%20Analysis/images/joplin/2-normal-memory.png)

3. 과대 제목 입력 후 메모리 9,300 MB 초과 및 크래시:

![OOM 크래시](../en/0-Day%20Analysis/images/joplin/3-oom-crash.png)

![크래시 에러](../en/0-Day%20Analysis/images/joplin/4-crash-error.png)

4. 로컬 API 정상 요청 vs 과대 제목 요청 비교:

![API 정상](../en/0-Day%20Analysis/images/joplin/5-api-normal.png)

![API 크래시](../en/0-Day%20Analysis/images/joplin/6-api-crash.png)

5. 앱 재시작 시 저장된 레코드로 인해 크래시 반복:

![재시작 크래시](../en/0-Day%20Analysis/images/joplin/7-relaunch-crash.png)

## 영향 및 전제 조건 평가

- **전제 조건 (`AV:L/PR:L`)**: 로컬 API를 통해 트리거하려면 Web Clipper 서비스가 활성화되어 있어야 하며 로컬 설정 디렉터리의 API 토큰 접근 권한이 필요하다. 동일 권한이면 로컬 DB 파일 자체에 접근 가능한 수준이므로 GHSA/NVD에서도 **Moderate**(5.5)로 평가되었다.
- **지속성(Persistence) 영향**: 단순 일회성 크래시와 달리 앱 바이너리를 재설치해도 프로필 디렉터리의 `database.sqlite`가 유지되므로, 사용자가 직접 DB 레코드를 삭제하거나 백업에서 복원해야 정상화된다.
- **대응**: SQLite 저장 전 모델 계층(`Folder.save()` / `Note.save()`)과 REST API 경계에서 명시적 제목 길이 제한을 적용해야 한다 (`3.7.0`에서 패치).

## 타임라인

| 날짜 | 이벤트 |
| --- | --- |
| 2026-05-15 | Advisory 공개 ([GHSA-6jm8-gr87-q69x](https://github.com/laurent22/joplin/security/advisories/GHSA-6jm8-gr87-q69x)) |
| — | Joplin `3.7.0` 패치 릴리스 |
| — | `CVE-2025-57798` 할당 |

## 참고 자료

- [GHSA-6jm8-gr87-q69x](https://github.com/laurent22/joplin/security/advisories/GHSA-6jm8-gr87-q69x)
- [CVE-2025-57798](https://nvd.nist.gov/vuln/detail/CVE-2025-57798)
- [CWE-770: Allocation of Resources Without Limits or Throttling](https://cwe.mitre.org/data/definitions/770.html)
