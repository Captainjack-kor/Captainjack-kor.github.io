---
title: "Joplin — Persistent OOM DoS via Unbounded Folder/Note Title Length (CVE-2025-57798)"
severity: Moderate (5.5)
type: CWE-770 (Allocation of Resources Without Limits or Throttling)
cve: CVE-2025-57798
affected_component: "@joplin/app-desktop"
affected_version: "< 3.3.13"
patched_version: "3.7.0"
reporter: Hyeontaek Lim (Captainjack)
date: 2026-05-15
lang: en
---

| | |
| --- | --- |
| **Severity** | Moderate (CVSS 5.5) |
| **CVSS 3.1** | `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` |
| **Type** | CWE-770 (Allocation of Resources Without Limits or Throttling) |
| **CVE** | CVE-2025-57798 |
| **Affected** | `@joplin/app-desktop` < 3.3.13 |
| **Patched** | 3.7.0 |
| **Advisory** | [GHSA-6jm8-gr87-q69x](https://github.com/laurent22/joplin/security/advisories/GHSA-6jm8-gr87-q69x) |

## Summary

Joplin Desktop (< 3.3.13) does not enforce a maximum length on folder or note titles in the UI, the local Web Clipper REST API (`localhost:41184`), or the `Folder` model. Submitting an oversized (~50 MB) title persists the raw string to SQLite before the Electron renderer attempts to lay out and render it in the sidebar, exhausting memory (> 9.3 GB) and crashing the application. Because the record remains in SQLite, subsequent launches immediately crash on startup until the entry is manually removed from the database.

## Root Cause Analysis

### 1. Local REST Route (`packages/lib/services/rest/routes/folders.ts`)

The REST API handler for `POST /folders` delegates directly to `defaultAction()` without inspecting request payload size or title length:

```typescript
// packages/lib/services/rest/routes/folders.ts (lines 11, 39)
export default async function(request: Request, id: string = null, link: string = null) {
	...
	return defaultAction(BaseModel.TYPE_FOLDER, request, id, link);
}
```

### 2. Model Validation (`packages/lib/models/Folder.ts:872-907`)

`Folder.save()` checks parent self-reference, strips leading slashes, and blocks reserved titles, but applies no upper bound on `o.title.length`:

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
	// No length check on o.title — stored directly in SQLite
```

Once persisted, the Electron renderer attempts to lay out the 50 MB title string in the notebook sidebar, driving memory usage from ~755 MB idle to > 9.3 GB until the renderer crashes with OOM. Because the database write completes before rendering fails, restarting Joplin replays the same startup crash.

## Reproduction

### Test Environment & Measurements

| State | Observed Memory |
| --- | --- |
| Idle after launch | ~755 MB |
| After ~50 MB notebook title (UI or `POST /folders`) | > 9,300 MB → OOM crash |
| Subsequent app relaunch | Crashes on startup while loading saved title |

### Verification Steps

1. Start Joplin with the Web Clipper service enabled on `localhost:41184`.

![Service start](images/joplin/1-service-start.png)

2. Baseline memory remains stable around ~755 MB.

![Normal memory](images/joplin/2-normal-memory.png)

3. Submitting an oversized title causes memory to exceed 9,300 MB and terminates the app and local API service.

![OOM crash](images/joplin/3-oom-crash.png)

![Crash error](images/joplin/4-crash-error.png)

4. Confirming normal `POST /folders` behavior versus an oversized payload via the local API:

![API normal](images/joplin/5-api-normal.png)

![API crash](images/joplin/6-api-crash.png)

5. Relaunching Joplin reloads the saved SQLite row and reproduces the crash immediately on startup:

![Relaunch crash](images/joplin/7-relaunch-crash.png)

## Scope & Impact Assessment

- **Preconditions (`AV:L/PR:L`)**: Triggering via the REST API requires the Web Clipper service to be enabled and access to the local API token (stored in Joplin's local settings directory), or local UI interaction. A local attacker with read access to user profile files could already access the SQLite database directly, which is why NVD/GHSA scores this at **Moderate (5.5)**.
- **Persistence impact**: What elevates this above a transient OOM crash is persistence—reinstalling the desktop binary does not clear the SQLite profile directory, so affected users must manually delete or truncate the offending row in `database.sqlite` (or restore a backup) to recover.
- **Remediation**: Enforce an explicit title length limit at both the model layer (`Folder.save()` / `Note.save()`) and the REST API boundary before writing to SQLite (patched in Joplin `3.7.0`).

## Timeline

| Date | Event |
| --- | --- |
| 2026-05-15 | Advisory published ([GHSA-6jm8-gr87-q69x](https://github.com/laurent22/joplin/security/advisories/GHSA-6jm8-gr87-q69x)) |
| — | Patched in Joplin `3.7.0` |
| — | `CVE-2025-57798` assigned |

## References

- [GHSA-6jm8-gr87-q69x](https://github.com/laurent22/joplin/security/advisories/GHSA-6jm8-gr87-q69x)
- [CVE-2025-57798](https://nvd.nist.gov/vuln/detail/CVE-2025-57798)
- [CWE-770: Allocation of Resources Without Limits or Throttling](https://cwe.mitre.org/data/definitions/770.html)
