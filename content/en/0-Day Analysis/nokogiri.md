---
title: "Nokogiri < 1.19.3 — C-Heap Memory Leak via Exception Unwind in XSLT transform() (CVE-2026-79771)"
severity: Moderate (5.3)
type: CWE-401 (Missing Release of Memory after Effective Lifetime)
cve: CVE-2026-79771
affected_component: "Nokogiri C extension — ext/nokogiri/xslt_stylesheet.c"
affected_version: "< 1.19.3 (analyzed on 1.19.0)"
patched_version: "1.19.3"
affected_file: ext/nokogiri/xslt_stylesheet.c
affected_function: "rb_xslt_stylesheet_transform() (lines 279-284)"
reporter: Hyeontaek Lim (Captainjack)
date: 2026-04-17
lang: en
tags:
  - 0-day
  - nokogiri
  - memory-leak
  - ruby-c-ext
---

| | |
| --- | --- |
| **Severity** | Moderate (CVSS 5.3) |
| **CVSS 3.1** | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L` |
| **Type** | CWE-401 (Missing Release of Memory) |
| **CVE** | CVE-2026-79771 |
| **Affected** | Nokogiri < 1.19.3 *(analyzed on 1.19.0)* |
| **Patched** | 1.19.3 |
| **Affected file** | `ext/nokogiri/xslt_stylesheet.c` → `rb_xslt_stylesheet_transform()` |
| **Advisory** | [GHSA-v2fc-qm4h-8hqv](https://github.com/sparklemotion/nokogiri/security/advisories/GHSA-v2fc-qm4h-8hqv) |

## Executive Summary

CVE-2026-79771 is an unmanaged C-heap memory leak (`CWE-401`) in Nokogiri's CRuby C extension (`< 1.19.3`). Inside `rb_xslt_stylesheet_transform()`, Nokogiri allocates a `const char **` parameter array via `ruby_xcalloc()` and then converts each Ruby element with `StringValueCStr()` without an exception guard (`rb_protect()`). When any parameter contains an embedded NUL byte (`\x00`) or fails string coercion, `StringValueCStr()` invokes `rb_raise()`, unwinding the C stack via a non-local jump (`longjmp` / VM tag jump) straight past `ruby_xfree(params)`.

Each failed call leaks `(param_len + 1) * sizeof(char *)` bytes invisible to Ruby's garbage collector. Nokogiri `v1.19.3` patched `xslt_stylesheet.c` with `rb_protect()`, and a codebase-wide audit surfaced the exact same pattern in `rb_xml_document_canonicalize()`, which maintainers subsequently resolved in `v1.19.7` (PR `#3750`) using pre-conversion plus GC-managed `ALLOCV`.

---

## 1. Target Internals: CRuby Exception Unwinding vs Raw C Allocations

In C++ or Rust, RAII destructors automatically run when an exception unwinds the stack. **CRuby C extensions have no RAII.** When a CRuby C API function calls `rb_raise()`, the VM transfers control directly back to the nearest Ruby `rescue` frame via `longjmp` (or VM tag jump):

```text
Normal execution:
  rb_xslt_stylesheet_transform()
    ├── params = ruby_xcalloc(...)       [unmanaged C heap allocation]
    ├── StringValueCStr(entry)           [succeeds]
    ├── xsltApplyStylesheet(..., params)
    └── ruby_xfree(params)               [freed cleanly]

Exception unwind on NUL byte:
  rb_xslt_stylesheet_transform()
    ├── params = ruby_xcalloc(...)       [allocates (param_len + 1) * 8 bytes]
    ├── StringValueCStr("bar\x00baz") ──► rb_raise(rb_eArgError) ──► longjmp to Ruby rescue!
    ├── xsltApplyStylesheet(...)         [NEVER REACHED]
    └── ruby_xfree(params)               [SKIPPED — params LEAKED FOREVER]
```

Because Ruby strings are length-prefixed and may contain `\x00`, `StringValueCStr()` explicitly rejects embedded NUL bytes by raising `ArgumentError: string contains null byte` (and `TypeError` on non-stringable objects).

---

## 2. Entrypoint → Sink Walkthrough

In Nokogiri `v1.19.0`, [`rb_xslt_stylesheet_transform()`](https://github.com/sparklemotion/nokogiri/blob/v1.19.0/ext/nokogiri/xslt_stylesheet.c#L261-L303) accepts an optional `Array` or `Hash` of XSLT parameters:

```c
// ext/nokogiri/xslt_stylesheet.c (v1.19.0, lines 268-302)
if (T_HASH == TYPE(rb_param)) {
  rb_param = rb_funcall(rb_param, rb_intern("to_a"), 0);
  rb_param = rb_funcall(rb_param, rb_intern("flatten"), 0);
}
Check_Type(rb_param, T_ARRAY);
...
param_len = RARRAY_LEN(rb_param);
params = ruby_xcalloc((size_t)param_len + 1, sizeof(char *));
for (j = 0 ; j < param_len ; j++) {
  VALUE entry = rb_ary_entry(rb_param, j);
  const char *ptr = StringValueCStr(entry);  // raises ArgumentError (longjmp) on NUL byte
  params[j] = ptr;
}
params[param_len] = 0 ;
...
c_result_document = xsltApplyStylesheet(wrapper->ss, c_document, params);

ruby_xfree(params);  // skipped on any exception inside the loop above
```

### Leak Amplification Math

On 64-bit platforms (`sizeof(char *) == 8`), a single failed call with an array of `N` elements where the last element contains `\x00` leaks `(N + 1) * 8` bytes of unmanaged C heap memory:
- `N = 2` (`["foo", "bar\x00baz"]`) → 24 bytes + allocator overhead per call.
- `N = 100,000` (99,999 valid strings + 1 trailing NUL string) → **~800 KB leaked in a single HTTP request**.
- Calling `GC.start` in Ruby cannot reclaim `params`, because `ruby_xcalloc()` is not wrapped in a GC-tracked `TypedData` object.

---

## 3. Reproduction

```ruby
require "nokogiri"

xsl = Nokogiri::XSLT(<<~XSL)
  <xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
    <xsl:param name="foo"/>
    <xsl:template match="/"><out><xsl:value-of select="$foo"/></out></xsl:template>
  </xsl:stylesheet>
XSL

xml = Nokogiri::XML("<root/>")

100_000.times do
  begin
    xsl.transform(xml, ["foo", "bar\x00baz"])
  rescue ArgumentError
  end
end

puts "RSS: #{`ps -o rss= -p #{$$}`.strip.to_i / 1024} MB"
```

With valid parameters (`"bar"`), RSS remains flat. With a NUL byte (or non-string entry triggering `TypeError`), RSS increases linearly and never drops after `GC.start`.

---

## 4. Patch Analysis (`v1.19.3`) & Real Sibling Variant (`v1.19.7`)

### Fix for `CVE-2026-79771` ([`v1.19.0 → v1.19.3`](https://github.com/sparklemotion/nokogiri/compare/v1.19.0...v1.19.3))

Nokogiri `v1.19.3` isolated the `StringValueCStr()` loop into `build_xslt_params()` under `rb_protect()`, freeing `params` before propagating the exception with `rb_jump_tag(state)`:

```diff
--- a/ext/nokogiri/xslt_stylesheet.c (v1.19.0)
+++ b/ext/nokogiri/xslt_stylesheet.c (v1.19.3)
+typedef struct {
+  VALUE rb_param;
+  long param_len;
+  const char **params;
+} build_xslt_params_args_t;
+
+static VALUE
+build_xslt_params(VALUE args_ptr)
+{
+  build_xslt_params_args_t *args = (build_xslt_params_args_t *)args_ptr;
+  for (long j = 0; j < args->param_len; j++) {
+    VALUE entry = rb_ary_entry(args->rb_param, j);
+    args->params[j] = StringValueCStr(entry);
+  }
+  return Qnil;
+}
...
   param_len = RARRAY_LEN(rb_param);
   params = ruby_xcalloc((size_t)param_len + 1, sizeof(char *));
-  for (j = 0 ; j < param_len ; j++) {
-    VALUE entry = rb_ary_entry(rb_param, j);
-    const char *ptr = StringValueCStr(entry);
-    params[j] = ptr;
+  {
+    build_xslt_params_args_t args = { rb_param, param_len, params };
+    int state = 0;
+
+    rb_protect(build_xslt_params, (VALUE)&args, &state);
+    if (state) {
+      ruby_xfree(params);
+      rb_jump_tag(state);
+    }
   }
```

### Variant Analysis: All Direct `ruby_xcalloc()` / `ruby_xmalloc()` Sites in `ext/nokogiri/`

| File & Line (`v1.19.0`) | Allocation | Subsequent Raising Call | Status |
| --- | --- | --- | --- |
| [`xslt_stylesheet.c:279`](https://github.com/sparklemotion/nokogiri/blob/v1.19.0/ext/nokogiri/xslt_stylesheet.c#L279) | `params = ruby_xcalloc(...)` | `StringValueCStr(entry)` | **CVE-2026-79771** — fixed in `v1.19.3` (`rb_protect`) |
| [`xml_document.c:647`](https://github.com/sparklemotion/nokogiri/blob/v1.19.0/ext/nokogiri/xml_document.c#L646-L658) | `c_namespaces = ruby_xcalloc(...)` | `StringValueCStr(entry)` | **Sibling variant** — fixed later in [`v1.19.7` (`2098e2782d`, PR #3750)](https://github.com/sparklemotion/nokogiri/commit/2098e2782d) |
| `xml_xpath_context.c:231` | `argv = ruby_xcalloc(...)` | `rb_funcall2(...)` | Separate callback path |

Notably, PR `#3750` in `v1.19.7` fixed the sibling `rb_xml_document_canonicalize()` site with an even cleaner two-step pattern than `rb_protect`:
1. Validate/convert every element via `StringValueCStr()` **before** allocating any C buffer (zero leak on exception).
2. Allocate the temporary buffer with **`ALLOCV(rb_namespaces_buffer, size)`** (GC-managed) and copy prefix bytes so GC compaction cannot relocate embedded strings under `libxml2`.

---

## 5. Exploitability Assessment

- **No memory corruption / no RCE**: This is strictly a C-heap leak (`CWE-401`). It produces no out-of-bounds read, write, or use-after-free.
- **Practical impact**: **Denial of Service (OOM)** against long-running Ruby services (e.g., Rails web workers) that pass attacker-influenced inputs into `Nokogiri::XSLT#transform` parameters and rescue exceptions, matching CVSS Moderate (5.3).

## Timeline

| Date | Event |
| --- | --- |
| 2026-04-17 | Reported to Nokogiri maintainers |
| 2026-08 | Patched in Nokogiri `1.19.3` |
| 2026-08-25 | `CVE-2026-79771` assigned ([GHSA-v2fc-qm4h-8hqv](https://github.com/sparklemotion/nokogiri/security/advisories/GHSA-v2fc-qm4h-8hqv)) |
| 2026-11-02 | Sibling C14N variant fixed in Nokogiri `1.19.7` (commit [`2098e2782d`](https://github.com/sparklemotion/nokogiri/commit/2098e2782d)) |

## References

- [GHSA-v2fc-qm4h-8hqv](https://github.com/sparklemotion/nokogiri/security/advisories/GHSA-v2fc-qm4h-8hqv)
- [CVE-2026-79771](https://www.cve.org/CVERecord?id=CVE-2026-79771)
- [Nokogiri v1.19.0 → v1.19.3 Compare](https://github.com/sparklemotion/nokogiri/compare/v1.19.0...v1.19.3)
- [Sibling C14N fix commit `2098e2782d` (PR #3750, v1.19.7)](https://github.com/sparklemotion/nokogiri/commit/2098e2782d)
- [CWE-401: Missing Release of Memory after Effective Lifetime](https://cwe.mitre.org/data/definitions/401.html)
