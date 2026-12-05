---
name: php-detection-is-engine-only
description: PHP was always detected by the Joern engine (standard/deep); quick mode has no PHP rules; the PHP dev corpus to measure a quick ruleset on
metadata:
  node_type: memory
  type: project
  originSessionId: c09e30b2-39a4-4564-bc31-6ea71ffaa198
  modified: 2026-09-30T11:20:33.286Z
---

All PHP detection work (Sep 9-26, 2026: CVE-2023-23488 PMPro getMemberOrderByCode, CVE-2023-6559 MediaWiki
class.mail.php, CVE-2022-25148 WP Statistics, Ultimate Member SQLi, Semantic MediaWiki open redirect) ran through
the Joern taint engine (`ruleset/semantic/php.toml`, php2cpg) in the `openultrasast:dev` image via
`benchmarks/push/finding_dump.py`. Quick mode never had PHP rules (`ruleset/<lang>/rules.toml` exists for c,
groovy, java, javascript, python only) and the semantic extra has no PHP grammar. Verified 2026-09-30: a PHP probe
with obvious SQLi/cmdi gives quick-mode 0 findings (file read) and engine 2 findings.

**Why:** the ax loop's in-sandbox quick scan reported "0 alerts" on PHP cases -- a plausible zero from missing
coverage, not clean code. The maintainer's "php worked before" was right about the engine.

**How to apply:** never read a PHP quick-mode zero as clean. For PHP quick rules, measure on the development
corpus only: `benchmarks/push/inputs.json` pmpro-introduce/repair/benign (role development), population-v1 PHP
cases (wp-ultimate-member-sqli, wp-learnpress-sqli, phpmyfaq-captcha-ua-sqli, yeswiki-bazar-form-sqli; v1 is
spent), and the MediaWiki / WP Statistics CVE checkouts -- never population-v2 (it qualifies). Related:
[[reopen-a-zero-result]], [[target-architecture-ax-plane]].

**Update 2026-09-30 (commit 7927d6e):** quick mode now has 13 PHP rules (`ruleset/php/rules.toml`, 9 enabled, 4 shadow) derived from `semantic/php.toml`; in-sample on the dev corpus they hit the known site in 4 of 5 cases (pmpro, ultimate-member, phpmyfaq, yeswiki; LearnPress missed) at precision <= ~0.13. The engine keeps running for PHP beside them (`ENGINE_ALONGSIDE_QUICK` in `plane/engine_alerts.py`). No held-out PHP set exists: none of these numbers qualifies.

**Population v3 (PHP) frozen 2026-09-30, UNTOUCHED:** 15 cases (one untrusted_destination slot empty by rule), 13 non-WordPress; `benchmarks/independent/population-v3-php.toml`, `freeze-v3-php.json`, `protocol-v3.md` (commits d86ba28, 0a04dbf, 556717a, 3bc7927). Budget $60 total / $6 per case; shadow quick rules exploratory only (maintainer-confirmed). It is the decision engine's one-time final check (spec task 10): no scan, rule, engine, plane task or model may touch it before `prediction-v3.json` is committed.

**Latent taint.sc crash (found 2026-10-03):** main's taint.sc aborts the WHOLE batch (exit 1) on real PHP repos with class-level constant expressions: a call node outside any method has a null `.method`, and inScope/nestedInLabeled dereference it (NullPointerException ... name$extension). Repro: CPS-IT/mailqueue real source. In production that means a PHP repo scan can lose every taint answer silently-ish (degraded). Fix = null-guard (Option(c.method).exists(inScope)), via Codex on branch joern-trace; verify live + detection gates.
