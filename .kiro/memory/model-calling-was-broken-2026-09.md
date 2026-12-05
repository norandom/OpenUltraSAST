---
name: model-calling-was-broken-2026-09
description: All LLM calls failed 2026-09-10..28 (bad model id + hunter OpenRouter-only); provider roles; how to smoke-test before trusting any model-backed result
metadata:
  node_type: memory
  type: project
  originSessionId: c09e30b2-39a4-4564-bc31-6ea71ffaa198
  modified: 2026-09-28T07:01:29.718Z
---

Provider roles (maintainer, 2026-09-28): **DeepSeek = LLM (chat), OpenRouter = embeddings only.** Keys live in the
repo `.env` (DEEPSEEK_API_KEY, OPENROUTER_API_KEY); load it by explicit path in scratch scripts
(`load_dotenv("/home/mc/Source/OpenUltraSAST/.env")` -- bare `load_dotenv()` asserts in stdin scripts).

From 83ab533 (2026-09-10) to cf57995 (2026-09-28) every model call failed:
- default model `deepseek-v4.1-flash` is the product name; the API only accepts `deepseek-flash` /
  `deepseek-v4-pro` (HTTP 400). `GET https://api.deepseek.com/models` lists valid ids.
- `tool_hunter.resolve_hunter_client` resolved OpenRouter only -> 401 (embeddings-scoped key).
- judge/pipeline catch endpoint errors as *degradations*, so nothing failed loudly.

**Why:** the maintainer suspected "exactly the model calling is broken" before the hunter experiment; it was.
**How to apply:** before any model-backed measurement, run a live smoke call (plain + one tool call) through the
exact client the run uses; treat any model-backed result from 09-10..09-28 as unmeasured. Independent evals
(max_model_calls=0) and the 2026-09-06 hunter number are unaffected. Related: [[reopen-a-zero-result]],
[[independent-eval-v1-state-2026-09]].

Second layer, found 2026-09-28 by probing the sink verifier on declared sites (all fixed):
- 3ffb8b4: the hunter's final-answer turn used DeepSeek JSON mode with tools attached -> content
  `{"type": "json_object"}` / `{"type":"json_object","value":[...]}` / raw DSML tool markup; answers lost.
  JSON mode 0/7 declared sites confirmed vs plain text 5/7 (6/7 at 8 steps). INVALIDATES the v2 hunter
  experiment (c4a0bd8) and the first verifier run.
- 8794884: grep_repo returned megabyte minified lines whole -> "maximum context length" HTTP 400 on every FUXA
  hunt; tool results now capped, matched lines quoted (240 chars); HTTP errors now carry the provider body.
- 267bca5: hunter tools re-read the whole repo per call (CPU-bound, hours); now memoised per root state.
Rule: probe a model-backed stage on a few KNOWN positives and read the raw replies before any batch run.
