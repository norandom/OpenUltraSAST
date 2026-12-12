# DSpy driver E0 final pair

This directory publishes the governed pair that closes the delivery check in task 4.2. The two runs used
the same frozen book, image, code and store, ran sequentially with the network disabled, and made no model
calls. Both records report that `DEEPSEEK_API_KEY` and `OPENROUTER_API_KEY` were unset.

## Fixed inputs

- Commit: `8c3c1bd1b802891909b4fbb66be4cc8e835b8f08` (equal to `origin/main` at preflight).
- Image: `7a4fbd1d02faa564087579bf8a829268a578250a6328a0e5e79d5d0638c497e5`.
- Engine digest: `f61ae9dd23fd13abc2a9bbca884cf557e52e59694df78c8a4d885f4b4874c2eb`.
- Project-code digest: `5ffa75579ab74b55ad7c8675d3af3f1ffc82b2d135a96b846cb42d089cbcfc47`.
- Frozen-book digest: `a1960d395316e50eba6d5ded5521150e191da407922ef27da03a98e749b5c823`.
- The image opened the 18,930-byte book. Preflight also opened a repository source and printed its
  2,800-byte size. These checks are kept in `input-book.txt` and `input-source.txt`.

The records are nonempty: `run1-record.json` is 145,588 bytes and `run2-record.json` is 139,392 bytes.
Run 1 started at 2026-12-12 11:31:00 +01:00 and exited 0 at 15:11:51; run 2 started at 15:12:12 and
exited 0 at 17:28:27. The comparator exited 0 at 17:28:28. `prep.txt`, `image-stamp.txt` and `status.txt`
preserve the pins and exit evidence; the reports and logs preserve the per-example input, timing and
failure evidence.

## Read result

Neither family is ready, so E1 remains deferred:

| family | covered | verdict |
| --- | ---: | --- |
| access control | 2 of 5 | not ready |
| path traversal | 1 of 5 | not ready |

The access-control result is held below four by:

- `andrea9293-mcp-documentation-server-0913a4303cf82c9a`: trace `to be read`; Joern found no path and no
  dominance answer.
- `openniw-jobs-0fc947`: trace `to be read`; Joern found no path and no dominance answer.
- `langflow-get-flow-by-id-or-endpoint-name-2c9f498`: trace `to be read`; Joern timed out.

The path-traversal result is held below four by:

- `lfnovo-open-notebook-create-source-1a35240e`: no Joern source-to-sink path.
- `hkuds-vibe-trading-16a24d8276343ff1`: no Joern source-to-sink path.
- `tiny-scientist-review-paper-7fd4287`: no Joern source-to-sink path.
- `openhop-filepath-c8190fb`: no Joern source-to-sink path.

The detailed per-language counts, the ordinary-change counts, the operation each covering annotation
names, and each miss cause are in `run1-report.md` and `run2-report.md`. These missing-coverage examples
and causes are handed to `engine-change-scoped-analysis`; they do not open E1.

## Store comparison and rebuilt work

The official result in `compare.txt` establishes that all 45 successful run-1 answers came from the store
in run 2 with byte-identical annotation bodies. In total, 43 of 62 rows and both fixing-revision rows were
served from the store. Trace annotations were identical. The differing run annotation digests are fully
explained by one rebuilt failed row, not by an answered row.

Run 2 rebuilt nine engine sessions because failed or unclean work is not stored:

- `triggerdotdev-trigger.dev-30dec4b7031de737`, JavaScript: `graph_incomplete`.
- `triggerdotdev-trigger.dev-ordinary-7b2cff92f10e560c999ee34d6c00d6880c2a5f9f`, JavaScript:
  `engine_timeout`.
- `triggerdotdev-trigger.dev-ordinary-a4a08c449926ad24407f3f03e76fc2e08db9dfb7`, JavaScript:
  `engine_timeout`.
- `openniw-ordinary-35c0e29ef88f676c96de22b9d82ab4f8106f0f12`, JavaScript:
  `source_parse_failed`.
- `langflow-get-flow-by-id-or-endpoint-name-2c9f498`, Python: `engine_timeout`.
- `langflow-ordinary-42fe47d1a45d607d1bcc334837d8231723170f08`, Python:
  `engine_out_of_memory`.
- `lfnovo-open-notebook-ordinary-c439586afbb3b0fe6813b68f055607f313654b4d`, JavaScript:
  `graph_incomplete`.
- `hkuds-vibe-trading-ordinary-dce4eecd1d0ddc4f2f010f7acb0e03392cea6479`, Python:
  `engine_out_of_memory`.
- `hkuds-vibe-trading-ordinary-9e4be3bf3df633808e41802ac1f0506ff99b9168`, Python:
  `engine_out_of_memory`.

The one changed outcome remained a failure: the Trigger.dev ordinary row at
`apps/webapp/app/components/runs/v3/SharedFilters.tsx:219` changed from `engine_out_of_memory` in run 1 to
`engine_timeout` in run 2. Both `graph_incomplete` rows remained `ok=false`, `state=failed`,
`statement="engine work degraded"` and `cache=not_stored` in both runs, with their source-byte and timing
evidence retained.

## Weak trace rows

The final record contains four accepted `call unresolved` rows:

- `mage-ai-mage-ai-ordinary-a8c93b212b5e8560d4a10f6323fe9e64c5dc241a`,
  `mage_ai/tests/orchestration/test_concurrency.py:8` and `:19`.
- `langflow-ordinary-42fe47d1a45d607d1bcc334837d8231723170f08`,
  `src/backend/base/langflow/api/v1/openai_responses.py:53`.
- `hkuds-vibe-trading-ordinary-dce4eecd1d0ddc4f2f010f7acb0e03392cea6479`,
  `agent/tests/api/test_run_preview.py:207`.

They remain evidence, not clean conclusions. Receiver-aware Python member-call matching is handed to
`engine-change-scoped-analysis` rather than added as another producer rule.

## Files

- `run1-record.json`, `run2-record.json`: machine-readable E0 records.
- `run1-report.md`, `run2-report.md`: human-readable records, including readiness, causes and timings.
- `run1.log`, `run2.log`: engine and progress output.
- `compare.txt`: official pair comparison.
- `prep.txt`, `image-stamp.txt`, `input-book.txt`, `input-source.txt`, `status.txt`: preflight, input-read,
  digest and exit evidence.
