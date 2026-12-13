# Frozen Langflow E0 replay

This is the governed task 6.4 replay of
`langflow-get-flow-by-id-or-endpoint-name-2c9f498` at vulnerable head
`f4a2179bfddf8581ff1b1c671bafbffd8d2886e4`. The governed outcome is **failed** at
`questions_unanswered`; the wrapper exited 1. No E1 or model call was started.

## Instrument and input

- immutable image: `sha256:7f7a613d4ae8250d275734d93859636e3bc84f0709f8a873e390678e8359e098`
- engine stamp: `2aa095f9dfc5ab47caf47d7a18750383d1fb4a3aeda26fae86fbcf50cbf1f075`
- code stamp: `ad173e1aae9cc2348da10ff9af7c75762705e2927badbfa3ec5928e83ee25666`
- asked source: `src/backend/base/langflow/helpers/flow.py`, opened at exactly 17,624 bytes before the engine run
- query ceiling: unchanged at 300 seconds
- network: disabled; memory limit: 4 GiB
- exact command: `command.txt`
- bounded command output: `run.log` (65,536-byte cap)

## Outcome

- wall time: 718.646 seconds
- engine processes: 4 (`pysrc2cpg` 1, `joern` 3)
- standalone `census.sc` processes: 0
- input proof: 329 bytes at `docs/docs/API-Reference/python-examples/api-build/build-flow-and-stream-events-2.py`
- source bytes: 15,990,139
- graph bytes: 100,844,582
- session startup: 314.326 seconds
- questions: 1 started, 0 answered
- query: dominance, 300.025 seconds, `engine_timeout`
- row cause: `engine_timeout`; exact governed phase: `questions_unanswered`

`record.json` is the current census-contract record and `report.md` is its rendered
form. The generic report's “command exits 0” line describes the inner E0 row
aggregation (the row exists); it does not override the governed wrapper outcome in
`record.json`, `failure.json`, and `run.log`, all of which record failure and wrapper
exit 1.

The first measurement attempt is retained under `attempt-1/`. It observed the same
timeout but predated the fail-closed publication repair, so it has no governed record
or report and is not the published result.

## Limitations

- FastAPI request sources remain producer-specific.
- The weak call rows from the final E0 record are listed in `record.json` under
  `governance.weak_call_rows_from_final_e0`.
- Receiver-aware member-call matching is deferred to engine work.
- This one-case E0 replay makes no recall, readiness, E1, or model claim.
