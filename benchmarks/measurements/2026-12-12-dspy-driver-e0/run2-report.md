# E0, the delivery check of the dspy driver

- book: a1960d395316e50eba6d5ded5521150e191da407922ef27da03a98e749b5c823 (frozen 2026-12-03)
- changes: 30, 10 vulnerable, 20 ordinary
- image stamp, engine digest (in the Joern cache key): f61ae9dd23fd13abc2a9bbca884cf557e52e59694df78c8a4d885f4b4874c2eb (4619 entries, 2588371609 bytes under /opt/joern-cli, /opt/java/openjdk, /venv, without the package)
- code digest (the package and the driver, not in the Joern cache key): 5ffa75579ab74b55ad7c8675d3af3f1ffc82b2d135a96b846cb42d089cbcfc47 (381 entries, 4772863 bytes under /app/benchmarks/driver, /venv/bin/ousast, /venv/lib/python3.12/site-packages/openultrasast, /venv/lib/python3.12/site-packages/openultrasast-2.2.0a1.dist-info)
- engine as the run finds it: JAVA_HOME /opt/java/openjdk, joern /opt/joern-cli/joern, joern-parse /opt/joern-cli/joern-parse, jssrc2cpg /opt/joern-cli/jssrc2cpg.sh, pysrc2cpg /opt/joern-cli/pysrc2cpg, java /opt/java/openjdk/bin/java
- reserved-repository guard: 12 identities read from 1 of benchmarks/valid/pilot/pool-valid.toml, 1 of benchmarks/measurements/*/accepted_repos.json, 21 of benchmarks/measurements/*/NOTES.md
- API keys: none set (checked: DEEPSEEK_API_KEY, OPENROUTER_API_KEY)
- engine sessions started: 9, by the recorded cause of their rows: engine_out_of_memory 3, engine_timeout 3, graph_incomplete 2, source_parse_failed 1
- engine processes started: 35 (joern 23, joern-parse 4, jssrc2cpg 5, pysrc2cpg 3); every process started: 437
- wall: 8173.1 s; annotation digest: b471b388b9210f1a1a8a05bcebfbc010c1f59f2d0d16e2a0d7db670f62dc3ebd
- changes not measured: none
- the command exits 0: every change was measured
- engine sessions started in under one second: 0 (a JVM takes seconds to start; read these before their rows)

## Readiness

One verdict per family: ready when at least four of five vulnerable examples are covered by any annotation, trace or Joern (requirement 5.4, Amendment 16); not measured when a change was not. For path, covered means a source-to-sink flow reaches the labelled function: a Joern answer with a dominance answer and no flow is counted under dominance only and does not cover. The columns per producer are counts beside the verdict, not verdicts.

| family | covered by any annotation | readiness | trace covers | joern covers | joern dominance only | covered, fix still flows |
|---|---|---|---|---|---|---|
| access_control | 2 of 5 | not ready | 2 of 5 | 1 of 5 | - | - |
| path | 1 of 5 | not ready | - | 1 of 5 | 0 | 1 of 1 |

- access_control: not ready, held by andrea9293-mcp-documentation-server-0913a4303cf82c9a (typescript: trace failed: to be read, joern empty: no source-to-sink path; dominance: none); openniw-jobs-0fc947 (python: trace failed: to be read, joern empty: no source-to-sink path; dominance: none); langflow-get-flow-by-id-or-endpoint-name-2c9f498 (python: trace failed: to be read, joern failed: engine timed out: engine_timeout)
- path: not ready, held by lfnovo-open-notebook-create-source-1a35240e (python: joern empty: no source-to-sink path; dominance: none); hkuds-vibe-trading-16a24d8276343ff1 (python: joern empty: no source-to-sink path; dominance: none); tiny-scientist-review-paper-7fd4287 (python: joern empty: no source-to-sink path; dominance: none); openhop-filepath-c8190fb (typescript: joern empty: no source-to-sink path; dominance: none)

A covered path example means a route-handler parameter or request accessor reaches a listed file sink in the labelled function; it does not say the flow is the defect: see the column "covered, fix still flows" (whether the fixing revision still receives a flow) and the count of ordinary changes that received a flow (Amendment 19).

Ordinary changes that received a flow (at least one Joern row with a flow): 0 of 20. Ordinary changes with a present annotation: trace 1 of 20, joern 2 of 20.

## Vulnerable examples by family and language

| family | language | examples | covered by any annotation | trace present | trace empty | trace failed | joern present | joern empty | joern failed |
|---|---|---|---|---|---|---|---|---|---|
| access_control | python | 3 | 1 | 1 | 0 | 2 | 1 | 1 | 1 |
| access_control | typescript | 2 | 1 | 1 | 0 | 1 | 0 | 1 | 1 |
| path | python | 4 | 1 | 0 | 0 | 4 | 1 | 3 | 0 |
| path | typescript | 1 | 0 | 0 | 0 | 1 | 0 | 1 | 0 |

## Vulnerable examples

| case | family | language | labelled rows | trace | joern | covered by | flows | dominance answers | guard is a decorator | fix still flows |
|---|---|---|---|---|---|---|---|---|---|---|
| triggerdotdev-trigger.dev-30dec4b7031de737 | access_control | typescript | 1 | present | failed: engine work degraded: graph_incomplete | trace | 0 | 0 | no | - |
| mage-ai-mage-ai-c9810ee637c308c0 | access_control | python | 1 | present | present | trace, joern | 0 | 1 | no | - |
| andrea9293-mcp-documentation-server-0913a4303cf82c9a | access_control | typescript | 1 | failed: to be read | empty: no source-to-sink path; dominance: none | none | 0 | 0 | no | - |
| openniw-jobs-0fc947 | access_control | python | 1 | failed: to be read | empty: no source-to-sink path; dominance: none | none | 0 | 0 | no | - |
| langflow-get-flow-by-id-or-endpoint-name-2c9f498 | access_control | python | 1 | failed: to be read | failed: engine timed out: engine_timeout | none | 0 | 0 | no | - |
| lfnovo-open-notebook-create-source-1a35240e | path | python | 1 | failed: to be read | empty: no source-to-sink path; dominance: none | none | 0 | 0 | - | - |
| hkuds-vibe-trading-16a24d8276343ff1 | path | python | 1 | failed: to be read | empty: no source-to-sink path; dominance: none | none | 0 | 0 | - | - |
| changedetectionio-static-content-9d38b45 | path | python | 1 | failed: to be read | present | joern | 10 | 0 | - | yes: sink send_from_directory(os.path.join(datastore_o.datastore_path, filename), screenshot_filename) file changedetectionio/flask_app.py line 734 method static_content; sink send_from_directory(watch.data_dir, favicon_filename) file changedetectionio/flask_app.py line 759 method static_content; sink send_from_directory(watch_directory, "elements.deflate") file changedetectionio/flask_app.py line 776 method static_content; sink send_from_directory(static_path, filename) file changedetectionio/flask_app.py line 808 method static_content; sink send_from_directory(f"static/{group}", path = filename) file changedetectionio/flask_app.py line 820 method static_content |
| tiny-scientist-review-paper-7fd4287 | path | python | 1 | failed: to be read | empty: no source-to-sink path; dominance: none | none | 0 | 0 | - | - |
| openhop-filepath-c8190fb | path | typescript | 1 | failed: to be read | empty: no source-to-sink path; dominance: none | none | 0 | 0 | - | - |

Guard is a decorator: the decorators written above the labelled function at the vulnerable head and at the fixing revision, read with the parser that gives the Joern producer its decorator lines (asked_subject._decorators_above); the guard is a decorator when the fix adds, removes or changes a decorator of the function, and it is not when the fix leaves them as they are.

Fix still flows (covered path examples only): the same change measured at the book's fixing revision (its base; the push runs from the vulnerable head, its parent) with the same producers and cache, asked about the labelled function there: the function of the same name in the same place among its namesakes. yes: a flow reaches it, with the flow's sink line; no: every labelled row is present without a flow or empty; not measured: a labelled row failed or the check could not be made.

## What the covering annotations name

Per vulnerable example and producer, the operation each annotation that covers the labelled function names, so a person can read whether it is the vulnerable one (Amendment 18): Joern's dominance operation or flow sink with its file and line (for path, only flows cover), the trace's operation with its line and the function of its last hop.

| case | family | producer | operation named |
|---|---|---|---|
| triggerdotdev-trigger.dev-30dec4b7031de737 | access_control | trace | operation privileged_action remix-handler line 12 (last hop action) |
| mage-ai-mage-ai-c9810ee637c308c0 | access_control | trace | operation protected_read orm-read line 71 (last hop open) |
| mage-ai-mage-ai-c9810ee637c308c0 | access_control | joern | operation Oauth2Application.query.filter(Oauth2Application.client_id == api_key) file mage_ai/server/terminal_server.py line 71 method open |
| andrea9293-mcp-documentation-server-0913a4303cf82c9a | access_control | - | none covers |
| openniw-jobs-0fc947 | access_control | - | none covers |
| langflow-get-flow-by-id-or-endpoint-name-2c9f498 | access_control | - | none covers |
| lfnovo-open-notebook-create-source-1a35240e | path | - | none covers |
| hkuds-vibe-trading-16a24d8276343ff1 | path | - | none covers |
| changedetectionio-static-content-9d38b45 | path | joern | sink send_from_directory(os.path.join(datastore_o.datastore_path, filename), screenshot_filename) file changedetectionio/flask_app.py line 729 method static_content |
| changedetectionio-static-content-9d38b45 | path | joern | sink send_from_directory(watch.data_dir, favicon_filename) file changedetectionio/flask_app.py line 754 method static_content |
| changedetectionio-static-content-9d38b45 | path | joern | sink send_from_directory(watch_directory, "elements.deflate") file changedetectionio/flask_app.py line 771 method static_content |
| changedetectionio-static-content-9d38b45 | path | joern | sink send_from_directory(static_path, filename) file changedetectionio/flask_app.py line 803 method static_content |
| changedetectionio-static-content-9d38b45 | path | joern | sink send_from_directory(f"static/{group}", path = filename) file changedetectionio/flask_app.py line 815 method static_content |
| tiny-scientist-review-paper-7fd4287 | path | - | none covers |
| openhop-filepath-c8190fb | path | - | none covers |

## Causes

The vulnerable examples a producer does not cover, by state, statement and recorded reason.

### trace

| state | statement | reason | count | examples |
|---|---|---|---|---|
| failed | to be read | - | 8 | andrea9293-mcp-documentation-server-0913a4303cf82c9a, changedetectionio-static-content-9d38b45, hkuds-vibe-trading-16a24d8276343ff1, langflow-get-flow-by-id-or-endpoint-name-2c9f498, lfnovo-open-notebook-create-source-1a35240e, openhop-filepath-c8190fb, openniw-jobs-0fc947, tiny-scientist-review-paper-7fd4287 |

### joern

| state | statement | reason | count | examples |
|---|---|---|---|---|
| empty | no source-to-sink path; dominance: none | - | 6 | andrea9293-mcp-documentation-server-0913a4303cf82c9a, hkuds-vibe-trading-16a24d8276343ff1, lfnovo-open-notebook-create-source-1a35240e, openhop-filepath-c8190fb, openniw-jobs-0fc947, tiny-scientist-review-paper-7fd4287 |
| failed | engine timed out | engine_timeout | 1 | langflow-get-flow-by-id-or-endpoint-name-2c9f498 |
| failed | engine work degraded | graph_incomplete | 1 | triggerdotdev-trigger.dev-30dec4b7031de737 |

## Ordinary examples

20 ordinary examples (requirement 5.3).

| producer | examples with a present annotation | rows present | rows empty | rows failed | rows masked |
|---|---|---|---|---|---|
| trace | 1 | 1 | 0 | 50 | 0 |
| joern | 2 | 2 | 32 | 17 | 0 |

## Producer times

Start-up once per engine session, apart from the query time (requirement 5.6).

The parts of a change overlap (its rows' time holds the trace's and the engine's); its wall time is apart.

| case | wall s | checkout s | rows s | trace s | joern start-up s | joern query s |
|---|---|---|---|---|---|---|
| triggerdotdev-trigger.dev-30dec4b7031de737 | 1397.4 | 0.5 | 1396.5 | 60.3 | 785.1 | 514.7 |
| triggerdotdev-trigger.dev-ordinary-7b2cff92f10e560c999ee34d6c00d6880c2a5f9f | 1052.8 | 1.1 | 1051.2 | 86.7 | 900.4 | 0.0 |
| triggerdotdev-trigger.dev-ordinary-a4a08c449926ad24407f3f03e76fc2e08db9dfb7 | 1061.8 | 1.2 | 1060.1 | 90.0 | 900.4 | 0.0 |
| mage-ai-mage-ai-c9810ee637c308c0 | 79.4 | 0.7 | 78.6 | 58.4 | 0.0 | 0 |
| mage-ai-mage-ai-ordinary-03a5ef8fea4b88d8505644ac4802d3ef0a68b82a | 304.8 | 1.4 | 303.3 | 245.5 | 0.0 | 0 |
| mage-ai-mage-ai-ordinary-a8c93b212b5e8560d4a10f6323fe9e64c5dc241a | 308.7 | 1.4 | 307.2 | 245.0 | 0.0 | 0 |
| andrea9293-mcp-documentation-server-0913a4303cf82c9a | 1.1 | 0.0 | 1.0 | 0.3 | 0.0 | 0 |
| andrea9293-mcp-documentation-server-ordinary-5c4d84b4f6214400e50991df13e65feaed058605 | 1.1 | 0.0 | 1.0 | 0.4 | 0.0 | 0 |
| andrea9293-mcp-documentation-server-ordinary-ddf4e1cc3e6ac4477408878fbbe6e4cd6918de8a | 0.7 | 0.0 | 0.7 | 0.1 | 0.0 | 0 |
| openniw-jobs-0fc947 | 1.3 | 0.1 | 1.2 | 0.5 | 0.0 | 0 |
| openniw-ordinary-35c0e29ef88f676c96de22b9d82ab4f8106f0f12 | 47.4 | 0.1 | 47.3 | 9.7 | 35.5 | 0.0 |
| openniw-ordinary-66894ec6e00ac5cabf82ec1ac73f1843cef63ff6 | 19.5 | 0.1 | 19.4 | 17.2 | 0.0 | 0 |
| langflow-get-flow-by-id-or-endpoint-name-2c9f498 | 588.4 | 1.7 | 586.3 | 42.3 | 498.0 | 0.0 |
| langflow-ordinary-42fe47d1a45d607d1bcc334837d8231723170f08 | 1093.2 | 1.4 | 1091.6 | 55.4 | 970.6 | 0.0 |
| langflow-ordinary-01d0d04d74a808598d9eb8f49eef726357c1ee34 | 116.3 | 1.6 | 114.5 | 54.5 | 0.0 | 0 |
| lfnovo-open-notebook-create-source-1a35240e | 10.1 | 0.1 | 10.0 | 5.2 | 0.0 | 0 |
| lfnovo-open-notebook-ordinary-f0ca1382b7dc4d1ebeb769d5f4ba12bda403eb42 | 13.2 | 0.1 | 13.1 | 6.3 | 0.0 | 0 |
| lfnovo-open-notebook-ordinary-c439586afbb3b0fe6813b68f055607f313654b4d | 138.0 | 0.1 | 137.9 | 6.3 | 79.4 | 45.0 |
| hkuds-vibe-trading-16a24d8276343ff1 | 17.0 | 0.3 | 16.8 | 12.1 | 0.0 | 0 |
| hkuds-vibe-trading-ordinary-dce4eecd1d0ddc4f2f010f7acb0e03392cea6479 | 928.9 | 0.8 | 928.0 | 45.8 | 834.9 | 0.0 |
| hkuds-vibe-trading-ordinary-9e4be3bf3df633808e41802ac1f0506ff99b9168 | 901.7 | 0.8 | 900.7 | 45.6 | 808.1 | 0.0 |
| changedetectionio-static-content-9d38b45 | 10.7 | 0.2 | 10.5 | 4.8 | 0.0 | 0 |
| changedetectionio-ordinary-e6a023a56c8712d42e7125f956147421ee3a1000 | 19.3 | 0.2 | 19.1 | 9.2 | 0.0 | 0 |
| changedetectionio-ordinary-387ebbaf2516df69740c7e3e9eedbca7c62a20bb | 19.3 | 0.3 | 19.0 | 9.6 | 0.0 | 0 |
| tiny-scientist-review-paper-7fd4287 | 3.1 | 0.1 | 3.0 | 1.6 | 0.0 | 0 |
| tiny-scientist-ordinary-ce3e036c3caafa657b0c014e06fe1215ed44b145 | 3.7 | 0.1 | 3.7 | 1.7 | 0.0 | 0 |
| tiny-scientist-ordinary-2ec90d3b19c448a060c79efa0e2e8a06317e2bf8 | 7.6 | 0.1 | 7.6 | 3.0 | 0.0 | 0 |
| openhop-filepath-c8190fb | 2.5 | 0.1 | 2.4 | 1.3 | 0.0 | 0 |
| openhop-ordinary-c502a9ec698eeb2c4b57b66ee2c8c6b007f6cebe | 2.4 | 0.1 | 2.3 | 1.2 | 0.0 | 0 |
| openhop-ordinary-e01f7e73731521bbeb3f3302bbb73f8fe351d2ad | 2.4 | 0.1 | 2.3 | 1.2 | 0.0 | 0 |
| changedetectionio-static-content-9d38b45 (fixing revision) | 10.9 | 0.1 | 10.6 | 4.8 | 0.0 | 0 |

| case | build language | rows | from the store | started | start-up s | query s | exit | source bytes | cause of its rows |
|---|---|---|---|---|---|---|---|---|---|
| triggerdotdev-trigger.dev-30dec4b7031de737 | javascript | 1 | 0 | yes | 785.1 | 514.7 | [0] | 23216187 | graph_incomplete 1 |
| triggerdotdev-trigger.dev-ordinary-7b2cff92f10e560c999ee34d6c00d6880c2a5f9f | javascript | 1 | 0 | yes | 900.4 | 0.0 | - | 0 | engine_timeout 1 |
| triggerdotdev-trigger.dev-ordinary-a4a08c449926ad24407f3f03e76fc2e08db9dfb7 | javascript | 3 | 0 | yes | 900.4 | 0.0 | - | 0 | engine_timeout 3 |
| mage-ai-mage-ai-c9810ee637c308c0 | python | 1 | 1 | no | 0.0 | 0 | - | 0 | - |
| mage-ai-mage-ai-ordinary-03a5ef8fea4b88d8505644ac4802d3ef0a68b82a | python | 1 | 1 | no | 0.0 | 0 | - | 0 | - |
| mage-ai-mage-ai-ordinary-a8c93b212b5e8560d4a10f6323fe9e64c5dc241a | python | 3 | 3 | no | 0.0 | 0 | - | 0 | - |
| andrea9293-mcp-documentation-server-0913a4303cf82c9a | javascript | 1 | 1 | no | 0.0 | 0 | - | 0 | - |
| andrea9293-mcp-documentation-server-ordinary-5c4d84b4f6214400e50991df13e65feaed058605 | javascript | 1 | 1 | no | 0.0 | 0 | - | 0 | - |
| andrea9293-mcp-documentation-server-ordinary-ddf4e1cc3e6ac4477408878fbbe6e4cd6918de8a | javascript | 1 | 1 | no | 0.0 | 0 | - | 0 | - |
| openniw-jobs-0fc947 | python | 1 | 1 | no | 0.0 | 0 | - | 0 | - |
| openniw-ordinary-35c0e29ef88f676c96de22b9d82ab4f8106f0f12 | javascript | 3 | 2 | yes | 35.5 | 0.0 | [0] | 146925 | source_parse_failed 1 |
| openniw-ordinary-35c0e29ef88f676c96de22b9d82ab4f8106f0f12 | unknown | 1 | 0 | no | 0.0 | 0 | - | 0 | - |
| openniw-ordinary-66894ec6e00ac5cabf82ec1ac73f1843cef63ff6 | javascript | 1 | 1 | no | 0.0 | 0 | - | 0 | - |
| openniw-ordinary-66894ec6e00ac5cabf82ec1ac73f1843cef63ff6 | unknown | 1 | 0 | no | 0.0 | 0 | - | 0 | - |
| langflow-get-flow-by-id-or-endpoint-name-2c9f498 | python | 1 | 0 | yes | 498.0 | 0.0 | - | 0 | engine_timeout 1 |
| langflow-ordinary-42fe47d1a45d607d1bcc334837d8231723170f08 | python | 2 | 0 | yes | 970.6 | 0.0 | [1] | 0 | engine_out_of_memory 2 |
| langflow-ordinary-01d0d04d74a808598d9eb8f49eef726357c1ee34 | javascript | 2 | 2 | no | 0.0 | 0 | - | 0 | - |
| lfnovo-open-notebook-create-source-1a35240e | python | 1 | 1 | no | 0.0 | 0 | - | 0 | - |
| lfnovo-open-notebook-ordinary-f0ca1382b7dc4d1ebeb769d5f4ba12bda403eb42 | python | 3 | 3 | no | 0.0 | 0 | - | 0 | - |
| lfnovo-open-notebook-ordinary-f0ca1382b7dc4d1ebeb769d5f4ba12bda403eb42 | unknown | 1 | 0 | no | 0.0 | 0 | - | 0 | - |
| lfnovo-open-notebook-ordinary-c439586afbb3b0fe6813b68f055607f313654b4d | javascript | 1 | 0 | yes | 79.4 | 45.0 | [0] | 1993705 | graph_incomplete 1 |
| lfnovo-open-notebook-ordinary-c439586afbb3b0fe6813b68f055607f313654b4d | unknown | 1 | 0 | no | 0.0 | 0 | - | 0 | - |
| hkuds-vibe-trading-16a24d8276343ff1 | python | 1 | 1 | no | 0.0 | 0 | - | 0 | - |
| hkuds-vibe-trading-ordinary-dce4eecd1d0ddc4f2f010f7acb0e03392cea6479 | python | 3 | 0 | yes | 834.9 | 0.0 | [1] | 0 | engine_out_of_memory 3 |
| hkuds-vibe-trading-ordinary-9e4be3bf3df633808e41802ac1f0506ff99b9168 | python | 2 | 0 | yes | 808.1 | 0.0 | [1] | 0 | engine_out_of_memory 2 |
| changedetectionio-static-content-9d38b45 | python | 2 | 2 | no | 0.0 | 0 | - | 0 | - |
| changedetectionio-static-content-9d38b45 (fixing revision) | python | 2 | 2 | no | 0.0 | 0 | - | 0 | - |
| changedetectionio-ordinary-e6a023a56c8712d42e7125f956147421ee3a1000 | python | 5 | 5 | no | 0.0 | 0 | - | 0 | - |
| changedetectionio-ordinary-387ebbaf2516df69740c7e3e9eedbca7c62a20bb | python | 2 | 2 | no | 0.0 | 0 | - | 0 | - |
| tiny-scientist-review-paper-7fd4287 | python | 1 | 1 | no | 0.0 | 0 | - | 0 | - |
| tiny-scientist-ordinary-ce3e036c3caafa657b0c014e06fe1215ed44b145 | python | 3 | 3 | no | 0.0 | 0 | - | 0 | - |
| tiny-scientist-ordinary-2ec90d3b19c448a060c79efa0e2e8a06317e2bf8 | python | 7 | 7 | no | 0.0 | 0 | - | 0 | - |
| openhop-filepath-c8190fb | javascript | 1 | 1 | no | 0.0 | 0 | - | 0 | - |
| openhop-ordinary-c502a9ec698eeb2c4b57b66ee2c8c6b007f6cebe | javascript | 1 | 1 | no | 0.0 | 0 | - | 0 | - |
| openhop-ordinary-e01f7e73731521bbeb3f3302bbb73f8fe351d2ad | javascript | 2 | 2 | no | 0.0 | 0 | - | 0 | - |

## Joern cache

| state | rows |
|---|---|
| hit | 43 |
| not_stored | 14 |
| off_no_key | 5 |

Rows not stored: 14.

Rows of the fixing-revision checks, by cache state: hit 2.

## Rows

Every row with the bytes its producers read and the engine's exit status.

| case | row | label | trace | trace bytes | joern | cache | joern bytes | exit | query s |
|---|---|---|---|---|---|---|---|---|---|
| triggerdotdev-trigger.dev-30dec4b7031de737 | apps/webapp/app/routes/api.v1.deployments.$deploymentId.cancel.ts:12 | 1 | present | 323404 | failed: engine work degraded: graph_incomplete | not_stored | 23216187 | 0 | 514.7 |
| triggerdotdev-trigger.dev-ordinary-7b2cff92f10e560c999ee34d6c00d6880c2a5f9f | apps/webapp/app/components/runs/v3/SharedFilters.tsx:219 | 0 | failed: to be read | 35308 | failed: engine timed out: engine_timeout | not_stored | 0 | - | 0.0 |
| triggerdotdev-trigger.dev-ordinary-a4a08c449926ad24407f3f03e76fc2e08db9dfb7 | apps/webapp/app/components/BackgroundWrapper.tsx:34 | 0 | failed: to be read | 3171 | failed: engine timed out: engine_timeout | not_stored | 0 | - | 0.0 |
| triggerdotdev-trigger.dev-ordinary-a4a08c449926ad24407f3f03e76fc2e08db9dfb7 | apps/webapp/app/routes/_app.orgs.$organizationSlug_.select-plan/route.tsx:72 | 0 | failed: to be read | 4052 | failed: engine timed out: engine_timeout | not_stored | 0 | - | 0.0 |
| triggerdotdev-trigger.dev-ordinary-a4a08c449926ad24407f3f03e76fc2e08db9dfb7 | apps/webapp/app/routes/_app.orgs.$organizationSlug_.select-plan_.card/route.tsx:105 | 0 | failed: to be read | 7479 | failed: engine timed out: engine_timeout | not_stored | 0 | - | 0.0 |
| mage-ai-mage-ai-c9810ee637c308c0 | mage_ai/server/terminal_server.py:54 | 1 | present | 4181 | present | hit | 4181 | - | 0.0 |
| mage-ai-mage-ai-ordinary-03a5ef8fea4b88d8505644ac4802d3ef0a68b82a | mage_ai/data_preparation/models/block/dynamic/utils.py:514 | 0 | failed: to be read | 35451 | empty: no source-to-sink path; dominance: none | hit | 35451 | - | 0.0 |
| mage-ai-mage-ai-ordinary-a8c93b212b5e8560d4a10f6323fe9e64c5dc241a | mage_ai/orchestration/concurrency.py:25 | 0 | failed: to be read | 809 | empty: no source-to-sink path; dominance: none | hit | 809 | - | 0.0 |
| mage-ai-mage-ai-ordinary-a8c93b212b5e8560d4a10f6323fe9e64c5dc241a | mage_ai/tests/orchestration/test_concurrency.py:8 | 0 | failed: call unresolved | 1002 | empty: no source-to-sink path; dominance: none | hit | 1002 | - | 0.0 |
| mage-ai-mage-ai-ordinary-a8c93b212b5e8560d4a10f6323fe9e64c5dc241a | mage_ai/tests/orchestration/test_concurrency.py:19 | 0 | failed: call unresolved | 1002 | empty: no source-to-sink path; dominance: none | hit | 1002 | - | 0.0 |
| andrea9293-mcp-documentation-server-0913a4303cf82c9a | src/web-server.ts:24 | 1 | failed: to be read | 398835 | empty: no source-to-sink path; dominance: none | hit | 11569 | - | 0.0 |
| andrea9293-mcp-documentation-server-ordinary-5c4d84b4f6214400e50991df13e65feaed058605 | src/web-server.ts:24 | 0 | failed: to be read | 11967 | empty: no source-to-sink path; dominance: none | hit | 11967 | - | 0.0 |
| andrea9293-mcp-documentation-server-ordinary-ddf4e1cc3e6ac4477408878fbbe6e4cd6918de8a | src/server.ts:530 | 0 | failed: to be read | 25089 | empty: no source-to-sink path; dominance: none | hit | 25089 | - | 0.0 |
| openniw-jobs-0fc947 | backend/app/routers/jobs.py:10 | 1 | failed: to be read | 948 | empty: no source-to-sink path; dominance: none | hit | 948 | - | 0.0 |
| openniw-ordinary-35c0e29ef88f676c96de22b9d82ab4f8106f0f12 | readme.md:9 | 0 | failed: language not supported | 10844 | failed: language not supported: language_unsupported | off_no_key | 0 | - | 0.0 |
| openniw-ordinary-35c0e29ef88f676c96de22b9d82ab4f8106f0f12 | webpage/app/layout.tsx:27 | 0 | failed: to be read | 1687 | empty: no source-to-sink path; dominance: none | hit | 1687 | - | 0.0 |
| openniw-ordinary-35c0e29ef88f676c96de22b9d82ab4f8106f0f12 | webpage/app/page.tsx:42 | 0 | failed: ValueError | 9455 | failed: source could not be read: source_parse_failed | off_no_key | 146925 | 0 | 0.0 |
| openniw-ordinary-35c0e29ef88f676c96de22b9d82ab4f8106f0f12 | webpage/components/nav.tsx:3 | 0 | failed: to be read | 2554 | empty: no source-to-sink path; dominance: none | hit | 2554 | - | 0.0 |
| openniw-ordinary-66894ec6e00ac5cabf82ec1ac73f1843cef63ff6 | readme.md:440 | 0 | failed: language not supported | 31065 | failed: language not supported: language_unsupported | off_no_key | 0 | - | 0.0 |
| openniw-ordinary-66894ec6e00ac5cabf82ec1ac73f1843cef63ff6 | webpage/app/page.tsx:14 | 0 | failed: to be read | 20913 | empty: no source-to-sink path; dominance: none | hit | 20913 | - | 0.0 |
| langflow-get-flow-by-id-or-endpoint-name-2c9f498 | src/backend/base/langflow/helpers/flow.py:399 | 1 | failed: to be read | 69233 | failed: engine timed out: engine_timeout | not_stored | 0 | - | 0.0 |
| langflow-ordinary-42fe47d1a45d607d1bcc334837d8231723170f08 | src/backend/base/langflow/api/v1/openai_responses.py:53 | 0 | failed: call unresolved | 38652 | failed: engine out of memory: engine_out_of_memory | not_stored | 0 | 1 | 0.0 |
| langflow-ordinary-42fe47d1a45d607d1bcc334837d8231723170f08 | src/backend/base/langflow/api/v1/openai_responses.py:105 | 0 | failed: to be read | 38652 | failed: engine out of memory: engine_out_of_memory | not_stored | 0 | 1 | 0.0 |
| langflow-ordinary-01d0d04d74a808598d9eb8f49eef726357c1ee34 | src/frontend/src/customization/utils/custom-normalizeApiTimeStamp.ts:1 | 0 | failed: to be read | 81 | empty: no source-to-sink path; dominance: none | hit | 81 | - | 0.0 |
| langflow-ordinary-01d0d04d74a808598d9eb8f49eef726357c1ee34 | src/frontend/src/utils/dateTime.ts:1 | 0 | failed: to be read | 1755 | empty: no source-to-sink path; dominance: none | hit | 1755 | - | 0.0 |
| lfnovo-open-notebook-create-source-1a35240e | api/routers/sources.py:281 | 1 | failed: to be read | 557358 | empty: no source-to-sink path; dominance: none | hit | 39772 | - | 0.0 |
| lfnovo-open-notebook-ordinary-f0ca1382b7dc4d1ebeb769d5f4ba12bda403eb42 | CHANGELOG.md:26 | 0 | failed: language not supported | 125622 | failed: language not supported: language_unsupported | off_no_key | 0 | - | 0.0 |
| lfnovo-open-notebook-ordinary-f0ca1382b7dc4d1ebeb769d5f4ba12bda403eb42 | api/routers/languages.py:38 | 0 | failed: to be read | 2316 | empty: no source-to-sink path; dominance: none | hit | 2316 | - | 0.0 |
| lfnovo-open-notebook-ordinary-f0ca1382b7dc4d1ebeb769d5f4ba12bda403eb42 | tests/test_languages_api.py:10 | 0 | failed: to be read | 968 | empty: no source-to-sink path; dominance: none | hit | 968 | - | 0.0 |
| lfnovo-open-notebook-ordinary-f0ca1382b7dc4d1ebeb769d5f4ba12bda403eb42 | tests/test_languages_api.py:14 | 0 | failed: to be read | 968 | empty: no source-to-sink path; dominance: none | hit | 968 | - | 0.0 |
| lfnovo-open-notebook-ordinary-c439586afbb3b0fe6813b68f055607f313654b4d | CHANGELOG.md:26 | 0 | failed: language not supported | 126775 | failed: language not supported: language_unsupported | off_no_key | 0 | - | 0.0 |
| lfnovo-open-notebook-ordinary-c439586afbb3b0fe6813b68f055607f313654b4d | frontend/next.config.ts:25 | 0 | failed: to be read | 2692 | failed: engine work degraded: graph_incomplete | not_stored | 1993705 | 0 | 45.0 |
| hkuds-vibe-trading-16a24d8276343ff1 | agent/src/tools/path_utils.py:52 | 1 | failed: to be read | 202319 | empty: no source-to-sink path; dominance: none | hit | 2659 | - | 0.0 |
| hkuds-vibe-trading-ordinary-dce4eecd1d0ddc4f2f010f7acb0e03392cea6479 | agent/src/api/run_artifacts.py:113 | 0 | failed: to be read | 4449 | failed: engine out of memory: engine_out_of_memory | not_stored | 0 | 1 | 0.0 |
| hkuds-vibe-trading-ordinary-dce4eecd1d0ddc4f2f010f7acb0e03392cea6479 | agent/src/api/runs_routes.py:630 | 0 | failed: to be read | 43197 | failed: engine out of memory: engine_out_of_memory | not_stored | 0 | 1 | 0.0 |
| hkuds-vibe-trading-ordinary-dce4eecd1d0ddc4f2f010f7acb0e03392cea6479 | agent/tests/api/test_run_preview.py:207 | 0 | failed: call unresolved | 7758 | failed: engine out of memory: engine_out_of_memory | not_stored | 0 | 1 | 0.0 |
| hkuds-vibe-trading-ordinary-9e4be3bf3df633808e41802ac1f0506ff99b9168 | agent/src/quantlib/combination.py:323 | 0 | failed: to be read | 21481 | failed: engine out of memory: engine_out_of_memory | not_stored | 0 | 1 | 0.0 |
| hkuds-vibe-trading-ordinary-9e4be3bf3df633808e41802ac1f0506ff99b9168 | agent/tests/quantlib/test_combination.py:123 | 0 | failed: to be read | 9929 | failed: engine out of memory: engine_out_of_memory | not_stored | 0 | 1 | 0.0 |
| changedetectionio-static-content-9d38b45 | changedetectionio/flask_app.py:430 | - | failed: to be read | 70572 | present | hit | 52767 | - | 0.0 |
| changedetectionio-static-content-9d38b45 | changedetectionio/flask_app.py:712 | 1 | failed: to be read | 52767 | present | hit | 52767 | - | 0.0 |
| changedetectionio-ordinary-e6a023a56c8712d42e7125f956147421ee3a1000 | changedetectionio/blueprint/tags/__init__.py:14 | 0 | failed: to be read | 15389 | present | hit | 15389 | - | 0.0 |
| changedetectionio-ordinary-e6a023a56c8712d42e7125f956147421ee3a1000 | changedetectionio/blueprint/tags/__init__.py:24 | 0 | failed: to be read | 15389 | empty: no source-to-sink path; dominance: none | hit | 15389 | - | 0.0 |
| changedetectionio-ordinary-e6a023a56c8712d42e7125f956147421ee3a1000 | changedetectionio/blueprint/watchlist/__init__.py:20 | 0 | failed: to be read | 11067 | empty: no source-to-sink path; dominance: none | hit | 11067 | - | 0.0 |
| changedetectionio-ordinary-e6a023a56c8712d42e7125f956147421ee3a1000 | changedetectionio/blueprint/watchlist/__init__.py:46 | 0 | present | 11067 | empty: no source-to-sink path; dominance: none | hit | 11067 | - | 0.0 |
| changedetectionio-ordinary-e6a023a56c8712d42e7125f956147421ee3a1000 | changedetectionio/tests/test_group_sort_order.py:8 | 0 | failed: to be read | 916 | empty: no source-to-sink path; dominance: none | hit | 916 | - | 0.0 |
| changedetectionio-ordinary-387ebbaf2516df69740c7e3e9eedbca7c62a20bb | changedetectionio/processors/restock_diff/__init__.py:24 | 0 | failed: to be read | 7264 | empty: no source-to-sink path; dominance: none | hit | 7264 | - | 0.0 |
| changedetectionio-ordinary-387ebbaf2516df69740c7e3e9eedbca7c62a20bb | changedetectionio/tests/unit/test_restock_logic.py:47 | 0 | failed: to be read | 5166 | present | hit | 5166 | - | 0.0 |
| tiny-scientist-review-paper-7fd4287 | backend/app.py:721 | 1 | failed: to be read | 26557 | empty: no source-to-sink path; dominance: none | hit | 26557 | - | 0.0 |
| tiny-scientist-ordinary-ce3e036c3caafa657b0c014e06fe1215ed44b145 | tiny_scientist/utils/output_formatter.py:434 | 0 | failed: to be read | 36887 | empty: no source-to-sink path; dominance: none | hit | 36887 | - | 0.0 |
| tiny-scientist-ordinary-ce3e036c3caafa657b0c014e06fe1215ed44b145 | tiny_scientist/utils/output_formatter.py:453 | 0 | failed: to be read | 36887 | empty: no source-to-sink path; dominance: none | hit | 36887 | - | 0.0 |
| tiny-scientist-ordinary-ce3e036c3caafa657b0c014e06fe1215ed44b145 | tiny_scientist/utils/output_formatter.py:813 | 0 | failed: to be read | 36887 | empty: no source-to-sink path; dominance: none | hit | 36887 | - | 0.0 |
| tiny-scientist-ordinary-2ec90d3b19c448a060c79efa0e2e8a06317e2bf8 | tests/test_sdk_smoke.py:219 | 0 | failed: to be read | 13651 | empty: no source-to-sink path; dominance: none | hit | 13651 | - | 0.0 |
| tiny-scientist-ordinary-2ec90d3b19c448a060c79efa0e2e8a06317e2bf8 | tiny_scientist/coder.py:140 | 0 | failed: to be read | 51533 | empty: no source-to-sink path; dominance: none | hit | 51533 | - | 0.0 |
| tiny-scientist-ordinary-2ec90d3b19c448a060c79efa0e2e8a06317e2bf8 | tiny_scientist/coder.py:196 | 0 | failed: to be read | 51533 | empty: no source-to-sink path; dominance: none | hit | 51533 | - | 0.0 |
| tiny-scientist-ordinary-2ec90d3b19c448a060c79efa0e2e8a06317e2bf8 | tiny_scientist/coder.py:457 | 0 | failed: to be read | 51533 | empty: no source-to-sink path; dominance: none | hit | 51533 | - | 0.0 |
| tiny-scientist-ordinary-2ec90d3b19c448a060c79efa0e2e8a06317e2bf8 | tiny_scientist/coder.py:1174 | 0 | failed: to be read | 51533 | empty: no source-to-sink path; dominance: none | hit | 51533 | - | 0.0 |
| tiny-scientist-ordinary-2ec90d3b19c448a060c79efa0e2e8a06317e2bf8 | tiny_scientist/thinker.py:1125 | 0 | failed: to be read | 65729 | empty: no source-to-sink path; dominance: none | hit | 65729 | - | 0.0 |
| tiny-scientist-ordinary-2ec90d3b19c448a060c79efa0e2e8a06317e2bf8 | tiny_scientist/writer.py:1046 | 0 | failed: to be read | 70382 | empty: no source-to-sink path; dominance: none | hit | 70382 | - | 0.0 |
| openhop-filepath-c8190fb | packages/server/src/store.ts:52 | 1 | failed: to be read | 15275 | empty: no source-to-sink path; dominance: none | hit | 3809 | - | 0.0 |
| openhop-ordinary-c502a9ec698eeb2c4b57b66ee2c8c6b007f6cebe | packages/web/vite.config.ts:42 | 0 | failed: to be read | 3258 | empty: no source-to-sink path; dominance: none | hit | 3258 | - | 0.0 |
| openhop-ordinary-e01f7e73731521bbeb3f3302bbb73f8fe351d2ad | packages/web/src/components/nodes/FlowNode.tsx:48 | 0 | failed: to be read | 10975 | empty: no source-to-sink path; dominance: none | hit | 10975 | - | 0.0 |
| openhop-ordinary-e01f7e73731521bbeb3f3302bbb73f8fe351d2ad | packages/web/src/components/nodes/NodeBuilding.tsx:5 | 0 | failed: to be read | 1778 | empty: no source-to-sink path; dominance: none | hit | 1778 | - | 0.0 |
