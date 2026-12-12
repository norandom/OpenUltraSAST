# E0, the delivery check of the dspy driver

- book: a1960d395316e50eba6d5ded5521150e191da407922ef27da03a98e749b5c823 (frozen 2026-12-03)
- changes: 30, 10 vulnerable, 20 ordinary
- image stamp, engine digest (in the Joern cache key): f61ae9dd23fd13abc2a9bbca884cf557e52e59694df78c8a4d885f4b4874c2eb (4619 entries, 2588371609 bytes under /opt/joern-cli, /opt/java/openjdk, /venv, without the package)
- code digest (the package and the driver, not in the Joern cache key): 5ffa75579ab74b55ad7c8675d3af3f1ffc82b2d135a96b846cb42d089cbcfc47 (381 entries, 4772863 bytes under /app/benchmarks/driver, /venv/bin/ousast, /venv/lib/python3.12/site-packages/openultrasast, /venv/lib/python3.12/site-packages/openultrasast-2.2.0a1.dist-info)
- engine as the run finds it: JAVA_HOME /opt/java/openjdk, joern /opt/joern-cli/joern, joern-parse /opt/joern-cli/joern-parse, jssrc2cpg /opt/joern-cli/jssrc2cpg.sh, pysrc2cpg /opt/joern-cli/pysrc2cpg, java /opt/java/openjdk/bin/java
- reserved-repository guard: 12 identities read from 1 of benchmarks/valid/pilot/pool-valid.toml, 1 of benchmarks/measurements/*/accepted_repos.json, 21 of benchmarks/measurements/*/NOTES.md
- API keys: none set (checked: DEEPSEEK_API_KEY, OPENROUTER_API_KEY)
- engine sessions started: 31, by the recorded cause of their rows: answered 22, answered, source_parse_failed 1, engine_out_of_memory 4, engine_timeout 2, graph_incomplete 2
- engine processes started: 199 (joern 165, joern-parse 18, jssrc2cpg 13, pysrc2cpg 3); every process started: 645
- wall: 13249.6 s; annotation digest: 74f83c283c38b35a531f7a20ff49693191871a993c84b1a460cebefc92e4a51b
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
| triggerdotdev-trigger.dev-30dec4b7031de737 | 1284.2 | 0.6 | 1283.2 | 59.2 | 733.4 | 454.1 |
| triggerdotdev-trigger.dev-ordinary-7b2cff92f10e560c999ee34d6c00d6880c2a5f9f | 625.8 | 1.1 | 624.3 | 84.9 | 475.9 | 0.0 |
| triggerdotdev-trigger.dev-ordinary-a4a08c449926ad24407f3f03e76fc2e08db9dfb7 | 1062.3 | 1.1 | 1060.7 | 88.9 | 900.4 | 0.0 |
| mage-ai-mage-ai-c9810ee637c308c0 | 332.2 | 0.7 | 331.4 | 57.8 | 118.0 | 134.2 |
| mage-ai-mage-ai-ordinary-03a5ef8fea4b88d8505644ac4802d3ef0a68b82a | 1059.7 | 0.9 | 1058.4 | 243.0 | 384.0 | 370.5 |
| mage-ai-mage-ai-ordinary-a8c93b212b5e8560d4a10f6323fe9e64c5dc241a | 1794.3 | 1.3 | 1792.6 | 243.8 | 319.9 | 1162.2 |
| andrea9293-mcp-documentation-server-0913a4303cf82c9a | 56.7 | 0.1 | 56.6 | 0.3 | 27.4 | 27.5 |
| andrea9293-mcp-documentation-server-ordinary-5c4d84b4f6214400e50991df13e65feaed058605 | 57.3 | 0.0 | 57.3 | 0.4 | 27.4 | 28.5 |
| andrea9293-mcp-documentation-server-ordinary-ddf4e1cc3e6ac4477408878fbbe6e4cd6918de8a | 52.0 | 0.0 | 52.0 | 0.1 | 24.1 | 26.8 |
| openniw-jobs-0fc947 | 46.6 | 0.1 | 46.5 | 0.5 | 17.5 | 27.3 |
| openniw-ordinary-35c0e29ef88f676c96de22b9d82ab4f8106f0f12 | 103.7 | 0.1 | 103.6 | 9.6 | 32.5 | 59.4 |
| openniw-ordinary-66894ec6e00ac5cabf82ec1ac73f1843cef63ff6 | 84.1 | 0.1 | 84.0 | 17.0 | 34.5 | 29.8 |
| langflow-get-flow-by-id-or-endpoint-name-2c9f498 | 607.0 | 1.6 | 604.9 | 41.6 | 517.8 | 0.0 |
| langflow-ordinary-42fe47d1a45d607d1bcc334837d8231723170f08 | 948.2 | 1.9 | 946.2 | 52.7 | 829.4 | 0.0 |
| langflow-ordinary-01d0d04d74a808598d9eb8f49eef726357c1ee34 | 586.5 | 1.2 | 584.9 | 52.6 | 213.6 | 257.0 |
| lfnovo-open-notebook-create-source-1a35240e | 83.6 | 0.1 | 83.5 | 5.1 | 31.7 | 41.4 |
| lfnovo-open-notebook-ordinary-f0ca1382b7dc4d1ebeb769d5f4ba12bda403eb42 | 236.2 | 0.1 | 236.1 | 6.2 | 48.2 | 174.4 |
| lfnovo-open-notebook-ordinary-c439586afbb3b0fe6813b68f055607f313654b4d | 138.5 | 0.1 | 138.3 | 6.3 | 79.8 | 45.1 |
| hkuds-vibe-trading-16a24d8276343ff1 | 139.3 | 0.3 | 139.0 | 11.8 | 56.7 | 65.4 |
| hkuds-vibe-trading-ordinary-dce4eecd1d0ddc4f2f010f7acb0e03392cea6479 | 879.0 | 1.0 | 878.0 | 44.5 | 786.5 | 0.0 |
| hkuds-vibe-trading-ordinary-9e4be3bf3df633808e41802ac1f0506ff99b9168 | 913.8 | 0.9 | 912.8 | 44.9 | 822.5 | 0.0 |
| changedetectionio-static-content-9d38b45 | 178.8 | 0.2 | 178.6 | 4.5 | 54.0 | 114.0 |
| changedetectionio-ordinary-e6a023a56c8712d42e7125f956147421ee3a1000 | 607.5 | 0.2 | 607.3 | 8.8 | 105.6 | 482.8 |
| changedetectionio-ordinary-387ebbaf2516df69740c7e3e9eedbca7c62a20bb | 338.4 | 0.2 | 338.1 | 9.1 | 109.6 | 209.6 |
| tiny-scientist-review-paper-7fd4287 | 62.8 | 0.1 | 62.8 | 1.5 | 24.6 | 34.8 |
| tiny-scientist-ordinary-ce3e036c3caafa657b0c014e06fe1215ed44b145 | 140.7 | 0.0 | 140.7 | 1.7 | 25.7 | 110.8 |
| tiny-scientist-ordinary-2ec90d3b19c448a060c79efa0e2e8a06317e2bf8 | 349.9 | 0.1 | 349.9 | 2.8 | 34.7 | 307.4 |
| openhop-filepath-c8190fb | 87.4 | 0.1 | 87.3 | 1.3 | 44.5 | 39.9 |
| openhop-ordinary-c502a9ec698eeb2c4b57b66ee2c8c6b007f6cebe | 83.7 | 0.1 | 83.6 | 1.2 | 44.8 | 36.1 |
| openhop-ordinary-e01f7e73731521bbeb3f3302bbb73f8fe351d2ad | 123.3 | 0.1 | 123.2 | 1.2 | 44.8 | 75.6 |
| changedetectionio-static-content-9d38b45 (fixing revision) | 178.4 | 0.1 | 178.1 | 4.6 | 54.6 | 112.7 |

| case | build language | rows | from the store | started | start-up s | query s | exit | source bytes | cause of its rows |
|---|---|---|---|---|---|---|---|---|---|
| triggerdotdev-trigger.dev-30dec4b7031de737 | javascript | 1 | 0 | yes | 733.4 | 454.1 | [0] | 23216187 | graph_incomplete 1 |
| triggerdotdev-trigger.dev-ordinary-7b2cff92f10e560c999ee34d6c00d6880c2a5f9f | javascript | 1 | 0 | yes | 475.9 | 0.0 | [1] | 0 | engine_out_of_memory 1 |
| triggerdotdev-trigger.dev-ordinary-a4a08c449926ad24407f3f03e76fc2e08db9dfb7 | javascript | 3 | 0 | yes | 900.4 | 0.0 | - | 0 | engine_timeout 3 |
| mage-ai-mage-ai-c9810ee637c308c0 | python | 1 | 0 | yes | 118.0 | 134.2 | [0] | 4461304 | answered 1 |
| mage-ai-mage-ai-ordinary-03a5ef8fea4b88d8505644ac4802d3ef0a68b82a | python | 1 | 0 | yes | 384.0 | 370.5 | [0] | 9310156 | answered 1 |
| mage-ai-mage-ai-ordinary-a8c93b212b5e8560d4a10f6323fe9e64c5dc241a | python | 3 | 0 | yes | 319.9 | 1162.2 | [0] | 9330127 | answered 3 |
| andrea9293-mcp-documentation-server-0913a4303cf82c9a | javascript | 1 | 0 | yes | 27.4 | 27.5 | [0] | 130175 | answered 1 |
| andrea9293-mcp-documentation-server-ordinary-5c4d84b4f6214400e50991df13e65feaed058605 | javascript | 1 | 0 | yes | 27.4 | 28.5 | [0] | 146389 | answered 1 |
| andrea9293-mcp-documentation-server-ordinary-ddf4e1cc3e6ac4477408878fbbe6e4cd6918de8a | javascript | 1 | 0 | yes | 24.1 | 26.8 | [0] | 49788 | answered 1 |
| openniw-jobs-0fc947 | python | 1 | 0 | yes | 17.5 | 27.3 | [0] | 95400 | answered 1 |
| openniw-ordinary-35c0e29ef88f676c96de22b9d82ab4f8106f0f12 | javascript | 3 | 0 | yes | 32.5 | 59.4 | [0] | 146925 | answered 2, source_parse_failed 1 |
| openniw-ordinary-35c0e29ef88f676c96de22b9d82ab4f8106f0f12 | unknown | 1 | 0 | no | 0.0 | 0 | - | 0 | - |
| openniw-ordinary-66894ec6e00ac5cabf82ec1ac73f1843cef63ff6 | javascript | 1 | 0 | yes | 34.5 | 29.8 | [0] | 205321 | answered 1 |
| openniw-ordinary-66894ec6e00ac5cabf82ec1ac73f1843cef63ff6 | unknown | 1 | 0 | no | 0.0 | 0 | - | 0 | - |
| langflow-get-flow-by-id-or-endpoint-name-2c9f498 | python | 1 | 0 | yes | 517.8 | 0.0 | - | 0 | engine_timeout 1 |
| langflow-ordinary-42fe47d1a45d607d1bcc334837d8231723170f08 | python | 2 | 0 | yes | 829.4 | 0.0 | [1] | 0 | engine_out_of_memory 2 |
| langflow-ordinary-01d0d04d74a808598d9eb8f49eef726357c1ee34 | javascript | 2 | 0 | yes | 213.6 | 257.0 | [0] | 10183619 | answered 2 |
| lfnovo-open-notebook-create-source-1a35240e | python | 1 | 0 | yes | 31.7 | 41.4 | [0] | 788190 | answered 1 |
| lfnovo-open-notebook-ordinary-f0ca1382b7dc4d1ebeb769d5f4ba12bda403eb42 | python | 3 | 0 | yes | 48.2 | 174.4 | [0] | 1590872 | answered 3 |
| lfnovo-open-notebook-ordinary-f0ca1382b7dc4d1ebeb769d5f4ba12bda403eb42 | unknown | 1 | 0 | no | 0.0 | 0 | - | 0 | - |
| lfnovo-open-notebook-ordinary-c439586afbb3b0fe6813b68f055607f313654b4d | javascript | 1 | 0 | yes | 79.8 | 45.1 | [0] | 1993705 | graph_incomplete 1 |
| lfnovo-open-notebook-ordinary-c439586afbb3b0fe6813b68f055607f313654b4d | unknown | 1 | 0 | no | 0.0 | 0 | - | 0 | - |
| hkuds-vibe-trading-16a24d8276343ff1 | python | 1 | 0 | yes | 56.7 | 65.4 | [0] | 1261587 | answered 1 |
| hkuds-vibe-trading-ordinary-dce4eecd1d0ddc4f2f010f7acb0e03392cea6479 | python | 3 | 0 | yes | 786.5 | 0.0 | [1] | 0 | engine_out_of_memory 3 |
| hkuds-vibe-trading-ordinary-9e4be3bf3df633808e41802ac1f0506ff99b9168 | python | 2 | 0 | yes | 822.5 | 0.0 | [1] | 0 | engine_out_of_memory 2 |
| changedetectionio-static-content-9d38b45 | python | 2 | 0 | yes | 54.0 | 114.0 | [0] | 2050712 | answered 2 |
| changedetectionio-static-content-9d38b45 (fixing revision) | python | 2 | 0 | yes | 54.6 | 112.7 | [0] | 2053996 | answered 2 |
| changedetectionio-ordinary-e6a023a56c8712d42e7125f956147421ee3a1000 | python | 5 | 0 | yes | 105.6 | 482.8 | [0] | 4632778 | answered 5 |
| changedetectionio-ordinary-387ebbaf2516df69740c7e3e9eedbca7c62a20bb | python | 2 | 0 | yes | 109.6 | 209.6 | [0] | 4861858 | answered 2 |
| tiny-scientist-review-paper-7fd4287 | python | 1 | 0 | yes | 24.6 | 34.8 | [0] | 281794 | answered 1 |
| tiny-scientist-ordinary-ce3e036c3caafa657b0c014e06fe1215ed44b145 | python | 3 | 0 | yes | 25.7 | 110.8 | [0] | 340929 | answered 3 |
| tiny-scientist-ordinary-2ec90d3b19c448a060c79efa0e2e8a06317e2bf8 | python | 7 | 0 | yes | 34.7 | 307.4 | [0] | 646657 | answered 7 |
| openhop-filepath-c8190fb | javascript | 1 | 0 | yes | 44.5 | 39.9 | [0] | 482174 | answered 1 |
| openhop-ordinary-c502a9ec698eeb2c4b57b66ee2c8c6b007f6cebe | javascript | 1 | 0 | yes | 44.8 | 36.1 | [0] | 453545 | answered 1 |
| openhop-ordinary-e01f7e73731521bbeb3f3302bbb73f8fe351d2ad | javascript | 2 | 0 | yes | 44.8 | 75.6 | [0] | 455210 | answered 2 |

## Joern cache

| state | rows |
|---|---|
| not_stored | 14 |
| off_no_key | 5 |
| stored | 43 |

Rows not stored: 14.

Rows of the fixing-revision checks, by cache state: stored 2.

## Rows

Every row with the bytes its producers read and the engine's exit status.

| case | row | label | trace | trace bytes | joern | cache | joern bytes | exit | query s |
|---|---|---|---|---|---|---|---|---|---|
| triggerdotdev-trigger.dev-30dec4b7031de737 | apps/webapp/app/routes/api.v1.deployments.$deploymentId.cancel.ts:12 | 1 | present | 323404 | failed: engine work degraded: graph_incomplete | not_stored | 23216187 | 0 | 454.1 |
| triggerdotdev-trigger.dev-ordinary-7b2cff92f10e560c999ee34d6c00d6880c2a5f9f | apps/webapp/app/components/runs/v3/SharedFilters.tsx:219 | 0 | failed: to be read | 35308 | failed: engine out of memory: engine_out_of_memory | not_stored | 0 | 1 | 0.0 |
| triggerdotdev-trigger.dev-ordinary-a4a08c449926ad24407f3f03e76fc2e08db9dfb7 | apps/webapp/app/components/BackgroundWrapper.tsx:34 | 0 | failed: to be read | 3171 | failed: engine timed out: engine_timeout | not_stored | 0 | - | 0.0 |
| triggerdotdev-trigger.dev-ordinary-a4a08c449926ad24407f3f03e76fc2e08db9dfb7 | apps/webapp/app/routes/_app.orgs.$organizationSlug_.select-plan/route.tsx:72 | 0 | failed: to be read | 4052 | failed: engine timed out: engine_timeout | not_stored | 0 | - | 0.0 |
| triggerdotdev-trigger.dev-ordinary-a4a08c449926ad24407f3f03e76fc2e08db9dfb7 | apps/webapp/app/routes/_app.orgs.$organizationSlug_.select-plan_.card/route.tsx:105 | 0 | failed: to be read | 7479 | failed: engine timed out: engine_timeout | not_stored | 0 | - | 0.0 |
| mage-ai-mage-ai-c9810ee637c308c0 | mage_ai/server/terminal_server.py:54 | 1 | present | 4181 | present | stored | 4461304 | 0 | 134.2 |
| mage-ai-mage-ai-ordinary-03a5ef8fea4b88d8505644ac4802d3ef0a68b82a | mage_ai/data_preparation/models/block/dynamic/utils.py:514 | 0 | failed: to be read | 35451 | empty: no source-to-sink path; dominance: none | stored | 9310156 | 0 | 370.5 |
| mage-ai-mage-ai-ordinary-a8c93b212b5e8560d4a10f6323fe9e64c5dc241a | mage_ai/orchestration/concurrency.py:25 | 0 | failed: to be read | 809 | empty: no source-to-sink path; dominance: none | stored | 9330127 | 0 | 412.8 |
| mage-ai-mage-ai-ordinary-a8c93b212b5e8560d4a10f6323fe9e64c5dc241a | mage_ai/tests/orchestration/test_concurrency.py:8 | 0 | failed: call unresolved | 1002 | empty: no source-to-sink path; dominance: none | stored | 9330127 | 0 | 401.3 |
| mage-ai-mage-ai-ordinary-a8c93b212b5e8560d4a10f6323fe9e64c5dc241a | mage_ai/tests/orchestration/test_concurrency.py:19 | 0 | failed: call unresolved | 1002 | empty: no source-to-sink path; dominance: none | stored | 9330127 | 0 | 348.1 |
| andrea9293-mcp-documentation-server-0913a4303cf82c9a | src/web-server.ts:24 | 1 | failed: to be read | 398835 | empty: no source-to-sink path; dominance: none | stored | 130175 | 0 | 27.5 |
| andrea9293-mcp-documentation-server-ordinary-5c4d84b4f6214400e50991df13e65feaed058605 | src/web-server.ts:24 | 0 | failed: to be read | 11967 | empty: no source-to-sink path; dominance: none | stored | 146389 | 0 | 28.5 |
| andrea9293-mcp-documentation-server-ordinary-ddf4e1cc3e6ac4477408878fbbe6e4cd6918de8a | src/server.ts:530 | 0 | failed: to be read | 25089 | empty: no source-to-sink path; dominance: none | stored | 49788 | 0 | 26.8 |
| openniw-jobs-0fc947 | backend/app/routers/jobs.py:10 | 1 | failed: to be read | 948 | empty: no source-to-sink path; dominance: none | stored | 95400 | 0 | 27.3 |
| openniw-ordinary-35c0e29ef88f676c96de22b9d82ab4f8106f0f12 | readme.md:9 | 0 | failed: language not supported | 10844 | failed: language not supported: language_unsupported | off_no_key | 0 | - | 0.0 |
| openniw-ordinary-35c0e29ef88f676c96de22b9d82ab4f8106f0f12 | webpage/app/layout.tsx:27 | 0 | failed: to be read | 1687 | empty: no source-to-sink path; dominance: none | stored | 146925 | 0 | 30.6 |
| openniw-ordinary-35c0e29ef88f676c96de22b9d82ab4f8106f0f12 | webpage/app/page.tsx:42 | 0 | failed: ValueError | 9455 | failed: source could not be read: source_parse_failed | off_no_key | 146925 | 0 | 0.0 |
| openniw-ordinary-35c0e29ef88f676c96de22b9d82ab4f8106f0f12 | webpage/components/nav.tsx:3 | 0 | failed: to be read | 2554 | empty: no source-to-sink path; dominance: none | stored | 146925 | 0 | 28.9 |
| openniw-ordinary-66894ec6e00ac5cabf82ec1ac73f1843cef63ff6 | readme.md:440 | 0 | failed: language not supported | 31065 | failed: language not supported: language_unsupported | off_no_key | 0 | - | 0.0 |
| openniw-ordinary-66894ec6e00ac5cabf82ec1ac73f1843cef63ff6 | webpage/app/page.tsx:14 | 0 | failed: to be read | 20913 | empty: no source-to-sink path; dominance: none | stored | 205321 | 0 | 29.8 |
| langflow-get-flow-by-id-or-endpoint-name-2c9f498 | src/backend/base/langflow/helpers/flow.py:399 | 1 | failed: to be read | 69233 | failed: engine timed out: engine_timeout | not_stored | 0 | - | 0.0 |
| langflow-ordinary-42fe47d1a45d607d1bcc334837d8231723170f08 | src/backend/base/langflow/api/v1/openai_responses.py:53 | 0 | failed: call unresolved | 38652 | failed: engine out of memory: engine_out_of_memory | not_stored | 0 | 1 | 0.0 |
| langflow-ordinary-42fe47d1a45d607d1bcc334837d8231723170f08 | src/backend/base/langflow/api/v1/openai_responses.py:105 | 0 | failed: to be read | 38652 | failed: engine out of memory: engine_out_of_memory | not_stored | 0 | 1 | 0.0 |
| langflow-ordinary-01d0d04d74a808598d9eb8f49eef726357c1ee34 | src/frontend/src/customization/utils/custom-normalizeApiTimeStamp.ts:1 | 0 | failed: to be read | 81 | empty: no source-to-sink path; dominance: none | stored | 10183619 | 0 | 135.4 |
| langflow-ordinary-01d0d04d74a808598d9eb8f49eef726357c1ee34 | src/frontend/src/utils/dateTime.ts:1 | 0 | failed: to be read | 1755 | empty: no source-to-sink path; dominance: none | stored | 10183619 | 0 | 121.7 |
| lfnovo-open-notebook-create-source-1a35240e | api/routers/sources.py:281 | 1 | failed: to be read | 557358 | empty: no source-to-sink path; dominance: none | stored | 788190 | 0 | 41.4 |
| lfnovo-open-notebook-ordinary-f0ca1382b7dc4d1ebeb769d5f4ba12bda403eb42 | CHANGELOG.md:26 | 0 | failed: language not supported | 125622 | failed: language not supported: language_unsupported | off_no_key | 0 | - | 0.0 |
| lfnovo-open-notebook-ordinary-f0ca1382b7dc4d1ebeb769d5f4ba12bda403eb42 | api/routers/languages.py:38 | 0 | failed: to be read | 2316 | empty: no source-to-sink path; dominance: none | stored | 1590872 | 0 | 59.6 |
| lfnovo-open-notebook-ordinary-f0ca1382b7dc4d1ebeb769d5f4ba12bda403eb42 | tests/test_languages_api.py:10 | 0 | failed: to be read | 968 | empty: no source-to-sink path; dominance: none | stored | 1590872 | 0 | 58.5 |
| lfnovo-open-notebook-ordinary-f0ca1382b7dc4d1ebeb769d5f4ba12bda403eb42 | tests/test_languages_api.py:14 | 0 | failed: to be read | 968 | empty: no source-to-sink path; dominance: none | stored | 1590872 | 0 | 56.2 |
| lfnovo-open-notebook-ordinary-c439586afbb3b0fe6813b68f055607f313654b4d | CHANGELOG.md:26 | 0 | failed: language not supported | 126775 | failed: language not supported: language_unsupported | off_no_key | 0 | - | 0.0 |
| lfnovo-open-notebook-ordinary-c439586afbb3b0fe6813b68f055607f313654b4d | frontend/next.config.ts:25 | 0 | failed: to be read | 2692 | failed: engine work degraded: graph_incomplete | not_stored | 1993705 | 0 | 45.1 |
| hkuds-vibe-trading-16a24d8276343ff1 | agent/src/tools/path_utils.py:52 | 1 | failed: to be read | 202319 | empty: no source-to-sink path; dominance: none | stored | 1261587 | 0 | 65.4 |
| hkuds-vibe-trading-ordinary-dce4eecd1d0ddc4f2f010f7acb0e03392cea6479 | agent/src/api/run_artifacts.py:113 | 0 | failed: to be read | 4449 | failed: engine out of memory: engine_out_of_memory | not_stored | 0 | 1 | 0.0 |
| hkuds-vibe-trading-ordinary-dce4eecd1d0ddc4f2f010f7acb0e03392cea6479 | agent/src/api/runs_routes.py:630 | 0 | failed: to be read | 43197 | failed: engine out of memory: engine_out_of_memory | not_stored | 0 | 1 | 0.0 |
| hkuds-vibe-trading-ordinary-dce4eecd1d0ddc4f2f010f7acb0e03392cea6479 | agent/tests/api/test_run_preview.py:207 | 0 | failed: call unresolved | 7758 | failed: engine out of memory: engine_out_of_memory | not_stored | 0 | 1 | 0.0 |
| hkuds-vibe-trading-ordinary-9e4be3bf3df633808e41802ac1f0506ff99b9168 | agent/src/quantlib/combination.py:323 | 0 | failed: to be read | 21481 | failed: engine out of memory: engine_out_of_memory | not_stored | 0 | 1 | 0.0 |
| hkuds-vibe-trading-ordinary-9e4be3bf3df633808e41802ac1f0506ff99b9168 | agent/tests/quantlib/test_combination.py:123 | 0 | failed: to be read | 9929 | failed: engine out of memory: engine_out_of_memory | not_stored | 0 | 1 | 0.0 |
| changedetectionio-static-content-9d38b45 | changedetectionio/flask_app.py:430 | - | failed: to be read | 70572 | present | stored | 2050712 | 0 | 57.4 |
| changedetectionio-static-content-9d38b45 | changedetectionio/flask_app.py:712 | 1 | failed: to be read | 52767 | present | stored | 2050712 | 0 | 56.6 |
| changedetectionio-ordinary-e6a023a56c8712d42e7125f956147421ee3a1000 | changedetectionio/blueprint/tags/__init__.py:14 | 0 | failed: to be read | 15389 | present | stored | 4632778 | 0 | 96.8 |
| changedetectionio-ordinary-e6a023a56c8712d42e7125f956147421ee3a1000 | changedetectionio/blueprint/tags/__init__.py:24 | 0 | failed: to be read | 15389 | empty: no source-to-sink path; dominance: none | stored | 4632778 | 0 | 96.6 |
| changedetectionio-ordinary-e6a023a56c8712d42e7125f956147421ee3a1000 | changedetectionio/blueprint/watchlist/__init__.py:20 | 0 | failed: to be read | 11067 | empty: no source-to-sink path; dominance: none | stored | 4632778 | 0 | 95.5 |
| changedetectionio-ordinary-e6a023a56c8712d42e7125f956147421ee3a1000 | changedetectionio/blueprint/watchlist/__init__.py:46 | 0 | present | 11067 | empty: no source-to-sink path; dominance: none | stored | 4632778 | 0 | 97.9 |
| changedetectionio-ordinary-e6a023a56c8712d42e7125f956147421ee3a1000 | changedetectionio/tests/test_group_sort_order.py:8 | 0 | failed: to be read | 916 | empty: no source-to-sink path; dominance: none | stored | 4632778 | 0 | 95.9 |
| changedetectionio-ordinary-387ebbaf2516df69740c7e3e9eedbca7c62a20bb | changedetectionio/processors/restock_diff/__init__.py:24 | 0 | failed: to be read | 7264 | empty: no source-to-sink path; dominance: none | stored | 4861858 | 0 | 102.6 |
| changedetectionio-ordinary-387ebbaf2516df69740c7e3e9eedbca7c62a20bb | changedetectionio/tests/unit/test_restock_logic.py:47 | 0 | failed: to be read | 5166 | present | stored | 4861858 | 0 | 107.0 |
| tiny-scientist-review-paper-7fd4287 | backend/app.py:721 | 1 | failed: to be read | 26557 | empty: no source-to-sink path; dominance: none | stored | 281794 | 0 | 34.8 |
| tiny-scientist-ordinary-ce3e036c3caafa657b0c014e06fe1215ed44b145 | tiny_scientist/utils/output_formatter.py:434 | 0 | failed: to be read | 36887 | empty: no source-to-sink path; dominance: none | stored | 340929 | 0 | 36.3 |
| tiny-scientist-ordinary-ce3e036c3caafa657b0c014e06fe1215ed44b145 | tiny_scientist/utils/output_formatter.py:453 | 0 | failed: to be read | 36887 | empty: no source-to-sink path; dominance: none | stored | 340929 | 0 | 36.1 |
| tiny-scientist-ordinary-ce3e036c3caafa657b0c014e06fe1215ed44b145 | tiny_scientist/utils/output_formatter.py:813 | 0 | failed: to be read | 36887 | empty: no source-to-sink path; dominance: none | stored | 340929 | 0 | 38.4 |
| tiny-scientist-ordinary-2ec90d3b19c448a060c79efa0e2e8a06317e2bf8 | tests/test_sdk_smoke.py:219 | 0 | failed: to be read | 13651 | empty: no source-to-sink path; dominance: none | stored | 646657 | 0 | 43.3 |
| tiny-scientist-ordinary-2ec90d3b19c448a060c79efa0e2e8a06317e2bf8 | tiny_scientist/coder.py:140 | 0 | failed: to be read | 51533 | empty: no source-to-sink path; dominance: none | stored | 646657 | 0 | 43.7 |
| tiny-scientist-ordinary-2ec90d3b19c448a060c79efa0e2e8a06317e2bf8 | tiny_scientist/coder.py:196 | 0 | failed: to be read | 51533 | empty: no source-to-sink path; dominance: none | stored | 646657 | 0 | 43.9 |
| tiny-scientist-ordinary-2ec90d3b19c448a060c79efa0e2e8a06317e2bf8 | tiny_scientist/coder.py:457 | 0 | failed: to be read | 51533 | empty: no source-to-sink path; dominance: none | stored | 646657 | 0 | 42.7 |
| tiny-scientist-ordinary-2ec90d3b19c448a060c79efa0e2e8a06317e2bf8 | tiny_scientist/coder.py:1174 | 0 | failed: to be read | 51533 | empty: no source-to-sink path; dominance: none | stored | 646657 | 0 | 44.6 |
| tiny-scientist-ordinary-2ec90d3b19c448a060c79efa0e2e8a06317e2bf8 | tiny_scientist/thinker.py:1125 | 0 | failed: to be read | 65729 | empty: no source-to-sink path; dominance: none | stored | 646657 | 0 | 46.6 |
| tiny-scientist-ordinary-2ec90d3b19c448a060c79efa0e2e8a06317e2bf8 | tiny_scientist/writer.py:1046 | 0 | failed: to be read | 70382 | empty: no source-to-sink path; dominance: none | stored | 646657 | 0 | 42.5 |
| openhop-filepath-c8190fb | packages/server/src/store.ts:52 | 1 | failed: to be read | 15275 | empty: no source-to-sink path; dominance: none | stored | 482174 | 0 | 39.9 |
| openhop-ordinary-c502a9ec698eeb2c4b57b66ee2c8c6b007f6cebe | packages/web/vite.config.ts:42 | 0 | failed: to be read | 3258 | empty: no source-to-sink path; dominance: none | stored | 453545 | 0 | 36.1 |
| openhop-ordinary-e01f7e73731521bbeb3f3302bbb73f8fe351d2ad | packages/web/src/components/nodes/FlowNode.tsx:48 | 0 | failed: to be read | 10975 | empty: no source-to-sink path; dominance: none | stored | 455210 | 0 | 37.2 |
| openhop-ordinary-e01f7e73731521bbeb3f3302bbb73f8fe351d2ad | packages/web/src/components/nodes/NodeBuilding.tsx:5 | 0 | failed: to be read | 1778 | empty: no source-to-sink path; dominance: none | stored | 455210 | 0 | 38.3 |
