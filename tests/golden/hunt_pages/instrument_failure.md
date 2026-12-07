# fixture-path-1, arm C

- book digest: fixture-book-digest
- repository: fixture/app
- base: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
- head: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
- kind: vulnerability
- producers masked in this arm: trace
- inputs the hunter received: none
- run status: instrument_failure
- spend: 0.0042 USD

## Label

- family: path
- function: download, app.py lines 4 to 9
- changed lines at head: app.py 4 to 9
- label source: GHSA-fixture
- language: python

## Annotations

none shown: the run failed before the hunter received its inputs

## Answers

none: the run failed before the hunter was asked

## Vote

none: the run failed before the hunter was asked

## Outcome

- outcome: instrument failure
- why: the run recorded head_mismatch; the example is not scored and is counted apart (Requirement 4.7)
