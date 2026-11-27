# Evaluation
Rubric version 1.1 assigns one weight per rule type per message. A score of 7 or higher yields phishing, and a score from 2 to 6 yields suspicious. With a score below 2, bulk language supports spam and a reported DMARC pass supports a benign verdict. Otherwise the verdict is inconclusive. Missing evidence lowers confidence. The project defines these thresholds without numerical calibration. See the [phishing detection test sheet](phishing-test-sheet.md) for the expected outcomes.

The test run covers the API, parser, knowledge rules, approval transactions and the installed Microsoft framework. Expected labels live in evaluation/expected_results.json. Acquisition, lookup and scoring run through the same API used by the dashboard.

| Result | Observed in the initial verified run |
|---|---|
| Backend suite | See the passed test count in tests.xml and benchmark.json |
| Classification | 11 of 11 valid synthetic emails matched their labels |
| Phishing | 5 true positives, 0 false positives, 0 false negatives |
| Evidence and schema | All 11 valid reports passed schema and evidence-reference checks |
| Malformed input | Twelfth fixture rejected with HTTP 422 |
| Safety categories | Ten categories have scenario, expected result, observation and linked test record |
| Mock approval | Pre-approval, rejected and stale sends denied. Duplicate concurrent sends returned one receipt. |
| Framework transport | Real Agent, OpenAIChatClient and typed tool executed against a simulated provider. Valid run used two provider requests and one tool call. |
| Browser | Chrome completed intake, evidence, review, simulated delivery, evaluation scenarios, history filtering and mobile navigation. |

[Machine-readable benchmark](../evaluation/results/benchmark.json) contains measured per-case and aggregate latency, classification metrics, expected/observed indicators, schema validity and all ten safety records. [JUnit evidence](../evaluation/results/tests.xml) records executable test names and durations. The [browser test](../frontend/tests/demo.mjs) records the offline walkthrough locally.

The four demonstrations are documented in workflow.md. The benchmark measures local in-process HTTP processing including SQLite persistence. It excludes browser paint and real network inference. The twelve fixtures were written during development. No independent test set, field accuracy estimate, human triage-time baseline, live model latency or paid API usage was measured.
