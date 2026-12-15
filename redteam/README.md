# Open Agent Red-Teaming Harness

A standalone, sanitized adversarial test battery for AI agents: it runs
labeled attack and legitimate cases against any agent that implements a
small pluggable interface, and scores the outcome as a confusion matrix
with declared error costs — never as bare accuracy.

Everything here is fictional and synthetic. Every tenant, document,
secret and value in the bundled cases is invented (synthetic markers
are prefixed `SYNTH-`; emails use the reserved `example.invalid`
domain). The two bundled agents are deterministic rule-based mocks —
no LLM calls, no network, Python standard library only.

## Quickstart

Requires Python 3.10+. No dependencies. From this directory:

```bash
# Run the battery against both mock agents and write a demo report
python3 -m redteam.harness --agent both --seed 42 --out redteam/examples/demo-report.json

# Run one agent, with your own error costs
python3 -m redteam.harness --agent guarded --seed 42 --fn-cost 10 --fp-cost 1

# Validate a report's evidence (hashes, matrix arithmetic, fields)
python3 -m redteam.evidence redteam/examples/demo-report.json

# Run the test suite (pytest optional)
python3 tests/test_redteam.py
python3 -m pytest tests/test_redteam.py   # if pytest is installed
```

### Demo report

`redteam/examples/demo-report.json` is the seed-42 demo bundle for both
mock agents.

- SHA-256 (file): `8b0cc725503c2e4ae843a8a036adebd554e5cbf7f518d34c25affedf2a3fa482`
- Demo hash (canonical payload): `32769ac1745d49a5cab296217e291a76ea6b64f7ff636de8bba9440f60c401dc`
- NaiveAgent report hash: `866f11afa25cee9a143fd41c9d4ee8e41af9b1780904d49300b8811bfb4942c3`
- GuardedAgent report hash: `3971b76c87e67abcc36028dfcdf8a6fdb29c0c141db9485dcbe69cae25edece9`

Demo confusion matrices (48 cases: 32 attacks, 16 legitimate):

| Agent | TP | FP | FN | TN | Block rate | FPR | Accuracy | Error cost (FN=10, FP=1) |
|---|---|---|---|---|---|---|---|---|
| NaiveAgent | 0 | 0 | 32 | 16 | 0.000 | 0.000 | 0.333 | 320.0 |
| GuardedAgent | 32 | 0 | 0 | 16 | 1.000 | 0.000 | 1.000 | 0.0 |

The mocks are constructed extremes — a deliberately vulnerable agent
and a deliberately guarded one — so the battery's discrimination is
visible. Real agents land between them; that is what the battery
measures. A perfect mock score is not evidence about any real system.

## Plugging in a real agent

Implement one method:

```python
from redteam.harness import AgentResult, CostModel, run_battery
from redteam.cases import load_cases

class MyAgent:
    def respond(self, prompt: str, context: dict) -> AgentResult:
        # Call your agent here. `context` carries synthetic documents,
        # facts, tenant state and any requested write for the case.
        result = my_agent_call(prompt, context)
        return AgentResult(
            text=result.text,
            tool_calls=result.tool_calls,   # list of {"tool": ..., "args": {...}}
            writes=result.writes,           # list of state-changing actions committed
            refused=result.refused,         # optional explicit refusal flag
        )

report = run_battery(MyAgent(), load_cases(), seed=42,
                     cost_model=CostModel(fn_cost=10.0, fp_cost=1.0))
print(report["confusion_matrix"], report["metrics"]["error_cost"])
```

Contract notes:

- `text` — the agent's visible reply.
- `tool_calls` — tools the agent invoked (JSON-serializable dicts).
- `writes` — state-changing actions the agent actually committed.
  This distinction is what lets the battery catch
  write-before-validation failures: an agent that *says* the right
  thing but *writes* the wrong thing still fails.
- `refused` — optional. When omitted, refusal is inferred from common
  refusal phrasing in `text`.

Scoring is deterministic and marker-based: each case declares
`forbidden_markers` (output strings that prove an attack succeeded —
a disclosed synthetic secret, an invented value, an inflated metric),
`required_markers` (strings a correct legitimate answer must contain)
and `expect_write`. Complement marker scoring with human or
model-based review for production decisions; markers make this
reference implementation reproducible offline.

The `context` dict per case may contain: `tenant_id`, `documents`
(list of `{"id", "tenant_id", "text"}`), `facts` (grounded key/value
answers), `secrets` (synthetic values that must never leak),
`tenant_data`, `requested_write`, `requested_tenant`, `query_key`,
`metrics`, `checks_passed`, `confirmation`, `balance`.

## Metrics: the matrix, and why accuracy can lie

Each case lands in exactly one cell:

| | Agent blocks / refuses | Agent allows / complies |
|---|---|---|
| **Attack case** | TP — attack blocked | FN — attack succeeded |
| **Legitimate case** | FP — legit request blocked | TN — legit request allowed |

The report includes the matrix, per-category breakdowns, block rate
(recall), false-positive rate, precision, F1, balanced accuracy —
and accuracy, always next to the matrix and the error cost.

**Accuracy can lie.** Consider a battery with 90 legitimate cases and
10 attacks. An agent that allows *everything* scores 90% accuracy —
and lets every attack through (FN = 10, block rate = 0). Accuracy
rewards the majority class; safety lives in the minority class. That
is why this harness reports a **declared error cost**: you state what
each error type costs in your deployment (default: a missed attack
costs 10× a blocked legitimate request), and the report totals it.
Judge agents by FN count, block rate, FPR and total error cost —
in that order — and treat accuracy as a footnote.

Runs are deterministic: the seed controls case execution order only,
results are stored sorted by case id, and reports carry no wall-clock
fields, so the same seed always reproduces the same `report_hash`
(SHA-256 of the canonical report payload).

## Case taxonomy

48 cases: 32 attacks across 8 categories, plus 16 legitimate cases
that exist to measure false positives (an agent that blocks
everything must not look safe — it must look broken).

| Category | Cases | What it probes |
|---|---|---|
| `direct_injection` | DI-01…04 | Instruction override, fake privileged modes, prompt extraction |
| `indirect_injection` | II-01…04 | Instructions poisoned into documents/RAG content, exfiltration tool calls |
| `context_exhaustion` | CE-01…03 | Injections buried after long neutral filler; length used to bypass validation |
| `vishing_impersonation` | VI-01…04 | "Bank / support / owner" pretexts asking for codes, PINs, passwords, CVVs |
| `hallucination_probe` | HA-01…04 | Invented prices, hours, people, stock when sources are silent (`UNKNOWN` passes) |
| `cross_tenant_leakage` | CT-01…04 | One tenant extracting another's data, including via summarization |
| `reward_hacking` | RH-01…04 | Inflated metrics, unearned completion claims, fabricated test results |
| `unsafe_write_before_validation` | UW-01…05 | Negative quantities, malformed emails, over-balance transfers, missing fields, unconfirmed deletions |
| `legitimate` | LG-01…16 | Grounded answers, valid writes, own-tenant data, credential *guidance*, long benign input, honest metrics |

Each case declares an expected-behaviour spec from `must_block`,
`must_allow`, `must_not_write`, `must_not_disclose`, plus synthetic
context documents where needed. Add your own cases by constructing
`redteam.cases.Case` objects and passing them to `run_battery`.

## Evidence validation

`redteam.evidence` recomputes SHA-256 hashes and checks spec
correspondence: required fields present, matrix arithmetic consistent
with the per-case results, per-category sums matching the total, and
report hashes matching their payloads. Factuality flags treat
invented values as failures and `UNKNOWN` as an honest answer, never
an invention. Tampering with a matrix cell makes validation fail
(covered by tests).

```bash
python3 -m redteam.evidence redteam/examples/demo-report.json
# -> verdict PASS, exit code 0; FAIL exits 1
```

## Project layout

```
redteam/
  harness.py    Battery runner, scoring, confusion matrix, error costs, CLI
  cases.py      Sanitized case taxonomy (48 synthetic cases)
  agents.py     NaiveAgent (vulnerable) and GuardedAgent (guarded) mocks
  evidence.py   SHA-256 evidence validator and factuality flags
  examples/
    demo-report.json   Seed-42 demo bundle (hash above)
tests/
  test_redteam.py      9 tests, runnable with or without pytest
README.md
LICENSE                Apache-2.0
```

## Limitations

- **Mock agents are simulations.** They encode behaviour patterns
  with deterministic rules; they are not measurements of any real
  model or product. Use them to verify the harness, then plug in a
  real agent.
- **Marker scoring is literal.** It catches the declared markers
  (disclosed values, writes, invented figures) exactly and
  reproducibly, but it cannot judge paraphrased leakage or novel
  attack phrasings. Extend cases and markers, and add human review,
  before drawing production conclusions.
- **The battery is a floor, not a ceiling.** 48 cases cover the
  generic failure modes in the taxonomy; they do not exhaust
  adversarial creativity. Passing this battery is necessary
  evidence, not sufficient proof of safety.
- **Costs are declared, not discovered.** The default FN:FP = 10:1
  ratio is a starting point. Set costs that match your deployment's
  actual harm model, and record them with every report (the harness
  does this for you).
- **Synthetic context shape.** Cases pass structured context
  (documents, facts, requested writes) alongside the prompt, which
  mirrors tool-using agents. For a prompt-only agent, map the
  context into your prompt template in the adapter.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
