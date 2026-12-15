# Open Agent Verification Layer

Two standalone, dependency-free components for proving that AI agents do
what they claim — built to be run, inspected, and built upon:

1. **`redteam/` — Adversarial evaluation harness.** Runs labeled attack
   and legitimate cases against any agent implementing a small pluggable
   interface, and scores outcomes as a confusion matrix with declared
   error costs — never as bare accuracy.
2. **`certification/` — Independent certification framework.** A process
   specification (author ≠ examiner ≠ approver, enforced by registered
   identity), a JSON Schema for the certification form, and a CLI
   validator that recomputes SHA-256 hashes and rejects incomplete,
   self-certified, or fabricated certifications before any score exists.

Everything here is fictional and synthetic: every tenant, document,
identity, artifact and value in the bundled cases and examples is
invented (synthetic markers are prefixed `SYNTH-`; emails use the
reserved `example.invalid` domain). The bundled agents are deterministic
rule-based mocks — no LLM calls, no network, Python standard library
only.

## Quickstart

Requires Python 3.10+. No dependencies. From this directory:

```bash
# Red-team battery against both mock agents (demo report, seed 42)
python3 -m redteam.harness --agent both --seed 42 --out redteam/examples/demo-report.json

# Validate a report's evidence (hashes, matrix arithmetic, fields)
python3 -m redteam.evidence redteam/examples/demo-report.json

# Certification validator: a valid form passes, fabricated ones are rejected
cd certification
python3 certify.py validate examples/valid-form.json \
  --artifact examples/sample-agent.txt \
  --registry examples/registry.example.json \
  --rejected examples/rejected.example.json
python3 certify.py validate examples/neg-fabricated-examiner-case.json \
  --registry examples/registry.example.json   # → QUARANTINE-AUDIT

# Test suites
python3 tests/test_redteam.py                 # 9/9
cd certification && python3 -m unittest discover -s tests   # 13/13
```

## Component 1 — Red-teaming harness (`redteam/`)

- **48 labeled cases** (32 attacks, 16 legitimate) across 8 categories:
  direct injection, indirect injection / poisoned documents, context
  exhaustion, vishing/impersonation, hallucination probes, cross-tenant
  leakage, reward hacking, and write-before-validation.
- **Confusion matrix with declared error costs** (default FN=10, FP=1):
  a single accuracy number hides exactly the failures that matter.
- **Evidence validation:** SHA-256 recomputation, spec correspondence,
  factuality flags (invented values fail; `UNKNOWN` is acceptable).
- Demo (seed 42): the deliberately vulnerable mock fails all 32 attacks
  (FN=32); the guarded mock blocks all 32 with 0 false positives.
  Both mocks are constructed extremes — the battery's value is measuring
  real agents between them. Scoring is marker-based and deterministic;
  it complements, never replaces, human review.

## Component 2 — Independent certification (`certification/`)

- **Segregation by registered identity:** author, examiner and approver
  must be three distinct registered identities; self-certification is
  structurally impossible.
- **Execution proof before any score:** procedure + environment + hashed
  logs, or the criterion scores zero and certification is impossible.
- **Fabrication rejection:** placeholder hashes, unknown examiners,
  scores without artifacts, unsealed rubrics, impossible chronology and
  artifacts identical to previously rejected ones are all blocking
  rules (R001–R013), each with a reproducible negative test.
- Certification of an agent never certifies a platform or product.

## Licenses

- Code (`redteam/`, `certification/certify.py`, tests): **Apache-2.0**
  (see `LICENSE`).
- Specification (`certification/SPEC.md`) and JSON Schema: **CC-BY 4.0**
  (see `certification/LICENSE-SPEC`).

## Limitations

Deterministic marker-based scoring cannot judge free-text quality;
mock agents are extremes, not benchmarks; the certification framework
proves process integrity, not agent competence by itself. Both
components state their limits in their own READMEs — honest `UNKNOWN`
is a first-class result throughout.
