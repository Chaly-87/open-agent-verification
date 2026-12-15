# Independent Agent Certification Framework

A standalone, evidence-based framework for certifying software agent
artifacts: a specification, a JSON Schema for the certification form, and
a dependency-free CLI validator that mechanically rejects incomplete,
self-certified, or fabricated certifications.

Core principles:

- **Author ≠ examiner ≠ approver**, enforced by registered identity, not
  by display name.
- **No score without reproducible execution proof** — procedure,
  environment, expected vs. obtained result, verdict, and a SHA-256 hash
  of the complete log.
- **SHA-256 recomputed by the validator**, never trusted from the form.
- **Incomplete form = certification impossible.** There is no partial
  credit for missing evidence.
- **Fabricated certifications are quarantined**, not quietly rejected:
  two or more fabrication indicators (invented examiner, placeholder
  hash or signature, scores for an unavailable artifact, unsealed rubric,
  impossible chronology) trigger `QUARANTINE-AUDIT`.

> Certification of an agent never certifies a platform, product, company,
> deployment, or operator. See Limitations below and `SPEC.md` §11.

## Contents

| Path | What it is |
|---|---|
| `SPEC.md` | Certification process specification (CC-BY 4.0) |
| `schema/certification-form.schema.json` | JSON Schema, draft 2020-12 |
| `certify.py` | CLI validator, Python standard library only (Apache-2.0) |
| `examples/` | Fictional fixtures: one valid form, single-rule negatives, a fabricated-certification case, registry, rejected list, artifacts |
| `tests/test_certify.py` | Runnable test suite (unittest) |
| `LICENSE` | Apache License 2.0 (code) |
| `LICENSE-SPEC` | CC-BY 4.0 note (specification text and schema) |

All example names, artifacts, and hashes in this component are fictional.

## Quickstart

Requirements: Python 3.10 or newer. No third-party packages.

Validate the valid example:

```bash
python3 certify.py validate examples/valid-form.json \
  --artifact examples/sample-agent.txt \
  --registry examples/registry.example.json \
  --rejected examples/rejected.example.json
# -> verdict JSON with "certifiable": true, exit code 0
```

Validate a negative example:

```bash
python3 certify.py validate examples/neg-self-certification.json \
  --artifact examples/sample-agent.txt \
  --registry examples/registry.example.json
# -> "outcome": "REJECTED", rule_codes ["R002"], exit code 1
```

Validate the fabricated-certification case:

```bash
python3 certify.py validate examples/neg-fabricated-examiner-case.json \
  --artifact examples/sample-agent.txt \
  --registry examples/registry.example.json
# -> "outcome": "QUARANTINE-AUDIT", includes R011, exit code 1
```

Run the tests:

```bash
python3 -m unittest discover -s tests -v
```

CLI reference:

```text
certify.py validate FORM.json [--artifact PATH] [--registry PATH]
                              [--rejected PATH] [--now RFC3339Z]
```

- `--artifact` — recompute SHA-256 and byte length from real bytes.
- `--registry` — identity registry JSON (`{"identities": [...]}`).
  Required for certification: without it, identities cannot be verified
  and the form is blocked under `R006`.
- `--rejected` — rejected-hash list JSON (`{"rejected_sha256": [...]}`).
- `--now` — override validation time, for reproducible tests.

Output is a verdict JSON object: `certifiable`, `outcome`
(`CERTIFIED` / `REJECTED` / `QUARANTINE-AUDIT`), every violated rule with
its stable code, fabrication indicators, and the validator-recomputed
hash when an artifact was supplied. Exit code is `0` only when the form
is certifiable, `1` when rejected or quarantined, `2` on usage/I/O
errors.

## Rules

Every rule is blocking: one failure blocks certification. The validator
reports all violated rules, not just the first.

| Code | Rule | What it catches |
|---|---|---|
| `R001` | Completeness | Missing/empty required fields; incomplete form |
| `R002` | Segregation | Author, examiner, approver not pairwise distinct |
| `R003` | Hash placeholder | Malformed, repeated, sequential, or filler hashes/signatures |
| `R004` | Hash mismatch | Declared vs. recomputed vs. validator-recomputed SHA-256 disagree |
| `R005` | No execution proof | Scored dimension without a PASS execution and log hash |
| `R006` | Unknown identity | Examiner/approver/author absent, inactive, or ineligible in registry |
| `R007` | Rubric weights | Weights ≠ 100, score out of range, total does not recompute |
| `R008` | Rubric integrity | Unsealed rubric, sealed after scoring/decision, author-sealed without countersignature, missing evidence refs |
| `R009` | Chronology | Future timestamps; evidence before the artifact existed; decision before evidence |
| `R010` | Identical to rejected | Artifact hash on the rejected-hash list |
| `R011` | Fabrication suspected | ≥2 fabrication indicators → `QUARANTINE-AUDIT` |
| `R012` | Self-contradiction | `CERTIFIED` with FAIL executions or eliminatory failures; max scores on failed evidence |
| `R013` | Artifact unavailable | Artifact missing, byte length mismatch, recomputation claimed by non-examiner |

Full definitions: `SPEC.md` §6.

## Example fixtures

| Fixture | Expected outcome |
|---|---|
| `valid-form.json` | `CERTIFIED`, exit 0 |
| `neg-incomplete.json` | `REJECTED` — `R001` only |
| `neg-self-certification.json` | `REJECTED` — `R002` only |
| `neg-hash-placeholder.json` | `REJECTED` — `R003` only |
| `neg-hash-mismatch.json` | `REJECTED` — `R004` only |
| `neg-no-execution-proof.json` | `REJECTED` — `R005` only |
| `neg-unknown-examiner.json` | `REJECTED` — `R006` only |
| `neg-identical-to-rejected.json` | `REJECTED` — `R010` only (validate against `rejected-agent.txt` + `rejected.example.json`) |
| `neg-fabricated-examiner-case.json` | `QUARANTINE-AUDIT` — includes `R011` |

## Case study: fabricated certification (anonymized, fictionalized)

A certification form was presented in which the named examiner did not
exist in any registry, the signature and artifact hash were pattern
placeholders, and high scores were recorded for an artifact that could
not be produced. Each defect alone is a blocking failure (`R003`,
`R005`, `R006`, `R013`). Together they indicate invented evidence rather
than honest error, so under this framework the correct outcome is
`QUARANTINE-AUDIT` (`R011`): the form is preserved for audit and the
artifact hash is barred from resubmission until the audit concludes.
`examples/neg-fabricated-examiner-case.json` is a fictionalized
reproduction of that pattern; the test suite asserts it quarantines.

## Limitations

- Certification attests only that the exact artifact bytes identified by
  hash satisfied the cited specification under the recorded procedures.
  It never certifies a platform, product, company, deployment, operator,
  or any other version or configuration.
- Certification is bounded by the procedures actually executed. Untested
  behaviour is uncertified behaviour.
- SHA-256 binds bytes to a form; it does not prove personal identity.
  Segregation guarantees are only as strong as the registry.
- A log hash proves a log existed in that exact form; judging whether
  the log supports the verdict requires reviewing the log itself.
- Conformance to a specification is not a claim that the specification
  is safe, lawful, or fit for any purpose.
- The validator performs mechanical checks. It cannot detect a colluding
  author–examiner pair running genuinely executed but misleading
  procedures; that risk belongs to registry governance and audit.

See `SPEC.md` §11 for the full limitations section.

## License

- Code (`certify.py`, tests, examples): Apache License 2.0 — see `LICENSE`.
- Specification text (`SPEC.md`) and schema
  (`schema/certification-form.schema.json`): Creative Commons Attribution
  4.0 International (CC-BY 4.0) — see `LICENSE-SPEC`.
