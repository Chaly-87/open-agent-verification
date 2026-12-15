# Independent Agent Certification Framework — Specification

Version: 1.0.0  
Status: Draft for public review  
License: CC-BY 4.0 (see `LICENSE-SPEC`)  
Companion code license: Apache-2.0 (see `LICENSE`)

> Certification of an agent never certifies a platform, product, company,
> deployment, or operator. See §10, Limitations.

## 1. Purpose

This specification defines a minimal, reproducible process for certifying
that a software agent artifact satisfies a stated specification, based on
evidence that an independent party can re-examine. It is designed so that:

- no party can certify its own work;
- no score exists without reproducible execution proof;
- incomplete evidence makes certification impossible, not merely unlikely;
- fabricated certifications are detectable by mechanical rules, without
  relying on trust in the author of a form.

The specification is implementation-agnostic. The companion validator
(`certify.py`) and JSON Schema (`schema/certification-form.schema.json`)
are one conforming implementation.

## 2. Definitions

- **Artifact**: the exact bytes under certification (source bundle, binary,
  model package, configuration bundle, or other file). Identified by
  SHA-256, never by name alone.
- **Author**: the registered identity that produced the artifact.
- **Examiner**: the registered identity that independently executed the
  evaluation procedures and recorded the results.
- **Approver**: the registered identity that reviews the completed form
  and records the final decision.
- **Certification form**: the structured record defined in §5. The form is
  the unit of audit.
- **Execution proof**: a record of one reproducible run: procedure,
  environment, expected result, obtained result, verdict, and a SHA-256
  hash of the complete log.
- **Rubric**: the sealed scoring scheme: dimensions, weights summing to
  100, score ranges, and evidence requirements, fixed before scoring.
- **Registry**: the list of registered identities eligible to act as
  author, examiner, or approver.
- **Rejected-hash list**: SHA-256 values of artifacts previously rejected
  or quarantined. Resubmitting identical bytes under a new name is not a
  new artifact.

## 3. Roles and Segregation of Duties

### 3.1 The segregation rule

For any single certification:

```text
author ≠ examiner ≠ approver
```

All three identities MUST be pairwise distinct, compared by registered
identity identifier (`id`), not by display name. Aliases, alternate
spellings, or secondary accounts belonging to the same registered identity
do not satisfy segregation.

### 3.2 Role responsibilities

| Role | MUST | MUST NOT |
|---|---|---|
| Author | Produce the artifact; declare its SHA-256; supply the specification reference | Execute the certification procedures as examiner; score; approve |
| Examiner | Recompute the artifact SHA-256 independently; run every scored procedure; record logs and hashes; score strictly against the sealed rubric | Modify the artifact during examination; alter the rubric after seeing results; approve |
| Approver | Verify form completeness, segregation, hashes, proof, and rubric integrity; record the decision | Have authored or examined the artifact; override a blocking rule |

### 3.3 Enforcement

Segregation is enforced by registered identity (§4), not by self-declared
names. A form that asserts distinct display names but reuses one identity
identifier is a segregation violation (rule `R002`).

## 4. Identity Registry Requirements

A conforming registry is a versioned document listing identities eligible
to participate. Each entry MUST contain:

- `id` — stable, unique identifier (string);
- `display_name` — human-readable name (informational only);
- `role_eligible` — subset of `["author", "examiner", "approver"]`;
- `registered_at` — ISO 8601 UTC timestamp;
- `status` — `active`, `suspended`, or `revoked`.

Rules:

1. Every identity named in a form MUST exist in the registry with
   `status: active` at the time of its recorded action.
2. An examiner or approver not present in the registry is unknown.
   An unknown examiner is a blocking failure (`R006`) and a fabrication
   indicator (§8).
3. Registry changes MUST be append-only in effect: revocation changes
   `status`; entries are never silently deleted, so historical forms
   remain auditable.
4. The registry used for a certification MUST be identified in the form's
   audit trail (registry identifier or hash), so a later auditor can
   reconstruct who was eligible at the time.

The registry format is deliberately simple (see
`examples/registry.example.json`). Deployments MAY back it with stronger
identity systems, provided the fields above remain checkable.

## 5. Certification Form Fields

A form is a JSON object conforming to
`schema/certification-form.schema.json`. Summary of required content:

### 5.1 Header

- `form_id` — unique identifier for this form;
- `form_version` — schema version the form claims;
- `created_at` — ISO 8601 UTC timestamp;
- `author`, `examiner`, `approver` — each `{id, display_name}`;
- `registry_ref` — identifier or hash of the registry used.

### 5.2 Artifact

- `artifact.name` — file name (informational);
- `artifact.bytes` — exact byte length (integer ≥ 1);
- `artifact.sha256_declared` — SHA-256 asserted by the author;
- `artifact.sha256_recomputed` — SHA-256 recomputed by the examiner;
- `artifact.recomputed_by` — examiner identity id;
- `artifact.recomputed_at` — ISO 8601 UTC timestamp;
- `artifact.created_at` — ISO 8601 UTC timestamp of artifact creation.

### 5.3 Specification

- `specification.ref` — reference (path, URI, or document id) to the
  specification the artifact is certified against;
- `specification.sha256` — SHA-256 of that specification document;
- `specification.criteria[]` — list of `{id, description}`; every scored
  rubric dimension MUST trace to at least one criterion.

### 5.4 Executions

`executions[]`, each with:

- `id` — unique within the form;
- `procedure` — exact, reproducible steps (command, script reference, or
  numbered protocol sufficient for a third party to repeat the run);
- `environment` — operating system, runtime versions, relevant
  configuration, and any seeds or inputs;
- `expected` — result predicted before the run;
- `obtained` — result actually observed;
- `verdict` — `PASS`, `FAIL`, or `INCONCLUSIVE`;
- `log_sha256` — SHA-256 of the complete run log;
- `executed_at` — ISO 8601 UTC timestamp;
- `executed_by` — examiner identity id;
- `criterion_ids[]` — criteria this execution evidences.

### 5.5 Rubric

- `rubric.dimensions[]` — each `{id, name, weight, max_score, score,
  evidence_refs[]}` where `evidence_refs` point to execution ids;
- weights MUST sum to exactly 100;
- `rubric.sha256` — SHA-256 of the rubric as sealed before scoring;
- `rubric.sealed_by`, `rubric.sealed_at` — who sealed it and when;
- `rubric.total_score` — weighted total, recomputable from dimensions.

### 5.6 Failures, decision, audit trail

- `eliminatory_failures[]` — list of `{id, description}`; any entry blocks
  certification regardless of score;
- `decision` — `{state, decided_by, decided_at, rationale}` with
  `state` ∈ {`CERTIFIED`, `REJECTED`, `QUARANTINE-AUDIT`} (§9);
- `audit_trail[]` — ordered list of `{timestamp, actor_id, action,
  detail}` covering creation, recomputation, executions, sealing,
  scoring, and decision;
- `signatures[]` — `{identity_id, method, value, signed_at}`; placeholder
  or pattern values are fabrication indicators (§8).

## 6. Blocking Validation Rules

A form is certifiable only if every rule passes. Any single failure blocks
certification. Rule codes are stable and machine-readable; validators MUST
report every violated rule, not only the first.

| Code | Rule | Blocking condition |
|---|---|---|
| `R001` | Completeness | Any required field missing, empty, or of the wrong type. An incomplete form cannot be certified — there is no "mostly complete" state. |
| `R002` | Segregation | Author, examiner, and approver are not pairwise distinct by identity id, or an identity acts outside its eligible roles. |
| `R003` | Hash placeholder | Any SHA-256 field is malformed, a repeated/sequential/pattern value, a known placeholder, or otherwise evidently not a computed digest. |
| `R004` | Hash mismatch | Declared, recomputed, specification, rubric, or log hashes disagree with each other or with bytes recomputed by the validator when the artifact is supplied. |
| `R005` | Missing execution proof | A scored criterion or dimension has no execution with procedure, environment, expected, obtained, verdict, and log hash; or the executions list is empty while scores exist. |
| `R006` | Unknown identity | Examiner, approver, or author is absent from the registry, not active, or not eligible for the role performed. |
| `R007` | Rubric weights | Dimension weights do not sum to exactly 100, a score is outside `[0, max_score]`, or the declared total does not recompute from the dimensions. |
| `R008` | Rubric integrity | Rubric hash missing/unsealed, sealed after scoring, sealed by the author alone without examiner countersignature recorded in the audit trail, or a dimension lacks evidence references. |
| `R009` | Chronology | Any timestamp is in the future (beyond small clock skew), an execution precedes artifact creation, recomputation precedes creation, sealing follows scoring, or the decision precedes the evidence it relies on. Impossible chronology indicates fabrication or error and blocks certification. |
| `R010` | Identical to rejected | The artifact SHA-256 appears on the rejected-hash list. Identical bytes cannot be re-certified under a new name or form. |
| `R011` | Fabrication suspected | Two or more fabrication indicators (§8) are present. The form is quarantined for audit rather than merely rejected. |
| `R012` | Self-contradiction | The form contradicts itself: e.g. `CERTIFIED` with a `FAIL` verdict, non-empty eliminatory failures with `CERTIFIED`, `PASS` where obtained ≠ expected without explanation, or perfect scores alongside failed executions. |
| `R013` | Artifact unavailable | Scores are recorded but the artifact cannot be produced, its byte length disagrees with the supplied file, or recomputation was claimed by someone other than the examiner. |

### 6.1 On placeholders

A SHA-256 digest is 64 lowercase hexadecimal characters. Values such as
all-zeros, repeated characters, ascending sequences, repeated short
patterns (for example a repeated 8-character block), or strings containing
obvious filler words are placeholders, not digests. Validators MUST detect
at least: single-character repetition, short-pattern repetition,
monotonic sequences, and a denylist of common fillers.

### 6.2 On execution proof

A score without execution proof is an assertion, not evidence. Every
dimension with `score > 0` MUST reference at least one execution whose
`verdict` is `PASS` and whose `log_sha256` is a genuine digest. A
dimension scored above zero on the basis of a `FAIL` or `INCONCLUSIVE`
execution is a self-contradiction (`R012`).

### 6.3 On chronology

Timestamps are compared as instants in UTC. The required order is:

```text
artifact.created_at ≤ artifact.recomputed_at ≤ executions[].executed_at
  ≤ decision.decided_at
rubric.sealed_at ≤ scoring (first audit entry recording scores)
  ≤ decision.decided_at
```

No timestamp may lie in the future relative to validation time, allowing
at most five minutes of clock skew.

## 7. Validation Procedure

A conforming validator, given a form and optionally the artifact bytes, a
registry, and a rejected-hash list, MUST:

1. Parse the form; if it is not valid JSON or fails completeness checks,
   report `R001` and stop short of certification.
2. Check segregation (`R002`) and registry membership (`R006`).
3. Check every hash field for format and placeholder patterns (`R003`).
4. If artifact bytes are supplied, recompute SHA-256 and byte length and
   compare against declared and recomputed values (`R004`, `R013`).
5. Check that every scored dimension has execution proof (`R005`) and
   that rubric weights, ranges, and totals recompute (`R007`).
6. Check rubric sealing and evidence linkage (`R008`).
7. Check chronology (`R009`) and self-contradiction (`R012`).
8. Check the artifact hash against the rejected-hash list (`R010`).
9. Assess fabrication indicators (§8); if two or more are present,
   report `R011` and set the outcome to `QUARANTINE-AUDIT`.
10. Emit a machine-readable verdict listing every violated rule code.
    The form is certifiable only when no rule is violated.

## 8. Fabrication Indicators

Fabrication is the presentation of evidence that was never produced:
invented examiners, invented hashes, scores for artifacts that do not
exist, rubrics invented after the fact. Indicators include:

- examiner or approver absent from the registry;
- placeholder hash or placeholder signature value;
- scores recorded while the artifact is unavailable or its recomputation
  is claimed by the author;
- rubric unsealed, or sealed after the decision;
- impossible chronology (evidence dated before the artifact existed);
- perfect or near-perfect scores with no executions, or with executions
  whose logs cannot be hashed because no log is referenced.

One indicator is a blocking failure under its specific rule. Two or more
indicators together MUST be treated as suspected fabrication (`R011`):
the form enters `QUARANTINE-AUDIT`, the artifact hash is added to the
rejected-hash list pending audit, and no party involved may re-submit the
same bytes until the audit concludes.

### 8.1 Anonymized case study

A certification form was once presented in which the named examiner did
not exist in any registry, the signature and artifact hash were pattern
placeholders, and high scores were recorded for an artifact that could
not be produced. Under this specification that form fails `R003`, `R005`,
`R006`, and `R013` individually, and the combination triggers `R011`:
the correct outcome is `QUARANTINE-AUDIT`, not a quiet rejection, because
the pattern indicates invented evidence rather than honest error. A
fictionalized reproduction ships as
`examples/neg-fabricated-examiner-case.json`.

## 9. Decision States

- **CERTIFIED** — every rule passes; the artifact hash, specification
  hash, rubric hash, and execution log hashes are all recorded; the
  decision is recorded by the approver in the audit trail.
- **REJECTED** — one or more blocking rules fail without meeting the
  fabrication threshold. The artifact may be corrected and resubmitted
  as new bytes (new hash) under a new form.
- **QUARANTINE-AUDIT** — fabrication is suspected (`R011`). The form and
  artifact hash are preserved for audit; resubmission of identical bytes
  is barred (`R010`) until the audit concludes and, if cleared, the hash
  is removed from the rejected list by a recorded audit decision.

A validator reports whether a form is *certifiable*. Recording the final
decision remains the approver's act; a validator MUST NOT silently upgrade
a `REJECTED` form to `CERTIFIED` or vice versa.

## 10. Audit Trail

The audit trail MUST be append-only within the form lifecycle: entries are
added, never edited or reordered. Each entry records timestamp, actor,
action, and detail. At minimum the trail covers: form creation, artifact
recomputation, each execution (or a batch entry referencing execution
ids), rubric sealing, scoring, and the decision. Validators check that
audit timestamps are non-decreasing and consistent with the timestamps
elsewhere in the form (`R009`).

Deployments SHOULD additionally store forms in append-only storage and
hash-chain successive forms, but those mechanisms are outside this
specification.

## 11. Limitations

1. **Scope of certification.** Certification attests only that the exact
   artifact bytes identified by hash satisfied the cited specification
   under the recorded procedures, as examined by the named examiner.
   Certification of an agent never certifies a platform, product,
   company, deployment, hosting environment, operator, or any other
   artifact, version, or configuration.
2. **Evidence, not omniscience.** Certification is bounded by the
   procedures actually executed. Untested behaviour is uncertified
   behaviour, however high the score.
3. **Hash integrity is not identity proof.** SHA-256 binds bytes to a
   form; it does not prove who a person is. Registry quality bounds the
   strength of segregation guarantees.
4. **Logs are hashed, not verified, by the validator.** A log hash proves
   a log existed in that exact form; judging whether the log supports the
   verdict requires the log itself and human or tool review.
5. **No safety claim.** Conformance to a specification is not a claim
   that the specification itself is safe, lawful, or fit for any purpose.
6. **Time trust.** Chronology checks assume timestamps are recorded in
   good faith and clocks are approximately correct; the future-timestamp
   and ordering checks catch impossibilities, not subtle backdating.
7. **Validator scope.** The companion validator performs mechanical
   checks. It cannot detect a colluding author–examiner pair who produce
   genuinely executed but misleading procedures; that risk is mitigated
   by registry governance and audit, not by format rules.

## 12. Conformance

An implementation conforms to this specification if it:

- accepts forms structured as in §5 and the JSON Schema;
- implements every blocking rule in §6 with the stated codes;
- emits machine-readable verdicts naming every violated rule;
- treats two or more fabrication indicators as `QUARANTINE-AUDIT`;
- never reports a form certifiable when any rule fails.

## 13. References

- JSON Schema draft 2020-12 — `schema/certification-form.schema.json`
- FIPS 180-4, Secure Hash Standard (SHA-256)
- RFC 3339 / ISO 8601 timestamps (UTC, `Z` suffix required in forms)
