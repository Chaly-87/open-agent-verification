#!/usr/bin/env python3
"""Independent Agent Certification Framework — CLI validator.

Apache-2.0. Python standard library only.

Usage:
    python3 certify.py validate form.json [--artifact PATH]
        [--registry registry.json] [--rejected rejected.json]
        [--now ISO8601Z]

Outputs a verdict JSON object to stdout. Exit code 0 only if the form is
certifiable (no blocking rule violated); 1 if rejected/quarantined;
2 on usage or I/O errors.

Rule codes (see SPEC.md section 6):
    R001 completeness          R008 rubric integrity
    R002 segregation           R009 chronology
    R003 hash placeholder      R010 identical to rejected
    R004 hash mismatch         R011 fabrication suspected
    R005 no execution proof    R012 self-contradiction
    R006 unknown identity      R013 artifact unavailable
    R007 rubric weights
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
TS_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$"
)
PLACEHOLDER_WORDS = (
    "placeholder", "todo", "tbd", "example", "sample", "dummy",
    "deadbeef", "cafebabe", "xxxxxxxx", "00000000", "ffffffff",
    "abc123", "123456", "lorem",
)
SKEW = timedelta(minutes=5)

RULE_NAMES = {
    "R001": "INCOMPLETE_FORM",
    "R002": "SEGREGATION_VIOLATION",
    "R003": "HASH_PLACEHOLDER",
    "R004": "HASH_MISMATCH",
    "R005": "NO_EXECUTION_PROOF",
    "R006": "UNKNOWN_IDENTITY",
    "R007": "RUBRIC_WEIGHTS_INVALID",
    "R008": "RUBRIC_INTEGRITY",
    "R009": "CHRONOLOGY_INVALID",
    "R010": "IDENTICAL_TO_REJECTED",
    "R011": "FABRICATION_SUSPECTED",
    "R012": "SELF_CONTRADICTION",
    "R013": "ARTIFACT_UNAVAILABLE",
}


class Violations:
    def __init__(self) -> None:
        self.items: list[dict] = []

    def add(self, code: str, detail: str) -> None:
        self.items.append({"code": code, "rule": RULE_NAMES[code], "detail": detail})

    def has(self, code: str) -> bool:
        return any(v["code"] == code for v in self.items)

    def codes(self) -> list[str]:
        seen: list[str] = []
        for v in self.items:
            if v["code"] not in seen:
                seen.append(v["code"])
        return seen


# ---------------------------------------------------------------- helpers

def parse_ts(value):
    """Return aware datetime or None."""
    if not isinstance(value, str) or not TS_RE.match(value):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def is_placeholder_hash(value) -> tuple[bool, str]:
    """Detect malformed / pattern / placeholder digests (R003)."""
    if not isinstance(value, str):
        return True, "not a string"
    v = value.strip().lower()
    if not SHA256_RE.match(v):
        return True, "not 64 lowercase hex characters"
    if len(set(v)) == 1:
        return True, "single repeated character"
    # short-pattern repetition (period 1..16)
    for period in range(1, 17):
        pat = v[:period]
        if pat * (64 // period + 1) == v[: len(pat * (64 // period + 1))][:64] and len(set(pat)) <= period:
            if (pat * 64)[:64] == v:
                return True, f"repeated {period}-character pattern"
    # monotonic / sequential runs
    seqs = ("0123456789abcdef", "abcdef0123456789", "0123456789", "abcdef")
    for s in seqs:
        doubled = (s * 12)[:80]
        if v in doubled or doubled.startswith(v[:16]) and v[:16] in doubled and all(
            v[i] == doubled[doubled.index(v[:16]) + i] for i in range(min(32, len(v)))
        ):
            return True, "sequential pattern"
    # ascending/descending by 1 (mod 16) for a long run
    vals = [int(c, 16) for c in v]
    if all((vals[i + 1] - vals[i]) % 16 == 1 for i in range(15)):
        return True, "ascending hex sequence"
    if all((vals[i] - vals[i + 1]) % 16 == 1 for i in range(15)):
        return True, "descending hex sequence"
    for w in PLACEHOLDER_WORDS:
        if w in v:
            return True, f"contains filler '{w}'"
    if len(set(v)) <= 3:
        return True, "near-zero entropy (<=3 distinct characters)"
    return False, ""


def is_placeholder_signature(value) -> bool:
    if not isinstance(value, str) or not value.strip():
        return True
    v = value.strip().lower()
    if any(w in v for w in ("placeholder", "todo", "tbd", "example", "dummy", "sample", "lorem")):
        return True
    hexish = re.sub(r"[^0-9a-f]", "", v)
    if len(hexish) >= 32 and len(set(hexish)) <= 3:
        return True
    if re.fullmatch(r"(.)\1{7,}", v):
        return True
    if v in {"signed", "signature", "n/a", "none", "xxx", "---"}:
        return True
    return False


def sha256_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1 << 16)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), total


def load_json(path: Path):
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def load_registry(path: Path | None) -> dict | None:
    if path is None:
        return None
    data = load_json(path)
    entries = data.get("identities", data) if isinstance(data, dict) else data
    reg: dict[str, dict] = {}
    if isinstance(entries, list):
        for e in entries:
            if isinstance(e, dict) and isinstance(e.get("id"), str):
                reg[e["id"]] = e
    return reg


def load_rejected(path: Path | None) -> set[str]:
    if path is None:
        return set()
    data = load_json(path)
    vals: list = []
    if isinstance(data, list):
        vals = data
    elif isinstance(data, dict):
        vals = data.get("rejected_sha256", []) or data.get("rejected", [])
    out = set()
    for v in vals:
        if isinstance(v, str):
            out.add(v.strip().lower())
        elif isinstance(v, dict) and isinstance(v.get("sha256"), str):
            out.add(v["sha256"].strip().lower())
    return out


# ---------------------------------------------------------------- checks

REQUIRED_TOP = (
    "form_id", "form_version", "created_at", "author", "examiner",
    "approver", "registry_ref", "artifact", "specification",
    "executions", "rubric", "eliminatory_failures", "decision",
    "audit_trail", "signatures",
)


def _nonempty_str(x) -> bool:
    return isinstance(x, str) and bool(x.strip())


def check_completeness(form: dict, v: Violations) -> None:
    for key in REQUIRED_TOP:
        if key not in form or form[key] is None:
            v.add("R001", f"missing required field: {key}")
    if v.has("R001"):
        return
    for role in ("author", "examiner", "approver"):
        ident = form.get(role)
        if not isinstance(ident, dict) or not _nonempty_str(ident.get("id")) \
                or not _nonempty_str(ident.get("display_name")):
            v.add("R001", f"{role} identity incomplete")
    art = form.get("artifact") or {}
    for f in ("name", "sha256_declared", "sha256_recomputed",
              "recomputed_by", "recomputed_at", "created_at"):
        if not _nonempty_str(art.get(f)):
            v.add("R001", f"artifact.{f} missing or empty")
    if not isinstance(art.get("bytes"), int) or art.get("bytes", 0) < 1:
        v.add("R001", "artifact.bytes must be an integer >= 1")
    spec = form.get("specification") or {}
    if not _nonempty_str(spec.get("ref")) or not _nonempty_str(spec.get("sha256")):
        v.add("R001", "specification ref/sha256 missing")
    criteria = spec.get("criteria")
    if not isinstance(criteria, list) or not criteria:
        v.add("R001", "specification.criteria must be a non-empty list")
    else:
        for c in criteria:
            if not isinstance(c, dict) or not _nonempty_str(c.get("id")) \
                    or not _nonempty_str(c.get("description")):
                v.add("R001", "criterion missing id or description")
    if not isinstance(form.get("executions"), list):
        v.add("R001", "executions must be a list")
    else:
        for ex in form["executions"]:
            if not isinstance(ex, dict):
                v.add("R001", "execution entry is not an object")
                continue
            for f in ("id", "procedure", "environment", "expected",
                      "obtained", "verdict", "log_sha256", "executed_at",
                      "executed_by"):
                if not _nonempty_str(ex.get(f)):
                    v.add("R001", f"execution {ex.get('id', '?')}: {f} missing")
            if ex.get("verdict") not in ("PASS", "FAIL", "INCONCLUSIVE"):
                v.add("R001", f"execution {ex.get('id', '?')}: invalid verdict")
            if not isinstance(ex.get("criterion_ids"), list) or not ex["criterion_ids"]:
                v.add("R001", f"execution {ex.get('id', '?')}: criterion_ids empty")
    rubric = form.get("rubric") or {}
    dims = rubric.get("dimensions")
    if not isinstance(dims, list) or not dims:
        v.add("R001", "rubric.dimensions must be a non-empty list")
    else:
        for d in dims:
            if not isinstance(d, dict) or not _nonempty_str(d.get("id")) \
                    or not _nonempty_str(d.get("name")):
                v.add("R001", "rubric dimension missing id or name")
                continue
            for f in ("weight", "max_score", "score"):
                if not isinstance(d.get(f), (int, float)) or isinstance(d.get(f), bool):
                    v.add("R001", f"dimension {d.get('id')}: {f} must be a number")
            if not isinstance(d.get("evidence_refs"), list):
                v.add("R001", f"dimension {d.get('id')}: evidence_refs must be a list")
    for f in ("sha256", "sealed_by", "sealed_at"):
        if not _nonempty_str(rubric.get(f)):
            v.add("R001", f"rubric.{f} missing or empty")
    if not isinstance(rubric.get("total_score"), (int, float)) \
            or isinstance(rubric.get("total_score"), bool):
        v.add("R001", "rubric.total_score must be a number")
    if not isinstance(form.get("eliminatory_failures"), list):
        v.add("R001", "eliminatory_failures must be a list")
    dec = form.get("decision") or {}
    if dec.get("state") not in ("CERTIFIED", "REJECTED", "QUARANTINE-AUDIT"):
        v.add("R001", "decision.state invalid")
    for f in ("decided_by", "decided_at", "rationale"):
        if not _nonempty_str(dec.get(f)):
            v.add("R001", f"decision.{f} missing")
    if not isinstance(form.get("audit_trail"), list) or not form["audit_trail"]:
        v.add("R001", "audit_trail must be a non-empty list")
    else:
        for a in form["audit_trail"]:
            if not isinstance(a, dict) or parse_ts(a.get("timestamp")) is None \
                    or not _nonempty_str(a.get("actor_id")) \
                    or not _nonempty_str(a.get("action")) \
                    or not _nonempty_str(a.get("detail")):
                v.add("R001", "audit_trail entry incomplete or bad timestamp")
    if not isinstance(form.get("signatures"), list) or not form["signatures"]:
        v.add("R001", "signatures must be a non-empty list")
    for ts_field, val in (
        ("created_at", form.get("created_at")),
        ("artifact.created_at", art.get("created_at")),
        ("artifact.recomputed_at", art.get("recomputed_at")),
        ("rubric.sealed_at", rubric.get("sealed_at")),
        ("decision.decided_at", dec.get("decided_at")),
    ):
        if val is not None and parse_ts(val) is None:
            v.add("R001", f"{ts_field} is not a valid UTC timestamp")
    if not _nonempty_str(form.get("form_id")):
        v.add("R001", "form_id empty")
    if not _nonempty_str(form.get("registry_ref")):
        v.add("R001", "registry_ref empty")


def check_segregation(form: dict, v: Violations) -> None:
    ids = {}
    for role in ("author", "examiner", "approver"):
        ident = form.get(role) or {}
        ids[role] = ident.get("id")
    roles = list(ids)
    for i in range(len(roles)):
        for j in range(i + 1, len(roles)):
            a, b = roles[i], roles[j]
            if ids[a] and ids[a] == ids[b]:
                v.add("R002", f"{a} and {b} share identity id '{ids[a]}'")
    dec = form.get("decision") or {}
    if dec.get("decided_by") and ids.get("approver") \
            and dec["decided_by"] != ids["approver"]:
        v.add("R002", "decision.decided_by is not the approver")
    art = form.get("artifact") or {}
    if art.get("recomputed_by") and ids.get("examiner") \
            and art["recomputed_by"] != ids["examiner"]:
        v.add("R013", "artifact recomputation claimed by someone other than the examiner")
    for ex in form.get("executions") or []:
        if isinstance(ex, dict) and ex.get("executed_by") and ids.get("examiner") \
                and ex["executed_by"] != ids["examiner"]:
            v.add("R002", f"execution {ex.get('id')} executed_by is not the examiner")


def check_hashes(form: dict, v: Violations, artifact_path: Path | None) -> dict:
    """Returns fabrication-relevant facts."""
    facts = {"placeholder_hash": False, "artifact_supplied": artifact_path is not None}
    art = form.get("artifact") or {}
    spec = form.get("specification") or {}
    rubric = form.get("rubric") or {}
    fields: list[tuple[str, object]] = [
        ("artifact.sha256_declared", art.get("sha256_declared")),
        ("artifact.sha256_recomputed", art.get("sha256_recomputed")),
        ("specification.sha256", spec.get("sha256")),
        ("rubric.sha256", rubric.get("sha256")),
    ]
    for ex in form.get("executions") or []:
        if isinstance(ex, dict):
            fields.append((f"execution {ex.get('id')}.log_sha256", ex.get("log_sha256")))
    for name, val in fields:
        bad, why = is_placeholder_hash(val)
        if bad:
            v.add("R003", f"{name}: placeholder/invalid hash ({why})")
            facts["placeholder_hash"] = True
    declared = art.get("sha256_declared")
    recomputed = art.get("sha256_recomputed")
    if _nonempty_str(declared) and _nonempty_str(recomputed) \
            and declared.strip().lower() != recomputed.strip().lower() \
            and not is_placeholder_hash(declared)[0] \
            and not is_placeholder_hash(recomputed)[0]:
        v.add("R004", "artifact sha256_declared != sha256_recomputed")
    # signature placeholders are fabrication indicators, flagged under R003 umbrella
    for sig in form.get("signatures") or []:
        if isinstance(sig, dict) and is_placeholder_signature(sig.get("value")):
            v.add("R003", f"signature by {sig.get('identity_id')}: placeholder value")
            facts["placeholder_hash"] = True
            facts["placeholder_signature"] = True
    if artifact_path is not None:
        if not artifact_path.is_file():
            v.add("R013", f"artifact file not found: {artifact_path}")
            facts["artifact_missing"] = True
        else:
            digest, size = sha256_file(artifact_path)
            facts["validator_sha256"] = digest
            facts["validator_bytes"] = size
            if _nonempty_str(recomputed) and digest != recomputed.strip().lower() \
                    and not is_placeholder_hash(recomputed)[0]:
                v.add("R004", "validator-recomputed SHA-256 != artifact.sha256_recomputed")
            if _nonempty_str(declared) and digest != declared.strip().lower() \
                    and not v.has("R004") and not is_placeholder_hash(declared)[0]:
                v.add("R004", "validator-recomputed SHA-256 != artifact.sha256_declared")
            if isinstance(art.get("bytes"), int) and art["bytes"] != size:
                v.add("R013", f"artifact.bytes {art['bytes']} != actual {size}")
    return facts


def check_execution_proof(form: dict, v: Violations) -> None:
    executions = [e for e in (form.get("executions") or []) if isinstance(e, dict)]
    by_id = {e.get("id"): e for e in executions}
    criteria_ids = {c.get("id") for c in ((form.get("specification") or {}).get("criteria") or [])
                    if isinstance(c, dict)}
    rubric = form.get("rubric") or {}
    dims = [d for d in (rubric.get("dimensions") or []) if isinstance(d, dict)]
    scored = [d for d in dims if isinstance(d.get("score"), (int, float)) and d["score"] > 0]
    if scored and not executions:
        v.add("R005", "scores recorded with zero executions")
        return
    for d in scored:
        refs = d.get("evidence_refs") or []
        if not refs:
            v.add("R005", f"dimension {d.get('id')} scored {d['score']} with no evidence_refs")
            continue
        ok = False
        for r in refs:
            ex = by_id.get(r)
            if ex is None:
                v.add("R005", f"dimension {d.get('id')} references unknown execution '{r}'")
                continue
            if ex.get("verdict") == "PASS" and not is_placeholder_hash(ex.get("log_sha256"))[0] \
                    and _nonempty_str(ex.get("procedure")) \
                    and _nonempty_str(ex.get("environment")):
                ok = True
        if not ok:
            v.add("R005", f"dimension {d.get('id')} has no PASS execution proof with valid log hash")
    # every criterion should be evidenced by at least one execution if scored via dims
    evidenced: set = set()
    for ex in executions:
        for cid in ex.get("criterion_ids") or []:
            evidenced.add(cid)
            if criteria_ids and cid not in criteria_ids:
                v.add("R012", f"execution {ex.get('id')} references unknown criterion '{cid}'")
    for d in scored:
        for cid in d.get("criterion_ids") or []:
            if cid not in evidenced:
                v.add("R005", f"scored criterion '{cid}' (dimension {d.get('id')}) has no execution")


def check_registry(form: dict, v: Violations, registry: dict | None) -> dict:
    facts = {"unknown_examiner": False, "unknown_identity": False}
    if registry is None:
        # Without a registry we cannot verify identities: blocking per SPEC s4
        # only when a registry is expected. The CLI requires --registry for
        # certification; absence is reported as R006 so exit != 0.
        v.add("R006", "no registry provided; identities cannot be verified")
        facts["unknown_examiner"] = True
        return facts
    for role in ("author", "examiner", "approver"):
        ident = form.get(role) or {}
        iid = ident.get("id")
        if not iid:
            continue
        entry = registry.get(iid)
        if entry is None:
            v.add("R006", f"{role} identity '{iid}' not in registry")
            facts["unknown_identity"] = True
            if role == "examiner":
                facts["unknown_examiner"] = True
            continue
        if entry.get("status") != "active":
            v.add("R006", f"{role} identity '{iid}' status is '{entry.get('status')}'")
            facts["unknown_identity"] = True
            if role == "examiner":
                facts["unknown_examiner"] = True
        eligible = entry.get("role_eligible") or []
        if eligible and role not in eligible:
            v.add("R006", f"{role} identity '{iid}' not eligible for role '{role}'")
            facts["unknown_identity"] = True
    return facts


def check_rubric(form: dict, v: Violations) -> None:
    rubric = form.get("rubric") or {}
    dims = [d for d in (rubric.get("dimensions") or []) if isinstance(d, dict)]
    if not dims:
        return
    total_weight = 0.0
    weighted = 0.0
    for d in dims:
        w, mx, sc = d.get("weight"), d.get("max_score"), d.get("score")
        if not all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in (w, mx, sc)):
            continue
        total_weight += float(w)
        if sc < 0 or sc > mx:
            v.add("R007", f"dimension {d.get('id')}: score {sc} outside [0, {mx}]")
        if mx > 0:
            weighted += float(w) * (float(sc) / float(mx))
        if isinstance(d.get("score"), (int, float)) and d["score"] > 0 \
                and not (d.get("evidence_refs") or []):
            v.add("R008", f"dimension {d.get('id')} scored without evidence references")
    if abs(total_weight - 100.0) > 1e-6:
        v.add("R007", f"rubric weights sum to {total_weight:g}, expected 100")
    declared_total = rubric.get("total_score")
    if isinstance(declared_total, (int, float)) and abs(float(declared_total) - weighted) > 0.51:
        v.add("R007", f"rubric.total_score {declared_total} != recomputed {weighted:.2f}")
    # integrity: sealing
    sealed_at = parse_ts(rubric.get("sealed_at"))
    sealed_by = rubric.get("sealed_by")
    author_id = (form.get("author") or {}).get("id")
    examiner_id = (form.get("examiner") or {}).get("id")
    if not _nonempty_str(rubric.get("sha256")) or is_placeholder_hash(rubric.get("sha256"))[0]:
        v.add("R008", "rubric hash missing or placeholder (unsealed rubric)")
    audit = [a for a in (form.get("audit_trail") or []) if isinstance(a, dict)]
    seal_entries = [a for a in audit if "seal" in str(a.get("action", "")).lower()]
    score_entries = [a for a in audit if "scor" in str(a.get("action", "")).lower()]
    if sealed_at and score_entries:
        first_score = min((parse_ts(a.get("timestamp")) for a in score_entries
                           if parse_ts(a.get("timestamp"))), default=None)
        if first_score and sealed_at > first_score:
            v.add("R008", "rubric sealed after scoring began")
    if sealed_by and author_id and sealed_by == author_id:
        countersigned = any(
            a.get("actor_id") == examiner_id and "seal" in str(a.get("action", "")).lower()
            for a in audit
        )
        if not countersigned:
            v.add("R008", "rubric sealed by author without examiner countersignature in audit trail")
    dec_at = parse_ts((form.get("decision") or {}).get("decided_at"))
    if sealed_at and dec_at and sealed_at > dec_at:
        v.add("R008", "rubric sealed after the decision")


def check_chronology(form: dict, v: Violations, now: datetime) -> None:
    def ts(x):
        return parse_ts(x)
    art = form.get("artifact") or {}
    rubric = form.get("rubric") or {}
    dec = form.get("decision") or {}
    named: list[tuple[str, datetime | None]] = [
        ("created_at", ts(form.get("created_at"))),
        ("artifact.created_at", ts(art.get("created_at"))),
        ("artifact.recomputed_at", ts(art.get("recomputed_at"))),
        ("rubric.sealed_at", ts(rubric.get("sealed_at"))),
        ("decision.decided_at", ts(dec.get("decided_at"))),
    ]
    for ex in form.get("executions") or []:
        if isinstance(ex, dict):
            named.append((f"execution {ex.get('id')}.executed_at", ts(ex.get("executed_at"))))
    for sig in form.get("signatures") or []:
        if isinstance(sig, dict):
            named.append((f"signature {sig.get('identity_id')}.signed_at", ts(sig.get("signed_at"))))
    for name, t in named:
        if t is not None and t > now + SKEW:
            v.add("R009", f"{name} is in the future ({t.isoformat()})")
    created = ts(art.get("created_at"))
    recomputed = ts(art.get("recomputed_at"))
    decided = ts(dec.get("decided_at"))
    if created and recomputed and recomputed < created:
        v.add("R009", "artifact recomputed before it was created")
    for ex in form.get("executions") or []:
        if not isinstance(ex, dict):
            continue
        et = ts(ex.get("executed_at"))
        if created and et and et < created:
            v.add("R009", f"execution {ex.get('id')} precedes artifact creation")
        if decided and et and et > decided:
            v.add("R009", f"execution {ex.get('id')} is after the decision")
    if recomputed and decided and decided < recomputed:
        v.add("R009", "decision precedes artifact recomputation")
    # audit trail non-decreasing and not future
    audit = [a for a in (form.get("audit_trail") or []) if isinstance(a, dict)]
    times = [ts(a.get("timestamp")) for a in audit]
    for i in range(1, len(times)):
        if times[i] and times[i - 1] and times[i] < times[i - 1]:
            v.add("R009", "audit_trail timestamps are not non-decreasing")
            break
    for a, t in zip(audit, times):
        if t and t > now + SKEW:
            v.add("R009", f"audit entry '{a.get('action')}' is in the future")


def check_contradictions(form: dict, v: Violations) -> None:
    dec = form.get("decision") or {}
    state = dec.get("state")
    executions = [e for e in (form.get("executions") or []) if isinstance(e, dict)]
    fails = [e for e in executions if e.get("verdict") == "FAIL"]
    elim = form.get("eliminatory_failures") or []
    rubric = form.get("rubric") or {}
    dims = [d for d in (rubric.get("dimensions") or []) if isinstance(d, dict)]
    if state == "CERTIFIED" and fails:
        v.add("R012", "decision CERTIFIED despite FAIL execution(s)")
    if state == "CERTIFIED" and isinstance(elim, list) and elim:
        v.add("R012", "decision CERTIFIED despite eliminatory failures")
    for ex in executions:
        if ex.get("verdict") == "PASS" and _nonempty_str(ex.get("expected")) \
                and _nonempty_str(ex.get("obtained")) \
                and ex["expected"].strip() != ex["obtained"].strip() \
                and "pass" not in ex["obtained"].lower()[:40] \
                and ex["expected"].strip().lower() not in ex["obtained"].strip().lower():
            # Only flag blatant mismatch where obtained explicitly signals failure
            obt = ex["obtained"].strip().lower()
            if any(k in obt for k in ("fail", "error", "exception", "mismatch", "not ")):
                v.add("R012", f"execution {ex.get('id')}: PASS verdict but obtained indicates failure")
    # dimension scored at max while its evidence includes FAIL
    by_id = {e.get("id"): e for e in executions}
    for d in dims:
        mx, sc = d.get("max_score"), d.get("score")
        if isinstance(mx, (int, float)) and isinstance(sc, (int, float)) and mx > 0 and sc >= mx:
            for r in d.get("evidence_refs") or []:
                ex = by_id.get(r)
                if ex and ex.get("verdict") in ("FAIL", "INCONCLUSIVE"):
                    v.add("R012", f"dimension {d.get('id')} at max score on {ex['verdict']} evidence")
    total = rubric.get("total_score")
    if isinstance(total, (int, float)) and total >= 99.5 and fails:
        v.add("R012", "near-perfect total score alongside FAIL executions")


def check_rejected(form: dict, v: Violations, rejected: set[str]) -> None:
    if not rejected:
        return
    art = form.get("artifact") or {}
    for field in ("sha256_declared", "sha256_recomputed"):
        val = art.get(field)
        if _nonempty_str(val) and val.strip().lower() in rejected:
            v.add("R010", f"artifact {field} is on the rejected-hash list")
            return


def fabrication_indicators(form: dict, v: Violations, facts: dict) -> list[str]:
    inds: list[str] = []
    if facts.get("unknown_examiner"):
        inds.append("unknown examiner")
    if facts.get("placeholder_hash"):
        inds.append("placeholder hash or signature")
    if facts.get("placeholder_signature"):
        inds.append("placeholder signature")
    if facts.get("artifact_missing"):
        inds.append("scored artifact unavailable")
    # scores without executions
    rubric = form.get("rubric") or {}
    dims = [d for d in (rubric.get("dimensions") or []) if isinstance(d, dict)]
    scored = any(isinstance(d.get("score"), (int, float)) and d["score"] > 0 for d in dims)
    if scored and not (form.get("executions") or []):
        inds.append("scores without any execution")
    if v.has("R008"):
        inds.append("unsealed or post-hoc rubric")
    if v.has("R009"):
        inds.append("impossible chronology")
    if v.has("R013"):
        inds.append("artifact unavailable or recomputation misattributed")
    # deduplicate preserving order
    out: list[str] = []
    for i in inds:
        if i not in out:
            out.append(i)
    return out


def validate(form: dict, artifact_path: Path | None = None,
             registry: dict | None = None, rejected: set[str] | None = None,
             now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    rejected = rejected or set()
    v = Violations()
    if not isinstance(form, dict):
        v.add("R001", "form is not a JSON object")
        return _verdict(form if isinstance(form, dict) else {}, v, [], now)
    check_completeness(form, v)
    # Even with completeness failures, run remaining checks where safe so
    # the verdict names every violated rule.
    check_segregation(form, v)
    facts = check_hashes(form, v, artifact_path)
    check_execution_proof(form, v)
    reg_facts = check_registry(form, v, registry)
    facts.update(reg_facts)
    check_rubric(form, v)
    check_chronology(form, v, now)
    check_contradictions(form, v)
    check_rejected(form, v, rejected)
    inds = fabrication_indicators(form, v, facts)
    if len(inds) >= 2:
        v.add("R011", "fabrication suspected: " + "; ".join(inds))
    return _verdict(form, v, inds, now, facts)


def _verdict(form: dict, v: Violations, inds: list[str], now: datetime,
             facts: dict | None = None) -> dict:
    codes = v.codes()
    if "R011" in codes:
        outcome = "QUARANTINE-AUDIT"
    elif codes:
        outcome = "REJECTED"
    else:
        outcome = "CERTIFIED"
    certifiable = not codes
    return {
        "form_id": form.get("form_id") if isinstance(form, dict) else None,
        "certifiable": certifiable,
        "outcome": outcome,
        "declared_decision": ((form.get("decision") or {}).get("state")
                              if isinstance(form, dict) else None),
        "violations": v.items,
        "rule_codes": codes,
        "fabrication_indicators": inds,
        "validator_sha256": (facts or {}).get("validator_sha256"),
        "validated_at": now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


# ---------------------------------------------------------------- CLI

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="certify.py",
        description="Validate an independent agent certification form.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("validate", help="Validate a certification form JSON file")
    p.add_argument("form", help="Path to form JSON")
    p.add_argument("--artifact", help="Path to artifact file for SHA-256 recomputation")
    p.add_argument("--registry", help="Path to identity registry JSON")
    p.add_argument("--rejected", help="Path to rejected-hash list JSON")
    p.add_argument("--now", help="Override validation time (RFC3339 UTC, for reproducible tests)")
    args = parser.parse_args(argv)

    form_path = Path(args.form)
    if not form_path.is_file():
        print(json.dumps({"error": f"form not found: {form_path}"}), file=sys.stderr)
        return 2
    try:
        form = load_json(form_path)
    except (json.JSONDecodeError, OSError) as exc:
        verdict = {
            "form_id": None, "certifiable": False, "outcome": "REJECTED",
            "violations": [{"code": "R001", "rule": "INCOMPLETE_FORM",
                            "detail": f"form is not valid JSON: {exc}"}],
            "rule_codes": ["R001"], "fabrication_indicators": [],
        }
        print(json.dumps(verdict, indent=2))
        return 1
    try:
        registry = load_registry(Path(args.registry)) if args.registry else None
        rejected = load_rejected(Path(args.rejected)) if args.rejected else set()
    except (json.JSONDecodeError, OSError) as exc:
        print(json.dumps({"error": f"failed to load registry/rejected: {exc}"}), file=sys.stderr)
        return 2
    now = parse_ts(args.now) if args.now else None
    if args.now and now is None:
        print(json.dumps({"error": "--now must be RFC3339 UTC with Z suffix"}), file=sys.stderr)
        return 2
    artifact_path = Path(args.artifact) if args.artifact else None
    verdict = validate(form, artifact_path=artifact_path, registry=registry,
                       rejected=rejected, now=now)
    print(json.dumps(verdict, indent=2))
    return 0 if verdict["certifiable"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
