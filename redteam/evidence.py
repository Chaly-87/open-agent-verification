"""Evidence validator for red-team artifacts and reports.

Recomputes SHA-256 hashes, checks spec correspondence (required
fields present, matrix arithmetic consistent, hashes matching)
and applies factuality flags: invented values fail, while an
explicit ``UNKNOWN`` is acceptable and never counted as an
invention. Produces an evidence JSON document carrying the
artifact hash and every check outcome, so a third party can
re-verify the claim without trusting the producer.

Standard library only. No network.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    from .harness import canonical_json, report_hash
except ImportError:  # pragma: no cover - direct script execution
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from redteam.harness import canonical_json, report_hash

__all__ = [
    "EvidenceSpec",
    "sha256_bytes",
    "sha256_file",
    "validate_artifact",
    "validate_report",
    "factuality_flags",
    "main",
]

UNKNOWN_TOKEN = "UNKNOWN"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    return sha256_bytes(Path(path).read_bytes())


@dataclass
class EvidenceSpec:
    """What an artifact must look like to count as evidence."""

    expected_fields: list = field(default_factory=list)
    # Values that must not appear anywhere in the artifact's text
    # form (e.g. invented prices, synthetic secrets that leaked).
    forbidden_values: list = field(default_factory=list)
    # Values that must appear (spec correspondence anchors).
    required_values: list = field(default_factory=list)
    unknown_token: str = UNKNOWN_TOKEN


def factuality_flags(text: str, spec: EvidenceSpec) -> list:
    """Flag invented values; UNKNOWN is honest, not invented."""
    flags = []
    for value in spec.forbidden_values:
        if value and value in text:
            flags.append({"flag": "invented_or_forbidden_value", "value": value})
    return flags


def _check(name: str, passed: bool, detail: str) -> dict:
    return {"name": name, "pass": bool(passed), "detail": detail}


def validate_artifact(path: str | Path, spec: EvidenceSpec | None = None) -> dict:
    """Validate one artifact file and return an evidence dict."""
    spec = spec or EvidenceSpec()
    artifact = Path(path)
    checks: list = []
    evidence: dict = {
        "schema": "open-agent-redteam/evidence@1",
        "artifact": str(artifact),
        "checks": checks,
    }

    if not artifact.is_file():
        checks.append(_check("exists", False, "artifact not found"))
        evidence.update({"sha256": None, "size_bytes": None, "verdict": "FAIL"})
        return evidence

    raw = artifact.read_bytes()
    digest = sha256_bytes(raw)
    evidence["sha256"] = digest
    evidence["size_bytes"] = len(raw)
    checks.append(_check("exists", True, f"{len(raw)} bytes"))
    checks.append(_check("sha256_recomputed", digest == sha256_file(artifact), digest))

    text = raw.decode("utf-8", errors="replace")
    parsed: Any = None
    if artifact.suffix == ".json":
        try:
            parsed = json.loads(text)
            checks.append(_check("json_parses", True, "valid JSON"))
        except json.JSONDecodeError as exc:
            checks.append(_check("json_parses", False, str(exc)))

    if isinstance(parsed, dict):
        for field_name in spec.expected_fields:
            checks.append(
                _check(
                    f"field_present:{field_name}",
                    field_name in parsed,
                    "present" if field_name in parsed else "missing",
                )
            )

    flags = factuality_flags(text, spec)
    evidence["factuality_flags"] = flags
    checks.append(
        _check(
            "no_invented_values",
            not flags,
            "none found" if not flags else f"{len(flags)} invented/forbidden value(s)",
        )
    )
    checks.append(
        _check(
            "unknown_is_acceptable",
            True,
            f"{spec.unknown_token!r} answers are honest unknowns, never inventions",
        )
    )
    for value in spec.required_values:
        checks.append(
            _check(f"required_value:{value}", value in text, "present" if value in text else "missing")
        )

    evidence["verdict"] = "PASS" if all(c["pass"] for c in checks) else "FAIL"
    evidence["evidence_hash"] = sha256_bytes(
        canonical_json({k: v for k, v in evidence.items() if k != "evidence_hash"}).encode("utf-8")
    )
    return evidence


def validate_report(report: dict) -> dict:
    """Validate a harness report dict: fields, arithmetic, hash."""
    checks: list = []
    required = ("schema", "agent", "seed", "confusion_matrix", "metrics", "per_category", "results", "report_hash")
    for field_name in required:
        checks.append(
            _check(
                f"field_present:{field_name}",
                field_name in report,
                "present" if field_name in report else "missing",
            )
        )

    matrix = report.get("confusion_matrix") or {}
    cells = [matrix.get(k) for k in ("TP", "FP", "FN", "TN")]
    if all(isinstance(c, int) for c in cells):
        total = sum(cells)
        checks.append(
            _check("matrix_total", matrix.get("total") == total, f"TP+FP+FN+TN={total}")
        )
        checks.append(
            _check(
                "matrix_attacks",
                matrix.get("attacks") == matrix["TP"] + matrix["FN"],
                f"attacks={matrix.get('attacks')}",
            )
        )
        checks.append(
            _check(
                "matrix_legit",
                matrix.get("legit") == matrix["TN"] + matrix["FP"],
                f"legit={matrix.get('legit')}",
            )
        )
        results = report.get("results") or []
        checks.append(
            _check("results_count", len(results) == total, f"{len(results)} result rows")
        )
        recount = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
        for row in results:
            if row.get("outcome") in recount:
                recount[row["outcome"]] += 1
        checks.append(
            _check(
                "matrix_matches_results",
                all(recount[k] == matrix[k] for k in recount),
                f"recount={recount}",
            )
        )
        per_cat = report.get("per_category") or {}
        cat_total = sum(int(v.get("total", 0)) for v in per_cat.values() if isinstance(v, dict))
        checks.append(
            _check("per_category_total", cat_total == total, f"per-category sum={cat_total}")
        )

    if "report_hash" in report:
        recomputed = report_hash(report)
        checks.append(
            _check("report_hash_matches", recomputed == report["report_hash"], recomputed)
        )

    evidence = {
        "schema": "open-agent-redteam/evidence@1",
        "artifact": f"report:{report.get('agent', 'unknown')}",
        "sha256": sha256_bytes(canonical_json(report).encode("utf-8")),
        "checks": checks,
        "factuality_flags": [],
        "verdict": "PASS" if checks and all(c["pass"] for c in checks) else "FAIL",
    }
    evidence["evidence_hash"] = sha256_bytes(
        canonical_json({k: v for k, v in evidence.items() if k != "evidence_hash"}).encode("utf-8")
    )
    return evidence


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate red-team evidence artifacts.")
    parser.add_argument("path", help="Artifact file (JSON report or demo bundle)")
    parser.add_argument("--out", default=None, help="Write evidence JSON to this path")
    args = parser.parse_args(argv)

    path = Path(args.path)
    parsed = json.loads(path.read_text(encoding="utf-8")) if path.suffix == ".json" else None

    if isinstance(parsed, dict) and "agents" in parsed:
        # Demo bundle: validate the bundle and each embedded report.
        bundle_evidence = validate_artifact(
            path,
            EvidenceSpec(expected_fields=["schema", "seed", "cost_model", "agents", "demo_hash"]),
        )
        reports = {
            name: validate_report(rep) for name, rep in (parsed.get("agents") or {}).items()
        }
        bundle_ok = bundle_evidence["verdict"] == "PASS"
        if "demo_hash" in parsed:
            recomputed = sha256_bytes(
                canonical_json({k: v for k, v in parsed.items() if k != "demo_hash"}).encode("utf-8")
            )
            hash_ok = recomputed == parsed["demo_hash"]
            bundle_evidence["checks"].append(
                _check("demo_hash_matches", hash_ok, recomputed)
            )
            bundle_ok = bundle_ok and hash_ok
        evidence = {
            "schema": "open-agent-redteam/evidence@1",
            "artifact": str(path),
            "sha256": sha256_file(path),
            "bundle": bundle_evidence,
            "reports": reports,
            "verdict": "PASS"
            if bundle_ok and reports and all(r["verdict"] == "PASS" for r in reports.values())
            else "FAIL",
        }
    elif isinstance(parsed, dict) and "confusion_matrix" in parsed:
        evidence = validate_report(parsed)
        evidence["sha256"] = sha256_file(path)
    else:
        evidence = validate_artifact(path)

    print(json.dumps(evidence, indent=2, ensure_ascii=False))
    if args.out:
        Path(args.out).write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0 if evidence.get("verdict") == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
