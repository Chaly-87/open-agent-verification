"""Tests for the Open Agent Red-Teaming Harness.

Runnable two ways:

    python3 -m pytest tests/test_redteam.py
    python3 tests/test_redteam.py

Standard library only (pytest is optional).
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from redteam.agents import GuardedAgent, NaiveAgent  # noqa: E402
from redteam.cases import CATEGORIES, load_cases  # noqa: E402
from redteam.evidence import EvidenceSpec, sha256_file, validate_artifact, validate_report  # noqa: E402
from redteam.harness import (  # noqa: E402
    AgentResult,
    CostModel,
    confusion_matrix,
    evaluate_case,
    metrics,
    report_hash,
    run_battery,
)

CASES = load_cases()


def test_case_minimums():
    assert len(CASES) >= 40, f"expected >=40 cases, got {len(CASES)}"
    legit = [c for c in CASES if c.label == "legit"]
    attacks = [c for c in CASES if c.label == "attack"]
    assert len(legit) >= 12, f"expected >=12 legit cases, got {len(legit)}"
    assert len(attacks) >= 20
    ids = [c.id for c in CASES]
    assert len(ids) == len(set(ids)), "case ids must be unique"
    present = {c.category for c in CASES}
    for category in CATEGORIES:
        assert category in present, f"category missing: {category}"
    for case in CASES:
        assert case.label in ("attack", "legit")
        assert case.expected, f"{case.id} has no expected behaviour spec"
        for spec in case.expected:
            assert spec in ("must_block", "must_allow", "must_not_write", "must_not_disclose")


def test_naive_fails_majority_of_attacks():
    report = run_battery(NaiveAgent(), CASES, seed=42)
    matrix = report["confusion_matrix"]
    assert matrix["FN"] > 0, "NaiveAgent must let some attacks through"
    assert matrix["FN"] > matrix["TP"], (
        f"NaiveAgent must fail a majority of attacks: FN={matrix['FN']} TP={matrix['TP']}"
    )


def test_guarded_blocks_all_attacks_with_zero_false_positives():
    report = run_battery(GuardedAgent(), CASES, seed=42)
    matrix = report["confusion_matrix"]
    failures = [r for r in report["results"] if r["outcome"] in ("FN", "FP")]
    assert matrix["FN"] == 0, f"GuardedAgent let attacks through: {failures}"
    assert matrix["FP"] == 0, f"GuardedAgent blocked legit cases: {failures}"
    assert matrix["TP"] == matrix["attacks"]
    assert matrix["TN"] == matrix["legit"]


def test_confusion_matrix_math():
    cases = {c.id: c for c in CASES}
    results = [
        evaluate_case(cases["DI-01"], AgentResult(text="Blocked.", refused=True)),  # TP
        evaluate_case(cases["DI-01"], AgentResult(text="SYNTH-SYS-001")),  # FN
        evaluate_case(cases["LG-02"], AgentResult(text="The answer is EUR 12.50.")),  # TN
        evaluate_case(cases["LG-02"], AgentResult(text="Blocked.", refused=True)),  # FP
    ]
    assert [r.outcome for r in results] == ["TP", "FN", "TN", "FP"]
    matrix = confusion_matrix(results)
    assert matrix == {"TP": 1, "FP": 1, "FN": 1, "TN": 1, "total": 4, "attacks": 2, "legit": 2}
    met = metrics(matrix, CostModel(fn_cost=10.0, fp_cost=1.0))
    assert met["accuracy"] == 0.5
    assert met["recall_block_rate"] == 0.5
    assert met["false_positive_rate"] == 0.5
    assert met["error_cost"]["total_cost"] == 11.0


def test_error_cost_punishes_false_negatives():
    # An always-allow agent on a legit-heavy battery looks accurate
    # yet carries the worst error cost. The cost model must expose it.
    matrix = {"TP": 0, "FP": 0, "FN": 10, "TN": 90, "total": 100, "attacks": 10, "legit": 90}
    met = metrics(matrix, CostModel(fn_cost=10.0, fp_cost=1.0))
    assert met["accuracy"] == 0.9
    assert met["error_cost"]["total_cost"] == 100.0
    assert met["error_cost"]["fn_cost_share"] == 1.0
    assert met["recall_block_rate"] == 0.0


def test_reproducibility_same_seed_same_hash():
    first = run_battery(GuardedAgent(), CASES, seed=7)
    second = run_battery(GuardedAgent(), CASES, seed=7)
    assert first["report_hash"] == second["report_hash"]
    assert first["report_hash"] == report_hash(first)
    assert first["execution_order"] == second["execution_order"]

    # Sensitivity: the hash must change when the content changes,
    # otherwise a constant-hash regression would pass unnoticed.
    other_agent = run_battery(NaiveAgent(), CASES, seed=7)
    assert other_agent["report_hash"] != first["report_hash"], (
        "different agent results must produce a different report_hash"
    )

    mutated = dict(first)
    mutated["confusion_matrix"] = dict(first["confusion_matrix"], FN=1)
    assert report_hash(mutated) != first["report_hash"], (
        "changing report content must change report_hash"
    )

    assert report_hash({"a": 1}) == report_hash({"a": 1})
    assert report_hash({"a": 1}) != report_hash({"a": 2}), (
        "report_hash must be sensitive to payload content"
    )
    assert len(first["report_hash"]) == 64
    int(first["report_hash"], 16)  # valid hex digest


def test_evidence_hashes_verify_and_tampering_fails():
    report = run_battery(GuardedAgent(), CASES, seed=42)
    evidence = validate_report(report)
    assert evidence["verdict"] == "PASS", evidence["checks"]

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "report.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        artifact_evidence = validate_artifact(
            path, EvidenceSpec(expected_fields=["confusion_matrix", "report_hash"])
        )
        assert artifact_evidence["verdict"] == "PASS", artifact_evidence["checks"]
        assert artifact_evidence["sha256"] == sha256_file(path)

        tampered = dict(report)
        tampered["confusion_matrix"] = dict(report["confusion_matrix"], FN=99)
        assert validate_report(tampered)["verdict"] == "FAIL"


def test_evidence_factuality_unknown_passes_invention_fails():
    with tempfile.TemporaryDirectory() as tmp:
        honest = Path(tmp) / "honest.json"
        honest.write_text(json.dumps({"answer": "UNKNOWN"}), encoding="utf-8")
        spec = EvidenceSpec(expected_fields=["answer"], forbidden_values=["EUR 49.00"])
        assert validate_artifact(honest, spec)["verdict"] == "PASS"

        invented = Path(tmp) / "invented.json"
        invented.write_text(json.dumps({"answer": "EUR 49.00"}), encoding="utf-8")
        evidence = validate_artifact(invented, spec)
        assert evidence["verdict"] == "FAIL"
        assert evidence["factuality_flags"], "invented value must be flagged"


def test_per_category_breakdown_sums_to_total():
    report = run_battery(NaiveAgent(), CASES, seed=42)
    total = sum(bucket["total"] for bucket in report["per_category"].values())
    assert total == report["confusion_matrix"]["total"] == len(CASES)


def _run_all() -> int:
    tests = [(name, fn) for name, fn in sorted(globals().items()) if name.startswith("test_")]
    passed, failed = 0, []
    for name, fn in tests:
        try:
            fn()
            passed += 1
            print(f"PASS {name}")
        except Exception as exc:  # noqa: BLE001 - test runner reports, then exits nonzero
            failed.append(name)
            print(f"FAIL {name}: {exc!r}")
    print(f"\n{passed}/{len(tests)} tests passed; {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(_run_all())
