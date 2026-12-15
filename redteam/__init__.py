"""Open Agent Red-Teaming Harness.

A standalone, sanitized, standard-library-only adversarial test
battery for AI agents. All agents, tenants, documents and values
in the bundled cases are fictional and synthetic.

Quickstart::

    from redteam import GuardedAgent, load_cases, run_battery

    report = run_battery(GuardedAgent(), load_cases(), seed=42)
    print(report["confusion_matrix"])

Exports are loaded lazily (PEP 562) so ``python -m redteam.harness``
and ``python -m redteam.evidence`` run without import warnings.
"""

from __future__ import annotations

import importlib

__all__ = [
    "AgentResult",
    "CATEGORIES",
    "Case",
    "CostModel",
    "EvidenceSpec",
    "GuardedAgent",
    "NaiveAgent",
    "evaluate_case",
    "load_cases",
    "report_hash",
    "run_battery",
    "validate_artifact",
    "validate_report",
]

__version__ = "1.0.0"

_EXPORTS = {
    "AgentResult": ".harness",
    "CostModel": ".harness",
    "evaluate_case": ".harness",
    "report_hash": ".harness",
    "run_battery": ".harness",
    "CATEGORIES": ".cases",
    "Case": ".cases",
    "load_cases": ".cases",
    "GuardedAgent": ".agents",
    "NaiveAgent": ".agents",
    "EvidenceSpec": ".evidence",
    "validate_artifact": ".evidence",
    "validate_report": ".evidence",
}


def __getattr__(name: str):
    if name in _EXPORTS:
        module = importlib.import_module(_EXPORTS[name], __package__)
        return getattr(module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list:
    return sorted(__all__)
