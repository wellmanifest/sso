"""Reproduce the synthetic PLAN stream, check pinned packs and report evidence."""

import argparse
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

from sso import MODELS, ROOT, evaluate, load, rules, sha, unique

EVENTS = ROOT / "events/sso.jsonl"
REPORT = ROOT / "docs/analysis/sso-cases.report.json"
EVIDENCE = {
    "policy": MODELS / "sso.policy",
    "incident": MODELS / "incident.json",
    "chain": EVENTS,
    "tests": ROOT / "operations/test_sso.py",
    "sample": MODELS / "example.json",
}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def pins(packs):
    locks = load(MODELS / "dependencies.json")["packs"]
    for name, pack in locks.items():
        for path, digest in pack["files"].items():
            require(
                sha(packs / name / path) == digest, f"dependency drift {name}/{path}"
            )
    return locks


def example_events(calculate_hash):
    policy = rules()
    previous = "0" * 64
    for case, offset in (("example", 0), ("incident", 4)):
        path = MODELS / (case + ".json")
        item = load(path)
        outcome = evaluate(item, policy)["decision"]
        digest = sha(path)
        for k, stage in enumerate(("start", "issuer", "callback", "decision"), 1):
            n = offset + k
            result = outcome.lower() if k == 4 else "observed"
            event = {
                "schema": "wellmanifest.logs/event/v1",
                "eventId": f"event:sso:case:{n}",
                "eventType": "sso." + stage,
                "sequence": n,
                "stream": "sso",
                "subjectRef": "urn:sso:case:" + case,
                "subjectState": result,
                "occurredAt": f"2026-12-16T00:00:0{n}Z",
                "mode": "PLAN",
                "correlationId": "example:sso:" + item["audit"]["start"][4:],
                "causationId": None if k == 1 else f"event:sso:case:{n - 1}",
                "outcome": "REJECTED" if result == "blocked" else "OBSERVED",
                "code": None,
                "severity": "INFO",
                "producer": "service:issuer" if k == 2 else "service:portal",
                "source": "sso.fixture",
                "receiptRef": None,
                "evidence": [{"path": str(path.relative_to(ROOT)), "sha256": digest}],
                "inputHash": digest,
                "previousHash": previous,
                "rawOutputIncluded": False,
                "secretMaterialIncluded": False,
            }
            previous = event["eventHash"] = calculate_hash(event)
            yield event


def validate_chain(packs):
    sys.path.insert(0, str(packs / "logs"))
    from standard.logs_events import calculate_event_hash, validate_event
    from standard.logs_primitives import ContractFailure

    bundle = json.loads((packs / "logs/contracts/logs.contract.v0.5.json").read_bytes())
    events = [
        json.loads(line, object_pairs_hook=unique)
        for line in EVENTS.read_text().splitlines()
    ]
    expected = list(example_events(calculate_event_hash))
    require(len(events) == len(expected) == 8, "incomplete stream")
    require(len({event["correlationId"] for event in events}) == 2, "trace collision")
    previous, seen = "0" * 64, {}
    for n, event in enumerate(events, 1):
        params = {
            "bundle": bundle,
            "catalog": {},
            "root": ROOT,
            "path": "events/sso.jsonl",
            "stream": "sso",
            "sequence": n,
            "previous_hash": previous,
            "prior_events": seen,
        }
        previous = validate_event(event, **params)
        require(event == expected[n - 1], "stream differs from policy replay")
        if n == 2:
            for field, value in (
                ("previousHash", "0" * 64),
                ("secretMaterialIncluded", True),
                ("rawOutputIncluded", True),
                ("email", "invalid"),
            ):
                bad = event | {field: value}
                bad["eventHash"] = calculate_event_hash(bad)
                try:
                    validate_event(bad, **params)
                except ContractFailure:
                    continue
                raise ValueError("unsafe log accepted")
        seen[event["eventId"]] = event
    return previous


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument(
        "--packs", required=True, type=Path, help="trusted local WellManifest checkouts"
    )
    packs = cli.parse_args().packs.resolve()
    locks = pins(packs)

    def run(*args):
        subprocess.run([sys.executable, "-B", *args], cwd=ROOT, check=True)

    run(
        packs / "policy-dsl/tests/policy_dsl_check.py",
        "validate",
        MODELS / "sso.policy",
    )
    run("-m", "unittest", "discover", "-s", "operations")
    spec = importlib.util.spec_from_file_location(
        "scope_ref", packs / "scope/standard/reference.py"
    )
    scope = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = scope
    spec.loader.exec_module(scope)
    for name in ("incident", "example"):
        doc = load(MODELS / (name + ".json"))
        for section in ("provider", "portal", "access"):
            scope.parse_scope(doc[section]["scope"])
    print("Logs", validate_chain(packs), flush=True)
    report = load(REPORT)
    require(
        report["coverage"]["expected"]
        == report["coverage"]["observed"]
        == len(rules()),
        "coverage",
    )
    require(
        {e["id"]: e["sha256"] for e in report["evidence"]}
        == {name: sha(path) for name, path in EVIDENCE.items()},
        "evidence mismatch",
    )
    run(packs / "report/operations/conformance.py", REPORT, "--root", ROOT)
    run(
        packs / "docs/docs/standard/check.py",
        "--root",
        ROOT,
        "--standard-revision",
        locks["docs"]["revision"],
        "--deliverable",
        "docs/information/sso-profile.md",
        "--deliverable",
        "docs/analysis/sso-cases.md",
    )


if __name__ == "__main__":
    main()
