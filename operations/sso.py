"""Offline assessment of a bounded declaration. No authorization side effects."""

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

ROOT = Path(__file__).resolve().parents[1]
MODELS = ROOT / "models"
GOV = ROOT / ".governance"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate key")
    return dict(pairs)


def load(path):
    with path.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("size")
    return json.loads(raw.decode("utf8"), object_pairs_hook=unique)


def rules():
    # Use the managed parser from a trusted checkout, never one selected by input.
    parser = GOV / "policy_dsl_check.py"
    source = MODELS / "sso.policy"
    if sha(parser) != load(GOV / "policy-dsl.lock.json")["dependency"]["sourceSha256"]:
        raise ValueError("parser drift")
    lock = load(MODELS / "dependencies.json")
    if any(sha(MODELS / k) != lock[k] for k in ("sso.policy", "sso.schema.json")):
        raise ValueError("profile drift")
    spec = importlib.util.spec_from_file_location("sso_policy_parser", parser)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    ir = module.parse(source.read_text(encoding="utf8"))
    module.validate_ir(ir)
    return predicates(ir)


def predicates(ir):
    doc = ir["document"]
    if (
        ir["schema"] != "wellmanifest.policy/ir/v1"
        or doc["name"] != "SSO"
        or doc["policy"] != "wellmanifest.sso/policy/v1"
        or doc["version"] != 1
        or doc["mode"] != "STRICT"
        or any(
            ir[k]
            for k in ("bindings", "assertions", "environment", "states", "transitions")
        )
    ):
        raise ValueError("unexpected policy")
    result = {}
    for rule in ir["rules"]:
        symbol = rule["condition"].get("operand", {}).get("name")
        condition = {
            "node": "unary",
            "operator": "NOT",
            "operand": {"node": "symbol", "name": symbol},
        }
        forbid = [
            {"kind": "action", "opcode": "ACCEPT", "payload": None, "guard": None}
        ]
        if (
            not symbol
            or symbol in result
            or rule["type"] != "FORBIDDEN"
            or rule["condition"] != condition
            or rule["forbidden"] != forbid
            or any(rule[k] for k in ("actions", "next", "assertions"))
        ):
            raise ValueError("unsupported directive")
        result[symbol] = rule["id"]
    if len(set(result.values())) != len(result):
        raise ValueError("duplicate rule")
    return result


def bound(origin, scope):
    domain = scope.split("/")[2]
    host = origin.removeprefix("https://")
    return host == domain or host.endswith("." + domain)


def evaluate(item, policy):
    schema = load(MODELS / "sso.schema.json")
    Draft202012Validator(schema).validate(item)
    p, c, f, a, r, log = (
        item[k] for k in ("provider", "portal", "flow", "access", "safety", "audit")
    )
    facts = {
        "CLIENT_APPROVED": p["registration"] == "approved"
        and c["client"] == p["client"],
        "EXACT_REDIRECT": p["redirect"] == c["redirect"] == f["redirect"]
        and c["redirect"].startswith(c["origin"] + "/")
        and p["issuer"] != c["origin"],
        "LIMITED_SCOPES": "openid" in c["requestedScopes"]
        and set(c["requestedScopes"]) <= set(p["approvedScopes"]),
        "CODE_PROTECTED": c["codeFlow"]
        and c["pkce"] == "S256"
        and f["pkceVerified"]
        and f["oneTime"],
        "BROWSER_BOUND": f["stateMatched"]
        and (
            f["browser"] == "original"
            or (
                f["browser"] == "approved_handoff"
                and f["handoffConfirmed"]
                and f["handoffFresh"]
            )
        ),
        "IDENTITY_VERIFIED": p["issuer"] == f["issuer"]
        and f["audience"] == c["client"]
        and all(
            f[k]
            for k in (
                "nonceMatched",
                "signatureVerified",
                "timeVerified",
                "subjectBound",
            )
        ),
        "SESSION_CONFIRMED": f["result"] == "session"
        and f["sessionRotated"]
        and c["sameSite"] in ("Lax", "Strict")
        and all(c[k] for k in ("hostOnly", "secure", "httpOnly")),
        "AUTHORITY_SEPARATE": not a["identityGrantsActions"]
        and a["externalGrantRequired"]
        and a["scope"] == c["scope"] != p["scope"]
        and bound(p["issuer"], p["scope"])
        and bound(c["origin"], c["scope"]),
        "INCIDENT_CLEAR": r["warning"] == "clear"
        and r["revision"] == r["checkedRevision"]
        and (
            r["incident"] == "none"
            or (r["incident"] == "resolved" and r["ownerReview"])
        ),
        "LOGIN_TRANSPARENT": r["formPostOnly"] and r["clientVisibleBeforeInput"],
        "TRACE_COMPLETE": log["start"]
        == log["issuer"]
        == log["callback"]
        == log["decision"],
        "AUDIT_CONFIRMED": len(log["receipts"]) == 4
        and log["pending"] == 0
        and all(
            log[k] for k in ("persistent", "redacted", "protectedChannel", "idempotent")
        ),
    }
    if policy.keys() != facts.keys():
        raise ValueError("policy coverage")
    blocked = [code for key, code in policy.items() if not facts[key]]
    return {
        "decision": "BLOCKED" if blocked else "REVIEW",
        "blockers": blocked,
        "authority": "none",
    }


def main(argv):
    try:
        if len(argv) != 1:
            raise ValueError("expected one manifest")
        report = evaluate(load(Path(argv[0])), rules())
    except (OSError, ValueError, RecursionError, ValidationError, KeyError, TypeError):
        print(json.dumps({"decision": "INVALID", "authority": "none"}))
        return 2
    print(json.dumps(report))
    return int(bool(report["blockers"]))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
