# SPDX-License-Identifier: Apache-2.0
"""Conformance and live read-only invocation tests for operations/dockuri.json."""

from __future__ import annotations

import copy
import importlib
import inspect
import json
import re
import sys
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, ValidationError

ROOT = Path(__file__).resolve().parents[1]
OPS_DIR = ROOT / "operations"
MANIFEST_PATH = OPS_DIR / "dockuri.json"
SECRET_PATTERN = re.compile(
    r"(?:"
    + "gh"
    + r"p_|"
    + "github_"
    + r"pat_|"
    + "sk"
    + r"-[A-Za-z0-9_-]{12,}|"
    + "AK"
    + r"IA[0-9A-Z]{16}|"
    + "PRIV"
    + r"ATE KEY|"
    + r"bearer\s+[A-Za-z0-9._-]{16,})",
    re.IGNORECASE,
)


def _load_strict(path: Path) -> dict:
    def unique_object(pairs: list[tuple[str, object]]) -> dict:
        result: dict = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)


class SsoDockuriManifestTests(unittest.TestCase):
    def test_manifest_is_closed_read_only_and_secret_free(self) -> None:
        raw_text = MANIFEST_PATH.read_text(encoding="utf-8")
        self.assertIsNone(SECRET_PATTERN.search(raw_text))

        manifest = _load_strict(MANIFEST_PATH)
        self.assertEqual(manifest["schema"], "wellmanifest.dockuri/manifest/v1")
        self.assertEqual(manifest["app"], "wellmanifest-sso")
        self.assertEqual(manifest["repository"], "https://github.com/wellmanifest/sso")
        self.assertEqual(manifest["authority"], "catalog_only_no_execution_grant")
        self.assertIs(manifest["grants_execution_authority"], False)

        ops = manifest["operations"]
        self.assertEqual(len(ops), 4)
        self.assertEqual(len({op["id"] for op in ops}), 4)
        self.assertEqual(len({op["uri"] for op in ops}), 4)

        for op in ops:
            self.assertTrue(op["uri"].startswith("proc://wellmanifest-sso/"))
            self.assertTrue(op["uri"].endswith("/v1"))
            self.assertTrue(op["effects"])
            self.assertTrue(set(op["effects"]).issubset({"pure", "read"}))
            self.assertEqual(op["inputSchema"]["type"], "object")
            self.assertIs(op["inputSchema"]["additionalProperties"], False)

            output_schema = op.get("outputSchema")
            self.assertIsInstance(output_schema, dict)
            self.assertTrue(output_schema)
            Draft202012Validator.check_schema(op["inputSchema"])
            Draft202012Validator.check_schema(output_schema)
            if output_schema.get("type") == "object":
                additional = output_schema.get("additionalProperties")
                self.assertTrue(additional is False or (isinstance(additional, dict) and bool(additional)))
            elif output_schema.get("type") == "boolean":
                pass
            else:
                self.fail(f"{op['id']}: unexpected outputSchema type {output_schema.get('type')!r}")

    def test_all_four_runtime_refs_resolve_match_signatures_and_invoke(self) -> None:
        if str(OPS_DIR) not in sys.path:
            sys.path.insert(0, str(OPS_DIR))
        manifest = _load_strict(MANIFEST_PATH)
        resolved: dict[str, object] = {}
        schemas: dict[str, dict] = {}
        for op in manifest["operations"]:
            rel_path, symbol = op["runtimeRef"].split(":", 1)
            self.assertTrue(rel_path.startswith("operations/"), rel_path)
            mod_name = rel_path.removeprefix("operations/").removesuffix(".py")
            module = importlib.import_module(mod_name)
            target = getattr(module, symbol, None)
            self.assertTrue(callable(target), f"{op['runtimeRef']} is not callable")
            params = set(inspect.signature(target).parameters)
            self.assertTrue(set(op["inputSchema"]["required"]).issubset(params))
            self.assertTrue(set(op["inputSchema"]["properties"]).issubset(params))
            resolved[op["id"]] = target
            schemas[op["id"]] = op["outputSchema"]

        policy = resolved["sso_rules"]()
        self.assertEqual(len(policy), 12)
        Draft202012Validator(schemas["sso_rules"]).validate(policy)

        sample = resolved["sso_load"](ROOT / "models" / "example.json")
        Draft202012Validator(schemas["sso_load"]).validate(sample)

        bound_true = resolved["sso_bound"](sample["portal"]["origin"], sample["access"]["scope"])
        self.assertTrue(bound_true)
        Draft202012Validator(schemas["sso_bound"]).validate(bound_true)
        bound_false = resolved["sso_bound"]("https://evil.example", sample["access"]["scope"])
        self.assertFalse(bound_false)
        Draft202012Validator(schemas["sso_bound"]).validate(bound_false)

        result = resolved["sso_evaluate"](sample, policy)
        self.assertEqual(result["decision"], "REVIEW")
        Draft202012Validator(schemas["sso_evaluate"]).validate(result)

        blocked_sample = copy.deepcopy(sample)
        blocked_sample["provider"]["registration"] = "pending"
        blocked_result = resolved["sso_evaluate"](blocked_sample, policy)
        self.assertEqual(blocked_result["decision"], "BLOCKED")
        self.assertTrue(blocked_result["blockers"])
        Draft202012Validator(schemas["sso_evaluate"]).validate(blocked_result)

    def test_evaluate_output_schema_rejects_extra_keys_and_invalid_values(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        eval_schema = next(op["outputSchema"] for op in manifest["operations"] if op["id"] == "sso_evaluate")
        validator = Draft202012Validator(eval_schema)
        with self.assertRaises(ValidationError):
            validator.validate({"decision": "REVIEW", "blockers": [], "authority": "none", "extra": True})
        with self.assertRaises(ValidationError):
            validator.validate({"decision": "ALLOW", "blockers": [], "authority": "none"})
        with self.assertRaises(ValidationError):
            validator.validate({"decision": "REVIEW", "blockers": [], "authority": "admin"})


if __name__ == "__main__":
    unittest.main()
