import io
import unittest
from contextlib import redirect_stdout
from copy import deepcopy
from unittest.mock import patch

import sso
from jsonschema.exceptions import ValidationError

# Mutate one fact at a time. Every named rule must reject at least once.
CASES = {
    "SSO-REG-001": [
        ("provider.registration", "pending"),
        ("provider.registration", "revoked"),
        ("provider.client", "unknown"),
    ],
    "SSO-REDIRECT-002": [
        ("portal.redirect", "https://user.example.org/sso/other"),
        ("flow.redirect", "https://other.example.org/callback"),
    ],
    "SSO-SCOPE-003": [
        ("portal.requestedScopes", ["email"]),
        ("portal.requestedScopes", ["openid", "profile"]),
    ],
    "SSO-CODE-004": [
        ("portal.pkce", "plain"),
        ("flow.oneTime", False),
        ("flow.pkceVerified", False),
    ],
    "SSO-BROWSER-005": [
        ("flow.stateMatched", False),
        ("flow.browser", "copied"),
        ("flow.browser", "approved_handoff"),
    ],
    "SSO-TOKEN-006": [
        ("flow.audience", "other"),
        ("flow.issuer", "https://other.example.org"),
        ("flow.nonceMatched", False),
        ("flow.signatureVerified", False),
        ("flow.timeVerified", False),
        ("flow.subjectBound", False),
    ],
    "SSO-SESSION-007": [
        ("flow.result", "code_only"),
        ("flow.result", "login_required"),
        ("portal.hostOnly", False),
        ("portal.httpOnly", False),
        ("portal.secure", False),
        ("portal.sameSite", "None"),
        ("flow.sessionRotated", False),
    ],
    "SSO-GRANT-008": [
        ("access.identityGrantsActions", True),
        ("access.externalGrantRequired", False),
        ("access.scope", "scope://example.org/demo/other"),
    ],
    "SSO-RISK-009": [
        ("safety.warning", "active"),
        ("safety.warning", "unknown"),
        ("safety.incident", "open"),
        ("safety.incident", "resolved"),
        ("safety.checkedRevision", "1" * 64),
    ],
    "SSO-UX-010": [
        ("safety.formPostOnly", False),
        ("safety.clientVisibleBeforeInput", False),
    ],
    "SSO-TRACE-011": [
        ("audit.callback", "sso_" + "a" * 32),
        ("audit.decision", "sso_" + "b" * 32),
    ],
    "SSO-AUDIT-012": [
        ("audit.pending", 1),
        ("audit.receipts", []),
        ("audit.redacted", False),
        ("audit.protectedChannel", False),
        ("audit.idempotent", False),
        ("audit.persistent", False),
    ],
}


class Profile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = sso.rules()
        cls.item = sso.load(sso.MODELS / "example.json")

    def test_denials(self):
        self.assertEqual(set(CASES), set(self.policy.values()))
        for code, changes in CASES.items():
            for path, replacement in changes:
                with self.subTest(path=path, code=code):
                    item = deepcopy(self.item)
                    group, key = path.split(".")
                    item[group][key] = replacement
                    self.assertEqual(
                        sso.evaluate(item, self.policy),
                        {
                            "decision": "BLOCKED",
                            "blockers": [code],
                            "authority": "none",
                        },
                    )

    def test_review_only(self):
        item = deepcopy(self.item)
        for handoff in (False, True):
            if handoff:
                item["flow"].update(
                    browser="approved_handoff", handoffConfirmed=True, handoffFresh=True
                )
                item["safety"].update(incident="resolved", ownerReview=True)
            self.assertEqual(
                sso.evaluate(item, self.policy),
                {"decision": "REVIEW", "blockers": [], "authority": "none"},
            )

    def test_closed(self):
        for path, value in [
            ("audit.email", "fake"),
            ("audit.pending", False),
            ("audit.receipts", ["urn:sso:receipt:" + "1" * 32] * 4),
            ("flow.stateMatched", 1),
            ("flow.issuer", "https://bad.example\n"),
            ("portal.redirect", "https://user.example.org/sso?code=fake"),
            ("provider.redirect", "https://*.example.org/sso"),
        ]:
            item = deepcopy(self.item)
            key, field = path.split(".")
            item[key][field] = value
            with self.subTest(path=path), self.assertRaises(ValidationError):
                sso.evaluate(item, self.policy)

    def test_cli_redaction(self):
        for data in (b'{"email":"sensitive"}', b'{"a":1,"a":2}', b"{" * 66000):
            with (
                patch.object(sso.Path, "open", return_value=io.BytesIO(data)),
                redirect_stdout(io.StringIO()) as out,
            ):
                self.assertEqual(sso.main(["invalid"]), 2)
                self.assertNotIn("sensitive", out.getvalue())

    def test_missing_policy(self):
        with self.assertRaises(ValueError):
            sso.evaluate(self.item, {})

    def test_fixture(self):
        bad = sso.load(sso.MODELS / "incident.json")
        self.assertEqual(
            sso.evaluate(bad, self.policy)["blockers"],
            [
                "SSO-CODE-004",
                "SSO-BROWSER-005",
                "SSO-SESSION-007",
                "SSO-RISK-009",
                "SSO-UX-010",
                "SSO-AUDIT-012",
            ],
        )
