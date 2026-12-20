"""Per-CVE precondition rule schema + engine (cveFeed.precond_rule): the model fills a fixed schema with known checks; the engine turns a
rule plus host facts into a verdict, and closes a finding only on a host fact that contradicts a requirement. Pure: no database."""
from django.test import SimpleTestCase

from cveFeed import precond_rule as pr


def _rule(*requires):
    return {"schema": pr.SCHEMA, "requires": list(requires)}


FEAT = {"kind": "feature", "feature": "http2", "quote": "via HTTP/2 requests"}
OS = {"kind": "os", "families": ["windows"], "quote": "on Windows"}
MOD = {"kind": "module", "names": ["mod_http2"], "quote": "in mod_http2"}


class ValidateTests(SimpleTestCase):
    def test_good_rule(self):
        ok, errors = pr.validate(_rule(FEAT, OS, MOD))
        self.assertTrue(ok, errors)

    def test_empty_requires_is_valid(self):
        self.assertTrue(pr.validate(_rule())[0])

    def test_wrong_schema(self):
        ok, errors = pr.validate({"schema": "nope", "requires": []})
        self.assertFalse(ok)

    def test_unknown_feature_rejected(self):
        ok, errors = pr.validate(_rule({"kind": "feature", "feature": "quantum_tunnel", "quote": "x"}))
        self.assertFalse(ok)
        self.assertTrue(any("not a known feature" in e for e in errors))

    def test_unknown_os_family_rejected(self):
        ok, _e = pr.validate(_rule({"kind": "os", "families": ["beos"], "quote": "x"}))
        self.assertFalse(ok)

    def test_closing_requirement_needs_quote(self):
        self.assertFalse(pr.validate(_rule({"kind": "feature", "feature": "http2", "quote": ""}))[0])
        self.assertFalse(pr.validate(_rule({"kind": "os", "families": ["windows"], "quote": "  "}))[0])

    def test_module_needs_names(self):
        self.assertFalse(pr.validate(_rule({"kind": "module", "names": [], "quote": "x"}))[0])

    def test_bad_kind(self):
        self.assertFalse(pr.validate(_rule({"kind": "banana", "quote": "x"}))[0])


class VerdictTests(SimpleTestCase):
    def test_no_requirements_is_exposed(self):
        self.assertEqual(pr.verdict(_rule(), {})["state"], "exposed")

    def test_feature_reading_rules_out(self):
        # http2's own rule lists 'no' as ruling the flaw out
        out = pr.verdict(_rule(FEAT), {"features": {"http2": "no"}})
        self.assertEqual(out["state"], "ruled_out")
        self.assertTrue(pr.closure_reason(_rule(FEAT), {"features": {"http2": "no"}}).startswith(pr.CLOSE))

    def test_feature_present_is_exposed(self):
        self.assertEqual(pr.verdict(_rule(FEAT), {"features": {"http2": "yes"}})["state"], "exposed")

    def test_feature_unknown_is_needs_validation(self):
        self.assertEqual(pr.verdict(_rule(FEAT), {"features": {}})["state"], "unknown")

    def test_confident_os_mismatch_rules_out(self):
        out = pr.verdict(_rule(OS), {"os": {"family": "linux", "confident": True}})
        self.assertEqual(out["state"], "ruled_out")

    def test_low_confidence_os_mismatch_is_unknown(self):
        out = pr.verdict(_rule(OS), {"os": {"family": "linux", "confident": False}})
        self.assertEqual(out["state"], "unknown")  # never close on an unconfident OS guess

    def test_os_match_is_exposed(self):
        self.assertEqual(pr.verdict(_rule(OS), {"os": {"family": "windows", "confident": True}})["state"], "exposed")

    def test_module_present_is_exposed(self):
        self.assertEqual(pr.verdict(_rule(MOD), {"modules": ["mod_http2"]})["state"], "exposed")

    def test_module_absent_is_unknown_never_closed(self):
        out = pr.verdict(_rule(MOD), {"modules": []})
        self.assertEqual(out["state"], "unknown")  # absence of a module is not proof it is absent
        self.assertEqual(pr.closure_reason(_rule(MOD), {"modules": []}), "")

    def test_mixed_one_contradiction_closes(self):
        facts = {"features": {"http2": "yes"}, "os": {"family": "linux", "confident": True}}
        self.assertEqual(pr.verdict(_rule(FEAT, OS), facts)["state"], "ruled_out")  # OS mismatch wins even with feature present

    def test_mixed_all_satisfied_is_exposed(self):
        facts = {"features": {"http2": "yes"}, "os": {"family": "windows", "confident": True}, "modules": ["mod_http2"]}
        self.assertEqual(pr.verdict(_rule(FEAT, OS, MOD), facts)["state"], "exposed")
