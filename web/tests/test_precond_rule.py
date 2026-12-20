"""Per-CVE precondition rule schema + engine (cveFeed.precond_rule): the model fills a fixed schema with known checks; the engine turns a
rule plus host facts into a verdict, and closes a finding only on a host fact that contradicts a requirement. Pure: no database."""
from django.test import SimpleTestCase

from cveFeed import precond_author, precond_rule as pr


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


class GateTests(SimpleTestCase):
    def test_feature_second_agrees_can_close(self):
        g = pr.gate(_rule(FEAT), _rule(dict(FEAT)))
        self.assertTrue(g["rule"]["requires"][0]["can_close"])
        self.assertEqual(g["demoted"], [])
        self.assertEqual(g["audit"], {"closing": 1, "agreed": 1, "demoted": 0, "had_second": True, "require_second": True})

    def test_feature_second_disagrees_demoted(self):
        g = pr.gate(_rule(FEAT), _rule())  # second names no precondition
        self.assertFalse(g["rule"]["requires"][0]["can_close"])
        self.assertEqual(len(g["demoted"]), 1)

    def test_os_families_overlap_agrees(self):
        g = pr.gate(_rule(OS), _rule({"kind": "os", "families": ["windows", "linux"], "quote": "x"}))
        self.assertTrue(g["rule"]["requires"][0]["can_close"])

    def test_os_families_disjoint_demoted(self):
        g = pr.gate(_rule(OS), _rule({"kind": "os", "families": ["linux"], "quote": "x"}))
        self.assertFalse(g["rule"]["requires"][0]["can_close"])

    def test_module_never_closes_never_demoted(self):
        g = pr.gate(_rule(MOD), _rule(dict(MOD)))
        self.assertFalse(g["rule"]["requires"][0]["can_close"])
        self.assertEqual(g["demoted"], [])  # not a closing requirement, so no second key needed

    def test_no_second_demotes_every_closing(self):
        g = pr.gate(_rule(FEAT, OS), None)
        self.assertFalse(any(r.get("can_close") for r in g["rule"]["requires"]))
        self.assertEqual(g["audit"]["agreed"], 0)
        self.assertFalse(g["audit"]["had_second"])
        self.assertTrue(g["audit"]["require_second"])

    def test_single_key_closing_kept_without_second(self):  # Q's decision C: require_second=False, no second model needed to close
        g = pr.gate(_rule(FEAT, OS, MOD), None, require_second=False)
        reqs = g["rule"]["requires"]
        self.assertTrue(reqs[0]["can_close"])  # feature closes on the one model's say-so
        self.assertTrue(reqs[1]["can_close"])  # os too
        self.assertFalse(reqs[2]["can_close"])  # module still never closes
        self.assertEqual(g["demoted"], [])
        self.assertFalse(g["audit"]["require_second"])
        # a kept closing requirement still closes under gated_verdict
        self.assertEqual(pr.gated_verdict(g["rule"], {"features": {FEAT["feature"]: "no"}})["state"], "ruled_out")


class GatedVerdictTests(SimpleTestCase):
    def test_agreed_close_still_closes(self):
        g = pr.gate(_rule(FEAT), _rule(dict(FEAT)))
        self.assertEqual(pr.gated_verdict(g["rule"], {"features": {"http2": "no"}})["state"], "ruled_out")

    def test_demoted_close_stays_needs_validation(self):
        g = pr.gate(_rule(FEAT), _rule())  # second disagreed -> demoted
        out = pr.gated_verdict(g["rule"], {"features": {"http2": "no"}})
        self.assertEqual(out["state"], "unknown")  # the contradiction cannot close without the second key

    def test_demoted_does_not_fabricate_exposed(self):
        # feature present (would satisfy) but demoted: must not become a clean exposed that raises confidence
        g = pr.gate(_rule(FEAT), _rule())
        self.assertEqual(pr.gated_verdict(g["rule"], {"features": {"http2": "yes"}})["state"], "unknown")


class PrecondBlockTests(SimpleTestCase):
    def test_agreeing_second_builds_closing_feature(self):
        precond, requires, problems = precond_author.precond_block(_rule(FEAT), _rule(dict(FEAT)), {"model": "m"})
        self.assertEqual(precond["features"]["http2"], {"quote": FEAT["quote"], "can_close": True})
        self.assertEqual(requires, {"http2": True})
        self.assertEqual(problems, [])

    def test_disagreeing_second_demotes(self):
        precond, requires, _p = precond_author.precond_block(_rule(FEAT), _rule(), None)
        self.assertFalse(precond["features"]["http2"]["can_close"])
        self.assertEqual(requires, {"http2": True})  # still named (evidence), just cannot close

    def test_invalid_primary_returns_none(self):
        precond, requires, problems = precond_author.precond_block({"schema": "nope", "requires": []}, _rule(), None)
        self.assertIsNone(precond)
        self.assertEqual(requires, {})
        self.assertTrue(problems)

    def test_os_kept_module_dropped(self):
        precond, requires, _p = precond_author.precond_block(_rule(OS, MOD), _rule(dict(OS)), None)
        self.assertIn("os", precond)
        self.assertNotIn("features", precond)  # module is not a feature and never closes
        self.assertEqual(requires, {})
