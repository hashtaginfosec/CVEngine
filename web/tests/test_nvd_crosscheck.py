"""Change 4 (NVD phase): per-branch cross-check of stored CVE ranges against NVD CPE data (cveFeed.nvd_crosscheck)."""
from unittest import mock

from django.test import SimpleTestCase, TestCase

from cveFeed import nvd_crosscheck


def _cpe_match(criteria, start=None, end_excl=None, end_incl=None, vulnerable=True):
    m = {"criteria": criteria, "vulnerable": vulnerable}
    if start:
        m["versionStartIncluding"] = start
    if end_excl:
        m["versionEndExcluding"] = end_excl
    if end_incl:
        m["versionEndIncluding"] = end_incl
    return m


def _nvd_doc(matches):
    return {"vulnerabilities": [{"cve": {"configurations": [{"nodes": [{"cpeMatch": matches}]}]}}]}


class NvdParseTests(SimpleTestCase):
    def test_parses_application_bounded_ranges_by_product(self):
        doc = _nvd_doc([
            _cpe_match("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", start="8.2.0", end_excl="8.2.20"),
            _cpe_match("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", start="8.3.0", end_excl="8.3.8"),
            _cpe_match("cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"),            # OS: dropped
            _cpe_match("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", vulnerable=False),     # not vulnerable: dropped
            _cpe_match("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"),                        # all-versions, no bound: dropped
        ])
        out = nvd_crosscheck.affected_from_nvd(doc)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["product"], "php")
        self.assertEqual(out[0]["ranges"], [{"introduced": "8.2.0", "fixed": "8.2.20"}, {"introduced": "8.3.0", "fixed": "8.3.8"}])

    def test_end_including_maps_to_last_affected(self):
        doc = _nvd_doc([_cpe_match("cpe:2.3:a:acme:acme:*:*:*:*:*:*:*:*", start="1.0", end_incl="1.9")])
        self.assertEqual(nvd_crosscheck.affected_from_nvd(doc)[0]["ranges"], [{"introduced": "1.0", "lastAffected": "1.9"}])


class NvdCrossCheckTests(SimpleTestCase):
    def test_widens_branch_introduced_and_adds_omitted_branch(self):
        cna = [{"product": "php", "ranges": [{"introduced": "8.2.5", "fixed": "8.2.20"}, {"introduced": "8.3.0", "fixed": "8.3.8"}]}]
        nvd = [{"product": "php", "ranges": [{"introduced": "8.1.0", "fixed": "8.1.29"},
                                             {"introduced": "8.2.0", "fixed": "8.2.20"},
                                             {"introduced": "8.3.0", "fixed": "8.3.8"}]}]
        out, changed = nvd_crosscheck.cross_check(cna, nvd)
        self.assertEqual(changed, 1)
        ranges = out[0]["ranges"]
        self.assertIn({"introduced": "8.2.0", "fixed": "8.2.20"}, ranges)   # 8.2 branch widened down
        self.assertIn({"introduced": "8.1.0", "fixed": "8.1.29"}, ranges)   # 8.1 branch added
        fields = {(n["field"], n["line"]) for n in out[0]["nvd_ranges"]}
        self.assertIn(("introduced", "8.2"), fields)
        self.assertIn(("branch", "8.1"), fields)

    def test_widens_upper_on_branch(self):
        cna = [{"product": "acme", "ranges": [{"introduced": "2.0.0", "fixed": "2.0.5"}]}]
        nvd = [{"product": "acme", "ranges": [{"introduced": "2.0.1", "fixed": "2.0.9"}]}]
        out, changed = nvd_crosscheck.cross_check(cna, nvd)
        self.assertEqual(changed, 1)
        self.assertEqual(out[0]["ranges"][0], {"introduced": "2.0.0", "fixed": "2.0.9"})  # introduced kept (NVD higher), fixed widened up

    def test_never_narrows(self):
        cna = [{"product": "acme", "ranges": [{"introduced": "2.0.0", "fixed": "2.0.9"}]}]
        nvd = [{"product": "acme", "ranges": [{"introduced": "2.0.3", "fixed": "2.0.5"}]}]
        _out, changed = nvd_crosscheck.cross_check(cna, nvd)
        self.assertEqual(changed, 0)

    def test_upper_key_mismatch_not_widened(self):
        cna = [{"product": "acme", "ranges": [{"introduced": "2.0.0", "fixed": "2.0.5"}]}]
        nvd = [{"product": "acme", "ranges": [{"introduced": "2.0.0", "lastAffected": "2.9"}]}]
        _out, changed = nvd_crosscheck.cross_check(cna, nvd)
        self.assertEqual(changed, 0)

    def test_omitted_branch_added_only_when_fully_bounded(self):
        cna = [{"product": "acme", "ranges": [{"introduced": "2.0.0", "fixed": "2.0.5"}]}]
        nvd = [{"product": "acme", "ranges": [{"introduced": "1.0.0"}]}]  # no upper bound: not added
        _out, changed = nvd_crosscheck.cross_check(cna, nvd)
        self.assertEqual(changed, 0)

    def test_product_mismatch_untouched(self):
        cna = [{"product": "php", "ranges": [{"introduced": "8.2.5", "fixed": "8.2.20"}]}]
        nvd = [{"product": "lodash", "ranges": [{"introduced": "8.2.0", "fixed": "8.2.20"}]}]
        _out, changed = nvd_crosscheck.cross_check(cna, nvd)
        self.assertEqual(changed, 0)


class NvdReapplyTests(SimpleTestCase):
    def _widened(self):
        cna = [{"product": "php", "ranges": [{"introduced": "8.2.5", "fixed": "8.2.20"}]}]
        nvd = [{"product": "php", "ranges": [{"introduced": "8.1.0", "fixed": "8.1.29"}, {"introduced": "8.2.0", "fixed": "8.2.20"}]}]
        out, _ = nvd_crosscheck.cross_check(cna, nvd)
        return out

    def test_restores_widening_when_feed_bound_unmoved(self):
        old = self._widened()
        fresh = [{"product": "php", "ranges": [{"introduced": "8.2.5", "fixed": "8.2.20"}]}]  # re-ingested, same bound
        out = nvd_crosscheck.reapply(old, fresh)
        intros = {r["introduced"] for r in out[0]["ranges"]}
        self.assertEqual(intros, {"8.2.0", "8.1.0"})  # 8.2 re-widened down, 8.1 branch re-added
        self.assertTrue(out[0]["nvd_ranges"])

    def test_widening_lapses_when_feed_moved_the_bound(self):
        old = self._widened()
        fresh = [{"product": "php", "ranges": [{"introduced": "8.2.7", "fixed": "8.2.20"}]}]  # feed moved introduced
        out = nvd_crosscheck.reapply(old, fresh)
        intros = {r["introduced"] for r in out[0]["ranges"]}
        self.assertIn("8.2.7", intros)   # introduced note lapsed: feed's new bound stands
        self.assertIn("8.1.0", intros)   # the omitted branch is still re-added
        self.assertNotIn("8.2.0", intros)

    def test_noop_without_notes(self):
        fresh = [{"product": "php", "ranges": [{"introduced": "8.2.5", "fixed": "8.2.20"}]}]
        self.assertEqual(nvd_crosscheck.reapply([{"product": "php", "ranges": []}], fresh), fresh)


class NvdTaskTests(TestCase):
    def test_task_runs_matched_cves_and_shapes_result(self):
        from cveFeed import tasks
        from cveFeed.models import CVEEntry, CVEMatch
        cve = CVEEntry.objects.create(cve_id="CVE-2024-4577", title="t", affected=[])
        CVEMatch.objects.create(cve_entry=cve)
        with mock.patch.object(nvd_crosscheck, "backfill",
                               return_value={"cves": {"CVE-2024-4577": 1}, "hosts": {"p": 2}, "failed": []}) as bf:
            result = tasks.crosscheck_nvd()
        bf.assert_called_once()
        self.assertEqual(bf.call_args.args[0], ["CVE-2024-4577"])
        self.assertTrue(bf.call_args.kwargs["apply"])
        self.assertEqual(result, {"widened": 1, "hosts": 2, "failed": 0})


class NvdBackfillTests(TestCase):
    def test_backfill_reports_and_apply_writes(self):
        from cveFeed.models import CVEEntry
        cve = CVEEntry.objects.create(
            cve_id="CVE-2024-4577", title="t",
            affected=[{"product": "php", "ranges": [{"introduced": "8.2.5", "fixed": "8.2.20"}]}])
        doc = _nvd_doc([
            _cpe_match("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", start="8.2.0", end_excl="8.2.20"),
            _cpe_match("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", start="8.1.0", end_excl="8.1.29"),
        ])
        result = nvd_crosscheck.backfill(["CVE-2024-4577"], apply=False, get=lambda url, headers: doc)
        self.assertEqual(result["cves"], {"CVE-2024-4577": 1})
        cve.refresh_from_db()
        self.assertEqual(cve.affected[0]["ranges"], [{"introduced": "8.2.5", "fixed": "8.2.20"}])  # dry run wrote nothing

        nvd_crosscheck.backfill(["CVE-2024-4577"], apply=True, get=lambda url, headers: doc)
        cve.refresh_from_db()
        intros = {r["introduced"] for r in cve.affected[0]["ranges"]}
        self.assertEqual(intros, {"8.2.0", "8.1.0"})  # 8.2 widened down, 8.1 added
        self.assertTrue(cve.needs_recorrelation)
        self.assertTrue(cve.affected[0]["nvd_ranges"])
