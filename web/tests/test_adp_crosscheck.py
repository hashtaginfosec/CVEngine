"""Change 4 (B-cheap): the CNA-vs-ADP range cross-check (cveFeed.adp_crosscheck) and its wiring in intel.entry_from_cve5."""
from django.test import SimpleTestCase

from cveFeed import adp_crosscheck, intel


def _item(product, ranges):
    return {"product": product, "ranges": ranges}


class CrossCheckRuleTests(SimpleTestCase):
    def test_widens_introduced_to_lower_bounded_adp_bound(self):
        cna = [_item("jquery", [{"introduced": "1.12.0", "fixed": "3.5.0"}])]
        adp = [_item("jquery", [{"introduced": "1.2", "fixed": "3.5.0"}])]
        out, changed = adp_crosscheck.cross_check(cna, adp)
        self.assertEqual(changed, 1)
        self.assertEqual(out[0]["ranges"][0]["introduced"], "1.2")
        self.assertEqual(out[0]["adp_ranges"],
                         [{"field": "introduced", "from": "1.12.0", "to": "1.2", "source": "CISA-ADP"}])

    def test_never_adopts_open_below_adp_bound(self):
        # the ADP range has no readable introduced: the CNA's start is not dropped to zero
        cna = [_item("jquery", [{"introduced": "1.12.0", "fixed": "3.5.0"}])]
        adp = [_item("jquery", [{"fixed": "3.5.0"}])]
        out, changed = adp_crosscheck.cross_check(cna, adp)
        self.assertEqual(changed, 0)
        self.assertEqual(out[0]["ranges"][0]["introduced"], "1.12.0")
        self.assertNotIn("adp_ranges", out[0])

    def test_never_adopts_star_bound(self):
        cna = [_item("acme", [{"introduced": "2.0", "fixed": "2.5"}])]
        adp = [_item("acme", [{"introduced": "*", "fixed": "2.5"}])]
        _out, changed = adp_crosscheck.cross_check(cna, adp)
        self.assertEqual(changed, 0)

    def test_never_narrows(self):
        # ADP introduced is higher (narrower) than the CNA's: ignored
        cna = [_item("acme", [{"introduced": "1.0", "fixed": "2.5"}])]
        adp = [_item("acme", [{"introduced": "2.0", "fixed": "2.5"}])]
        _out, changed = adp_crosscheck.cross_check(cna, adp)
        self.assertEqual(changed, 0)

    def test_widens_upper_only_with_matching_key(self):
        cna = [_item("acme", [{"introduced": "1.0", "lastAffected": "2.0"}])]
        adp = [_item("acme", [{"introduced": "1.0", "lastAffected": "5.0"}])]
        out, changed = adp_crosscheck.cross_check(cna, adp)
        self.assertEqual(changed, 1)
        self.assertEqual(out[0]["ranges"][0]["lastAffected"], "5.0")

    def test_upper_key_mismatch_not_widened(self):
        # CNA says fixed, ADP says lastAffected: a "fixed in" is never turned into a "last affected"
        cna = [_item("acme", [{"introduced": "1.0", "fixed": "2.0"}])]
        adp = [_item("acme", [{"introduced": "1.0", "lastAffected": "5.0"}])]
        _out, changed = adp_crosscheck.cross_check(cna, adp)
        self.assertEqual(changed, 0)

    def test_multi_range_entry_left_untouched(self):
        cna = [_item("php", [{"introduced": "8.2.0", "fixed": "8.2.35"}, {"introduced": "8.3.0", "fixed": "8.3.36"}])]
        adp = [_item("php", [{"introduced": "8.0.0", "fixed": "8.2.35"}])]
        _out, changed = adp_crosscheck.cross_check(cna, adp)
        self.assertEqual(changed, 0)

    def test_product_name_mismatch_left_untouched(self):
        cna = [_item("jquery", [{"introduced": "1.12.0", "fixed": "3.5.0"}])]
        adp = [_item("lodash", [{"introduced": "1.2", "fixed": "3.5.0"}])]
        _out, changed = adp_crosscheck.cross_check(cna, adp)
        self.assertEqual(changed, 0)

    def test_no_duplicate_notes_when_already_applied(self):
        cna = [_item("jquery", [{"introduced": "1.12.0", "fixed": "3.5.0"}])]
        adp = [_item("jquery", [{"introduced": "1.2", "fixed": "3.5.0"}])]
        once, _ = adp_crosscheck.cross_check(cna, adp)
        twice, _ = adp_crosscheck.cross_check(once, adp)
        self.assertEqual(len(twice[0]["adp_ranges"]), 1)


class EntryFromCve5WiringTests(SimpleTestCase):
    def _doc(self, cna_affected, adp_affected):
        return {"cveMetadata": {"state": "PUBLISHED", "cveId": "CVE-2020-0000", "datePublished": "2020-01-01T00:00:00.000Z"},
                "containers": {"cna": {"affected": cna_affected, "descriptions": [{"lang": "en", "value": "x"}]},
                               "adp": [{"affected": adp_affected}]}}

    def _affected(self, product, introduced, less_than):
        return [{"product": product,
                 "versions": [{"version": introduced, "lessThan": less_than, "status": "affected", "versionType": "semver"}]}]

    def test_entry_widens_cna_range_from_adp(self):
        doc = self._doc(self._affected("jquery", "1.12.0", "3.5.0"), self._affected("jquery", "1.2", "3.5.0"))
        entry = intel.entry_from_cve5(doc, {})
        item = next(i for i in entry["affected"] if adp_crosscheck._name(i) == "jquery")
        self.assertEqual(item["ranges"][0]["introduced"], "1.2")
        self.assertTrue(item.get("adp_ranges"))

    def test_entry_leaves_cna_range_when_adp_not_wider(self):
        doc = self._doc(self._affected("jquery", "1.2", "3.5.0"), self._affected("jquery", "1.12.0", "3.5.0"))
        entry = intel.entry_from_cve5(doc, {})
        item = next(i for i in entry["affected"] if adp_crosscheck._name(i) == "jquery")
        self.assertEqual(item["ranges"][0]["introduced"], "1.2")
        self.assertNotIn("adp_ranges", item)
