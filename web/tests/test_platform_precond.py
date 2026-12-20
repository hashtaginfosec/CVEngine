"""Platform / OS preconditions (cveFeed.platform_precond): the operating systems an advisory restricts a flaw to, read from the structured
``affected`` fields convert_affected now keeps, and what the host's own OS says about a match: rule it out (only on a confident mismatch),
keep it exposed, or tag it needs-validation when the host OS is unknown. Pure: no database."""
from types import SimpleNamespace

from django.test import SimpleTestCase

from cveFeed import intel, platform_precond as pp


class OsFamilyTests(SimpleTestCase):
    def test_folds_known_systems(self):
        for text, fam in [("Windows", "windows"), ("windows_10", "windows"), ("Windows Server 2019", "windows"),
                          ("Debian 13", "linux"), ("Ubuntu 22.04", "linux"), ("Red Hat Enterprise Linux 9", "linux"),
                          ("macOS 14", "macos"), ("Mac OS X", "macos"), ("FreeBSD", "freebsd"), ("OpenBSD", "openbsd"),
                          ("iPadOS", "ios"), ("Android 14", "android"), ("Solaris 11", "solaris")]:
            self.assertEqual(pp.os_family(text), fam, text)

    def test_architecture_only_is_not_an_os(self):
        for text in ("x86", "x86_64", "amd64", "arm64", "64-bit", "32 bit", "all", "*", "-", ""):
            self.assertEqual(pp.os_family(text), "", text)

    def test_cpe_os_part_and_target(self):
        self.assertEqual(pp._cpe_os("cpe:2.3:o:microsoft:windows_10:*:*:*:*:*:*:*:*"), "windows")
        self.assertEqual(pp._cpe_os("cpe:/o:microsoft:windows_server_2019"), "windows")
        self.assertEqual(pp._cpe_os("cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"), "linux")
        # application CPE with a target_sw (index 8) pinning the OS
        self.assertEqual(pp._cpe_os("cpe:2.3:a:foo:bar:1.0:*:*:*:*:windows:*:*"), "windows")
        # an application CPE that pins no OS
        self.assertEqual(pp._cpe_os("cpe:2.3:a:openbsd:openssh:9.9:*:*:*:*:*:*:*"), "")


class RequiredOsTests(SimpleTestCase):
    def _cve(self, affected, title="", desc=""):
        return SimpleNamespace(affected=affected, title=title, original_description=desc, summary="")

    def test_platforms_field_restricts(self):
        cve = self._cve([{"vendor": "ms", "product": "Foo", "platforms": ["Windows"], "ranges": [{"introduced": "1", "fixed": "2"}]}])
        fams, mods, basis = pp.required_os(cve)
        self.assertEqual(fams, {"windows"})
        self.assertIn("Windows", basis)
        self.assertEqual(mods, [])

    def test_cpe_os_restricts(self):
        cve = self._cve([{"product": "Foo", "cpes": ["cpe:2.3:o:microsoft:windows:*:*:*:*:*:*:*:*"],
                          "ranges": [{"introduced": "1", "fixed": "2"}]}])
        fams, _mods, _basis = pp.required_os(cve)
        self.assertEqual(fams, {"windows"})

    def test_cross_platform_is_not_a_restriction_by_a_single_family(self):
        cve = self._cve([{"product": "Foo", "platforms": ["Windows", "Linux", "MacOS"], "ranges": [{"introduced": "1", "fixed": "2"}]}])
        fams, _m, _b = pp.required_os(cve)
        self.assertEqual(fams, {"windows", "linux", "macos"})  # assess keeps it: a host in any of them is exposed, outside all is ruled out

    def test_arch_only_platforms_restrict_nothing(self):
        cve = self._cve([{"product": "Foo", "platforms": ["x86", "64-bit"], "ranges": [{"introduced": "1", "fixed": "2"}]}])
        fams, mods, _b = pp.required_os(cve)
        self.assertEqual((fams, mods), (set(), []))

    def test_modules_without_os(self):
        cve = self._cve([{"product": "Foo", "modules": ["auth", "parser"], "ranges": [{"introduced": "1", "fixed": "2"}]}])
        fams, mods, _b = pp.required_os(cve)
        self.assertEqual(fams, set())
        self.assertEqual(mods, ["auth", "parser"])


class AssessTests(SimpleTestCase):
    def test_no_precondition(self):
        self.assertIsNone(pp.assess(set(), [], "linux", "Debian", True))

    def test_confident_mismatch_rules_out(self):
        item = pp.assess({"windows"}, [], "linux", "Debian 13", True)
        self.assertEqual(item["state"], "ruled_out")
        # ruled_out is the only state that may auto-close; its rationale names the required OS and the host's
        self.assertIn("windows", item["why"].lower())
        self.assertIn("debian", item["why"].lower())

    def test_match_is_exposed_not_proof(self):
        self.assertEqual(pp.assess({"windows"}, [], "windows", "Windows 10", True)["state"], "exposed")

    def test_unknown_host_is_not_closed(self):
        self.assertEqual(pp.assess({"windows"}, [], "", "", False)["state"], "unknown")

    def test_low_confidence_mismatch_is_not_closed(self):
        # a Linux host guess that nmap was not confident about must never auto-close a Windows-only flaw
        self.assertEqual(pp.assess({"windows"}, [], "linux", "maybe Debian", False)["state"], "unknown")

    def test_modules_only_is_a_tag_never_closed(self):
        item = pp.assess(set(), ["render"], "linux", "Debian", True)
        self.assertEqual(item["state"], "unknown")


class ConvertAffectedTests(SimpleTestCase):
    def test_preserves_platforms_modules_cpes(self):
        entry = [{"vendor": "MS", "product": "Foo", "platforms": ["Windows", "x86"], "modules": ["core"],
                  "cpes": ["cpe:2.3:o:microsoft:windows:*:*:*:*:*:*:*:*"],
                  "versions": [{"version": "1.0", "lessThan": "2.0", "status": "affected", "versionType": "semver"}]}]
        out = intel.convert_affected(entry)
        self.assertEqual(out[0]["platforms"], ["Windows", "x86"])
        self.assertEqual(out[0]["modules"], ["core"])
        self.assertEqual(out[0]["cpes"], ["cpe:2.3:o:microsoft:windows:*:*:*:*:*:*:*:*"])

    def test_absent_fields_are_not_added(self):
        entry = [{"vendor": "MS", "product": "Foo",
                  "versions": [{"version": "1.0", "lessThan": "2.0", "status": "affected", "versionType": "semver"}]}]
        out = intel.convert_affected(entry)
        self.assertNotIn("platforms", out[0])
        self.assertNotIn("modules", out[0])
        self.assertNotIn("cpes", out[0])
