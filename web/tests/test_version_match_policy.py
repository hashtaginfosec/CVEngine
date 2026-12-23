"""Q's version-match policy (2026-12-17: "We aren't pentesting, version matching is sufficient evidence as proof").

Two deterministic rules, fork/dev:
  * A concrete detected version inside a bounded affected range is proof the host is affected, so triage confirms it without a model call
    (``cveFeed.triage.version_confirmed`` / ``version_confirm_outcome``), and the old post-model cap no longer holds it at needs validation
    (``triage.ceiling``). A distribution backport, a branch the advisory does not list, a version-unknown match and a CDN edge answer are
    excluded (still leads).
  * A versioned sighting of a plugin drops a bare, unversioned sighting of the same plugin as a lead, even when a scanner prepended
    "WordPress"/"plugin" to one of them (``cveFeed.correlation.plugin_core_token`` used by ``match_policy.unversioned_leads`` and
    ``correlation._record_matches``), so the model is not shown a false conflict.

Test case throughout: GiveWP 4.20.0 on a WordPress host, affected range introduced 0 / fixed 4.20.0.1. These are pure unit tests (no database,
no network, no model); the full correlation/replay path is exercised by the existing suite under the dev stack."""
from types import SimpleNamespace

from django.test import SimpleTestCase

from cveFeed import correlation, match_policy, triage

GIVE_RANGE = {'introduced': '0', 'fixed': '4.20.0.1'}


def facts(**kw):
    base = {'version_in_range': True, 'version_only': True, 'distro_status': '', 'template_result': '',
            'version_unknown': False, 'affected_range': GIVE_RANGE}
    base.update(kw)
    return base


class PluginCoreTokenTests(SimpleTestCase):
    def test_strips_cms_and_plugin_prefixes(self):
        self.assertEqual(correlation.plugin_core_token('WordPress GiveWP'), 'givewp')
        self.assertEqual(correlation.plugin_core_token('WordPress plugin give'), 'give')
        self.assertEqual(correlation.plugin_core_token('givewp'), 'givewp')
        self.assertEqual(correlation.plugin_core_token('Give'), 'give')

    def test_never_strips_to_nothing_or_a_tiny_token(self):
        self.assertEqual(correlation.plugin_core_token('WordPress'), 'wordpress')  # one word left is kept
        self.assertEqual(correlation.plugin_core_token('plugin'), 'plugin')
        self.assertEqual(correlation.plugin_core_token('WordPress plugin io'), '')  # "io" is below _MIN_TOKEN


class UnversionedLeadTests(SimpleTestCase):
    def test_a_versioned_wordpress_plugin_drops_the_bare_lead(self):
        # GiveWP 4.20.0 stored four ways on the host; the bare "givewp" row must not survive as an unversioned lead
        techs = [(1, 'Wordpress GiveWP:4.20.0'), (2, 'WordPress plugin give:4.20.0'), (3, 'Give:4.20.0'), (4, 'givewp')]
        self.assertEqual([lead['name'] for lead in match_policy.unversioned_leads(techs, [])], [])

    def test_an_unmatched_unversioned_plugin_stays_a_lead(self):
        techs = [(1, 'Wordpress GiveWP:4.20.0'), (2, 'Contact Form 7')]
        self.assertEqual([lead['name'] for lead in match_policy.unversioned_leads(techs, [])], ['Contact Form 7'])

    def test_a_bare_name_with_a_wordpress_prefix_is_dropped_too(self):
        # the versioned sighting has no prefix, the bare one does: still the same plugin
        techs = [(1, 'GiveWP:4.20.0'), (2, 'WordPress GiveWP')]
        self.assertEqual([lead['name'] for lead in match_policy.unversioned_leads(techs, [])], [])


class CeilingTests(SimpleTestCase):
    def test_a_concrete_version_in_range_is_not_capped(self):
        self.assertEqual(triage.ceiling('cve_match', facts()), ('', ''))

    def test_a_branch_unlisted_version_is_still_capped_at_needs_validation(self):
        self.assertEqual(triage.ceiling('cve_match', facts(version_in_range=None))[0], 'needs_validation')

    def test_a_backport_is_still_capped_at_needs_validation(self):
        self.assertEqual(triage.ceiling('cve_match', facts(distro_status='backport'))[0], 'needs_validation')


class VersionConfirmTests(SimpleTestCase):
    def d(self, **kw):
        return {'kind': 'cve_match', 'facts': facts(**kw)}

    def test_confirmed_deterministically_with_no_model(self):
        self.assertTrue(triage.version_confirmed(self.d()))
        out = triage.version_confirm_outcome(facts())
        self.assertEqual(out['classification'], 'confirmed')
        self.assertEqual(out['model_classification'], '')      # no model answer recorded
        self.assertFalse(out['invalid_output'])
        self.assertIn('before 4.20.0.1', out['reason'])        # the affected range, in words

    def test_excluded_cases_are_not_confirmed(self):
        self.assertFalse(triage.version_confirmed(self.d(version_in_range=None)))   # branch-unlisted
        self.assertFalse(triage.version_confirmed(self.d(version_only=False)))      # has hard evidence of its own
        self.assertFalse(triage.version_confirmed(self.d(distro_status='backport')))
        self.assertFalse(triage.version_confirmed(self.d(distro_status='patched')))
        self.assertFalse(triage.version_confirmed(self.d(version_unknown=True)))
        self.assertFalse(triage.version_confirmed(self.d(closure_basis='edge')))
        self.assertFalse(triage.version_confirmed(self.d(preconditions={'php': 'unknown'})))
        self.assertFalse(triage.version_confirmed({'kind': 'nuclei', 'facts': facts()}))

    def test_apply_rules_never_drops_a_version_in_range_match_to_a_false_positive(self):
        # a match that still reaches the model (e.g. a precondition) is held off false-positive by the floor, and no longer capped by the ceiling
        parsed = {'classification': 'likely_false_positive', 'reason': 'looks fine to me', 'impact': '', 'severity_adjust': 0,
                  'severity_reason': '', 'remediation': '', 'validation_steps': []}
        out = triage.apply_rules('cve_match', facts(), parsed)
        self.assertEqual(triage.rank(out['classification']) >= triage.rank('needs_validation'), True)
        self.assertNotEqual(out['classification'], 'likely_false_positive')

    def test_the_toggle_turns_the_rule_off(self):
        import os
        os.environ['CVENGINE_TRIAGE_VERSION_CONFIRM'] = 'off'
        try:
            self.assertFalse(triage.version_confirmed(self.d()))
        finally:
            del os.environ['CVENGINE_TRIAGE_VERSION_CONFIRM']


class BackportUncertainTests(SimpleTestCase):
    """Q, 2026-12-23 (split by product): a distribution-packaged OS/service package whose backport status is unresolved stays needs_validation --
    the version may be a backported build (OpenSSH, OpenSSL, PHP, Apache). This holds whether the version was read from a port banner or a header
    fingerprint. Applications, plugins and libraries (GiveWP, a WordPress plugin, a JS library) are not distribution-packaged, so their version
    match with no distro data still confirms."""

    def d(self, **kw):
        return {'kind': 'cve_match', 'facts': facts(**kw)}

    def test_is_os_service_package_matches_server_software_not_apps(self):
        for name in ('OpenSSL', 'Apache HTTP Server', 'PHP', 'php', 'OpenSSH', 'nginx', 'MySQL'):
            self.assertTrue(triage.is_os_service_package(name), name)
        for name in ('GiveWP', 'WordPress', 'The Events Calendar', 'Yoast SEO', 'phpMyAdmin', ''):
            self.assertFalse(triage.is_os_service_package(name), name)

    def test_a_port_banner_with_unresolved_distro_is_not_confirmed(self):
        # a port/service banner is backport-prone whatever its product name
        self.assertTrue(triage.backport_uncertain(facts(source='port', distro_status='no_data')))
        self.assertFalse(triage.version_confirmed(self.d(source='port', distro_status='no_data')))
        self.assertFalse(triage.version_confirmed(self.d(source='port', distro_status='unknown')))
        self.assertEqual(triage.ceiling('cve_match', facts(source='port', distro_status='no_data'))[0], 'needs_validation')

    def test_an_os_package_read_by_tech_fingerprint_is_not_confirmed(self):
        # OpenSSL/PHP/Apache via a server header (source 'tech') are distribution-packaged too: same backport ambiguity as the port banner
        for product in ('OpenSSL', 'PHP', 'Apache HTTP Server'):
            f = facts(source='tech', distro_status='no_data', product=product)
            self.assertTrue(triage.backport_uncertain(f), product)
            self.assertFalse(triage.version_confirmed({'kind': 'cve_match', 'facts': f}), product)
            self.assertEqual(triage.ceiling('cve_match', f)[0], 'needs_validation', product)

    def test_an_app_or_plugin_version_match_still_confirms(self):
        # GiveWP (and a bare app name): not distribution-packaged, so no_data distro status is expected and the version match stands
        for product in ('GiveWP', 'The Events Calendar', ''):
            f = facts(source='tech', distro_status='no_data', product=product)
            self.assertFalse(triage.backport_uncertain(f), product)
            self.assertTrue(triage.version_confirmed({'kind': 'cve_match', 'facts': f}), product)
            self.assertEqual(triage.ceiling('cve_match', f), ('', ''), product)
