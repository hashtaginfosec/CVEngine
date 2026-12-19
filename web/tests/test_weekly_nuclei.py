from unittest import mock

from django.test import TestCase
from django.utils import timezone

from cveFeed import ledger
from cveFeed.models import BackgroundCursor, ServiceRun
from cveFeed.tasks import weekly_deep_nuclei
from dashboard.models import Org, Project
from scanEngine.models import EngineType
from startScan.models import ScanHistory, Subdomain
from targetApp.models import Domain


class WeeklyDeepNucleiTests(TestCase):
    def setUp(self):
        now = timezone.now()
        project = Project.objects.create(name='Test', slug='weekly', insert_date=now,
                                         org=Org.objects.create(name='Test', slug='weekly'))
        domain = Domain.objects.create(name='weekly.test', project=project, insert_date=now)
        engine = EngineType.objects.create(engine_name='weekly', yaml_configuration='x')
        self.scan = ScanHistory.objects.create(domain=domain, scan_type=engine, scan_status=2, start_scan_date=now)
        self.first = Subdomain.objects.create(name='a.weekly.test', target_domain=domain, scan_history=self.scan)
        self.second = Subdomain.objects.create(name='b.weekly.test', target_domain=domain, scan_history=self.scan)
        self.project = project
        self.stream = object()  # what a scanner-backed stream is to the sweep: handed to run_nuclei untouched

    def run_sweep(self, result=None, allowed=True):
        with mock.patch('agentapi.sentinel_dispatch.wrap_nuclei_stream', return_value=self.stream) as self.wrapped, mock.patch('cveFeed.nuclei_scan.approved_revision', return_value='rev1'), \
                mock.patch('targetApp.target_types.scannable_hosts', side_effect=lambda names, **kw: names if allowed else []), \
                mock.patch('cveFeed.nuclei_scan.scan_targets', return_value=(
                    {self.first.name, self.second.name}, set(), {(self.first.name, 8443), (self.second.name, 9443)})), \
                mock.patch('cveFeed.nuclei_scan.run_nuclei', return_value=result or {'targets': 2, 'findings': 0}) as run:
            return weekly_deep_nuclei(), run

    def test_paced_hosts_get_successful_weekly_coverage_with_specific_port(self):
        first, run = self.run_sweep()
        self.assertEqual((first['status'], first['host']), ('done', self.first.name))
        self.assertEqual(run.call_args.kwargs['targets'], [self.first.name, f'{self.first.name}:8443'])
        self.assertEqual(run.call_args.kwargs['service_override'], 'nuclei-deep-target:rev1')
        second, _ = self.run_sweep()
        self.assertEqual((second['status'], second['host']), ('done', self.second.name))
        self.assertEqual(self.run_sweep()[0]['status'], 'no_due_host')
        self.assertEqual(ServiceRun.objects.filter(service='nuclei-deep-host:rev1', status='done').count(), 2)
        self.assertEqual(ledger.ttl('nuclei-deep-host:rev1'), 7 * 24 * 3600)
        self.assertEqual(BackgroundCursor.objects.get(lane='weekly_nuclei').last_pk, self.second.pk)

    def test_execution_failure_does_not_claim_successful_weekly_coverage(self):
        result, _ = self.run_sweep({'error': 'tool failed'})
        self.assertEqual(result['status'], 'failed')
        self.assertFalse(ServiceRun.objects.filter(service='nuclei-deep-host:rev1', status='done').exists())
        self.assertEqual(self.run_sweep()[0]['host'], self.second.name)

    def test_blocked_target_is_not_executed_or_marked_covered(self):
        result, run = self.run_sweep(allowed=False)
        self.assertEqual(result['status'], 'no_due_host')
        run.assert_not_called()
        self.assertFalse(ServiceRun.objects.filter(service='nuclei-deep-host:rev1').exists())

    def test_beat_schedule_routes_the_paced_task_to_the_feed_worker(self):
        from django_celery_beat.models import PeriodicTask
        row = PeriodicTask.objects.get(name='cvengine-weekly-deep-nuclei')
        self.assertEqual((row.task, row.queue, row.interval.every, row.interval.period),
                         ('weekly_deep_nuclei', 'cve_feed_queue', 10, 'minutes'))

    def test_the_pass_offers_its_stream_to_a_live_eligible_sentinel_first(self):
        # weekly_deep_nuclei builds its stream through sentinel_dispatch.wrap_nuclei_stream(scan, 'nuclei_deep'), the
        # same seam the per-scan light/targeted passes use, and hands it to run_nuclei untouched: there is no local stream.
        _, run = self.run_sweep()
        self.assertEqual(self.wrapped.call_count, 1)
        scan_arg, kind_arg = self.wrapped.call_args.args
        self.assertEqual(scan_arg.pk, self.scan.pk)
        self.assertEqual(kind_arg, 'nuclei_deep')
        self.assertIs(run.call_args.kwargs['stream'], self.stream)

    def test_reuse_moves_only_the_newest_copy_of_each_finding(self):
        """S04-16: older scans may still hold copies of a finding (filed before reuse moved rows); the reuse brings the newest one onto the
        scan and leaves the older ones where they are."""
        from cveFeed import nuclei_scan
        from startScan.models import Vulnerability
        engine = EngineType.objects.first()
        domain = self.scan.domain
        scans = [self.scan] + [ScanHistory.objects.create(domain=domain, scan_type=engine, scan_status=2, start_scan_date=timezone.now()) for _ in range(3)]
        for number, old in enumerate(scans):
            sub = Subdomain.objects.get_or_create(name='a.weekly.test', target_domain=domain, scan_history=old)[0]  # setUp stored the first scan's
            for name in ('Exposed panel', 'Old TLS'):
                Vulnerability.objects.create(name=name, http_url='https://a.weekly.test/', target_domain=domain, scan_history=old,
                                             subdomain=sub, severity=2, description=f'copy {number}')
        fresh = ScanHistory.objects.create(domain=domain, scan_type=engine, scan_status=1, start_scan_date=timezone.now())
        Subdomain.objects.create(name='a.weekly.test', target_domain=domain, scan_history=fresh)
        before = Vulnerability.objects.count()
        copied, hosts = nuclei_scan.reuse_findings(fresh, self.project.id, ['a.weekly.test'])
        self.assertEqual((copied, hosts), (2, 1))
        self.assertEqual(sorted(Vulnerability.objects.filter(scan_history=fresh).values_list('description', flat=True)), ['copy 3', 'copy 3'])
        self.assertEqual(Vulnerability.objects.count(), before)  # moved, not copied
        self.assertFalse(Vulnerability.objects.filter(scan_history=scans[3]).exists())

    def _old_finding(self, scan, sub, name, links=True):
        from startScan.models import CveId, CweId, Vulnerability, VulnerabilityReference, VulnerabilityTags
        vuln = Vulnerability.objects.create(name=name, http_url=f'https://{sub.name}/', target_domain=scan.domain, scan_history=scan,
                                            subdomain=sub, severity=2)
        if links:
            vuln.tags.set([VulnerabilityTags.objects.create(name=f'{name} tag {n}') for n in range(2)])
            vuln.references.add(VulnerabilityReference.objects.create(url=f'https://ref.test/{name}'))
            vuln.cve_ids.add(CveId.objects.get_or_create(name=f'CVE-2026-{len(name):04d}')[0])  # names are unique
            vuln.cwe_ids.add(CweId.objects.get_or_create(name='CWE-79')[0])
        return vuln

    def _links(self, vuln):
        return (sorted(vuln.tags.values_list('pk', flat=True)), sorted(vuln.references.values_list('pk', flat=True)),
                sorted(vuln.cve_ids.values_list('pk', flat=True)), sorted(vuln.cwe_ids.values_list('pk', flat=True)))

    def _fresh_scan(self):
        scan = ScanHistory.objects.create(domain=self.scan.domain, scan_type=self.scan.scan_type, scan_status=1, start_scan_date=timezone.now())
        return scan, Subdomain.objects.create(name='a.weekly.test', target_domain=self.scan.domain, scan_history=scan)

    def test_reuse_moves_each_finding_with_its_links_and_status(self):
        """A reused finding is the same row, now on the new scan and its host row: its tags, references, CVE and CWE ids and the status a
        person set stay with it, and a closed finding is not reopened (a reuse is no new sighting)."""
        from cveFeed import nuclei_scan
        from startScan.models import Vulnerability
        linked = self._old_finding(self.scan, self.first, 'Exposed panel')
        bare = self._old_finding(self.scan, self.first, 'Old TLS', links=False)
        Vulnerability.objects.filter(pk=bare.pk).update(open_status=False, remediation_status='fixed')
        links = self._links(linked)
        fresh, host_row = self._fresh_scan()
        self.assertEqual(nuclei_scan.reuse_findings(fresh, self.project.id, ['a.weekly.test']), (2, 1))
        linked.refresh_from_db()
        bare.refresh_from_db()
        self.assertEqual((linked.scan_history_id, linked.subdomain_id, linked.endpoint_id), (fresh.pk, host_row.pk, None))
        self.assertEqual(self._links(linked), links)
        self.assertEqual(len(links[0]), 2)
        self.assertEqual(self._links(bare), ([], [], [], []))
        self.assertEqual((bare.scan_history_id, bare.open_status, bare.remediation_status), (fresh.pk, False, 'fixed'))

    def test_reuse_queries_do_not_grow_with_reads_per_finding(self):
        """Each extra reused finding costs its own UPDATE (and savepoint) only: no per-finding reads."""
        from django.db import connection
        from django.test.utils import CaptureQueriesContext
        from cveFeed import nuclei_scan
        self._old_finding(self.scan, self.first, 'F0')
        with CaptureQueriesContext(connection) as one:
            self.assertEqual(nuclei_scan.reuse_findings(self._fresh_scan()[0], self.project.id, ['a.weekly.test']), (1, 1))
        for n in range(1, 4):
            self._old_finding(self.scan, self.first, f'F{n}')
        with CaptureQueriesContext(connection) as four:
            self.assertEqual(nuclei_scan.reuse_findings(self._fresh_scan()[0], self.project.id, ['a.weekly.test']), (4, 1))
        per_finding = (len(four) - len(one)) / 3
        self.assertLessEqual(per_finding, 3)  # SAVEPOINT, UPDATE, RELEASE

    def test_three_scans_with_reuse_leave_one_open_row(self):
        """A host scanned, then reused by two later scans within the window, keeps one open row of its finding, on the newest scan; a real
        hit by a later scan updates that row."""
        from cvengine.tasks import save_vulnerability
        from cveFeed import nuclei_scan
        from startScan.models import Vulnerability
        finding = dict(name='PHP2Shell - Active Crash Detection', source='nuclei', template_id='CVE-2026-0001', matcher_name='version-eol-branch',
                       severity=4, type='http')
        save_vulnerability(target_domain=self.scan.domain, scan_history=self.scan, subdomain=self.first, http_url='https://a.weekly.test', **finding)
        for _ in range(2):
            fresh, host_row = self._fresh_scan()
            self.assertEqual(nuclei_scan.reuse_findings(fresh, self.project.id, ['a.weekly.test']), (1, 1))
        rows = Vulnerability.objects.filter(subdomain__name='a.weekly.test', open_status=True)
        self.assertEqual(list(rows.values_list('scan_history_id', 'subdomain_id')), [(fresh.pk, host_row.pk)])
        later, later_row = self._fresh_scan()
        _vuln, created = save_vulnerability(target_domain=self.scan.domain, scan_history=later, subdomain=later_row,
                                            http_url='https://a.weekly.test', **finding)
        self.assertFalse(created)
        self.assertEqual(list(rows.values_list('scan_history_id', flat=True)), [later.pk])
        self.assertEqual(nuclei_scan.reuse_findings(later, self.project.id, ['a.weekly.test']), (0, 0))  # already on this scan
