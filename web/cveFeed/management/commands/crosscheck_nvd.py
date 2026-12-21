"""Cross-check stored CVE ranges against NVD's CPE applicability, per release branch, and widen a bound NVD states wider
(cveFeed.nvd_crosscheck).

By default it runs over the CVE IDs that already have a match on this instance (only the CVE ID is sent to NVD; records are cached on
disk), reports which CVEs would widen and, per project, the current hosts whose version falls in a widened or added span, and changes
nothing. With --apply the widened ranges are written and each changed CVE is marked for re-correlation (the correlate_refreshed_cves task
picks it up, as after a feed refresh). Safe to run again.

Keyless NVD is rate limited to ~5 requests / 30 s; set CVENGINE_NVD_API_KEY to raise it. Failures (rate limit, network) are reported, not
fatal.

    python3 manage.py crosscheck_nvd
    python3 manage.py crosscheck_nvd --apply
"""
from django.core.management.base import BaseCommand

from cveFeed import nvd_crosscheck


class Command(BaseCommand):
    help = "Widen stored CVE ranges from NVD CPE applicability, per branch (a dry run unless --apply)."

    def add_arguments(self, parser):
        parser.add_argument("--apply", action="store_true", help="Write the widened ranges. Without it the command only reports.")
        parser.add_argument("--cve", action="append", default=[], help="Limit to these CVE IDs (repeatable). Default: every CVE with a match.")

    def handle(self, *args, **opts):
        if opts["cve"]:
            cve_ids = opts["cve"]
        else:
            from cveFeed.models import CVEMatch
            cve_ids = sorted({i for i in CVEMatch.objects.values_list("cve_entry__cve_id", flat=True) if i})
        self.stdout.write(f"checking {len(cve_ids)} CVE(s) against NVD CPE data ...")
        result = nvd_crosscheck.backfill(cve_ids, apply=opts["apply"])
        verb = "widened" if opts["apply"] else "would widen"
        for cve_id, changed in sorted(result["cves"].items()):
            self.stdout.write(f"{verb} {cve_id}: {changed} entry/entries")
        for slug, hosts in sorted(result["hosts"].items()):
            self.stdout.write(f"  project {slug}: {hosts} current host(s) in a widened or added span")
        if result["failed"]:
            self.stdout.write(self.style.WARNING(f"{len(result['failed'])} CVE(s) could not be fetched (rate limit / network):"))
            for cve_id, why in result["failed"][:10]:
                self.stdout.write(f"  {cve_id}: {why}")
        if not result["cves"]:
            self.stdout.write(self.style.SUCCESS("nothing to widen: NVD adds nothing beyond the stored ranges for these CVEs"))
        elif opts["apply"]:
            self.stdout.write(self.style.SUCCESS("marked for re-correlation; the next correlate_refreshed_cves run matches them"))
        else:
            self.stdout.write(self.style.SUCCESS("dry run: nothing was written (run again with --apply)"))
