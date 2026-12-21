"""Cross-check a CVE's affected ranges against NVD's CPE applicability, per release branch, and widen a bound NVD states wider.

The ADP phase (``cveFeed.adp_crosscheck``) covers only single-range records. Per-branch records — PHP's ``8.1.* < 8.1.29``,
``8.2.* < 8.2.20``, ``8.3.* < 8.3.8`` — are the common shape and are left to this phase. NVD publishes the same affected set as CPE
applicability ranges (``versionStartIncluding`` / ``versionEndExcluding`` per branch); where NVD's bound on a branch reaches versions the
CNA's own range on that branch leaves out, this widens the CNA bound to NVD's.

NVD data is fetched per CVE, only for CVE IDs that already have a match on this instance, and only the CVE ID is ever sent (the command
below). It is cached on disk. The widening rules are the ADP phase's, applied branch by branch (a branch is a release line, the version's
first two components):

  * widen only: a lower ``introduced`` or a higher upper bound on the same branch is adopted; a bound that narrows is not;
  * bounded only: an NVD range with no readable ``introduced`` (an open-below ``cpe:...:*`` all-versions entry) is never used, and a bound
    that is absent, ``*`` or unreadable is never adopted;
  * a branch the CNA omits entirely is added only when the NVD range for it is fully bounded (an ``introduced`` and an upper bound);
  * same upper key: ``fixed`` widened only from ``fixed``, ``lastAffected`` only from ``lastAffected``;
  * no model.

A widened or added range records provenance (``nvd_ranges``: field, from, to, line, source). A host in a widened or added span matches on
the version alone, which triage already floors at needs validation and never auto-confirms or auto-closes
(``cveFeed.match_policy.has_hard_evidence``): the widening surfaces the host for validation, it never fires on its own.
"""
import os

from cveFeed.adp_crosscheck import _bounded, _name

NVD_SOURCE = "NVD-CPE"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_UPPER_KEYS = ("fixed", "lastAffected")


def _line(value):
    """The release line (major.minor) of a version text, as a tuple, or None when it has no readable bound."""
    parsed = _bounded(value)
    return tuple(parsed[:2]) if parsed is not None else None


def _line_text(line):
    return ".".join(str(p) for p in line)


def _nvd_range(match):
    """One NVD ``cpeMatch`` -> a bounded correlation range ({introduced, fixed | lastAffected}), or None when it has no readable
    ``introduced`` (an all-versions or open-below entry is never adopted)."""
    if not match.get("vulnerable"):
        return None
    intro = match.get("versionStartIncluding")
    if not intro:
        return None  # no lower bound to pin a branch on: an all-versions or open-below CPE is never used
    rng = {"introduced": str(intro)}
    if match.get("versionEndExcluding"):
        rng["fixed"] = str(match["versionEndExcluding"])
    elif match.get("versionEndIncluding"):
        rng["lastAffected"] = str(match["versionEndIncluding"])
    return rng


def affected_from_nvd(cve_json):
    """An NVD CVE 2.0 record -> the affected shape correlation reads: [{product, ranges}], from application CPE matches only
    (``parse_cpe`` returns None for an operating-system or hardware CPE), each with a readable lower bound."""
    from cveFeed.correlation import parse_cpe
    by_product = {}
    for vuln in cve_json.get("vulnerabilities") or []:
        cve = vuln.get("cve") or {}
        for cfg in cve.get("configurations") or []:
            for node in cfg.get("nodes") or []:
                for match in node.get("cpeMatch") or []:
                    parsed = parse_cpe(match.get("criteria") or "")
                    rng = _nvd_range(match) if parsed else None
                    if rng:
                        by_product.setdefault(parsed[1], []).append(rng)
    return [{"product": product, "ranges": ranges} for product, ranges in by_product.items()]


def _widen_per_branch(cna_ranges, nvd_ranges):
    """``(ranges, notes)``: the CNA ranges with each one widened from the NVD range on the same release line, plus any fully bounded NVD
    line the CNA omits. Widen-only, bounded-only."""
    out = [dict(r) for r in cna_ranges if isinstance(r, dict)]
    notes = []
    by_line = {}
    for i, r in enumerate(out):
        line = _line(r.get("introduced"))
        if line is not None:
            by_line.setdefault(line, i)
    for nr in nvd_ranges:
        line = _line(nr.get("introduced"))
        if line is None:
            continue
        if line in by_line:
            r = out[by_line[line]]
            cna_intro, nvd_intro = _bounded(r.get("introduced")), _bounded(nr.get("introduced"))
            if cna_intro is not None and nvd_intro is not None and nvd_intro < cna_intro:
                notes.append({"field": "introduced", "from": str(r["introduced"]), "to": str(nr["introduced"]),
                              "line": _line_text(line), "source": NVD_SOURCE})
                r["introduced"] = nr["introduced"]
            for key in _UPPER_KEYS:
                cna_up, nvd_up = _bounded(r.get(key)), _bounded(nr.get(key))
                if cna_up is not None and nvd_up is not None and nvd_up > cna_up:
                    notes.append({"field": key, "from": str(r[key]), "to": str(nr[key]), "line": _line_text(line), "source": NVD_SOURCE})
                    r[key] = nr[key]
        elif _bounded(nr.get("introduced")) is not None and any(_bounded(nr.get(k)) is not None for k in _UPPER_KEYS):
            add = {k: nr[k] for k in ("introduced", *_UPPER_KEYS) if nr.get(k)}
            out.append(dict(add))
            by_line[line] = len(out) - 1
            notes.append({"field": "branch", "range": add, "line": _line_text(line), "source": NVD_SOURCE})
    return out, notes


def cross_check(affected, nvd_affected):
    """``(affected, changed)``: ``affected`` with every range the NVD CPE data widens on its branch, and any fully bounded NVD branch the
    CNA omits, added; and how many entries changed. Entries the rules leave untouched are returned as they were."""
    if not isinstance(affected, list) or not nvd_affected:
        return affected, 0
    nvd_by_name = {}
    for item in nvd_affected:
        nvd_by_name.setdefault(_name(item), []).extend(
            r for r in item.get("ranges") or [] if isinstance(r, dict) and _bounded(r.get("introduced")) is not None)
    out, changed = [], 0
    for item in affected:
        cna_ranges = [r for r in item.get("ranges") or [] if isinstance(r, dict)] if isinstance(item, dict) else []
        nvd_ranges = nvd_by_name.get(_name(item)) if cna_ranges else None
        if not nvd_ranges:
            out.append(item)
            continue
        new_ranges, notes = _widen_per_branch(cna_ranges, nvd_ranges)
        if not notes:
            out.append(item)
            continue
        changed += 1
        existing = list(item.get("nvd_ranges") or [])
        out.append({**item, "ranges": new_ranges, "nvd_ranges": existing + [n for n in notes if n not in existing]})
    return out, changed


def _parse_line(text):
    try:
        return tuple(int(p) for p in str(text).split("."))
    except (ValueError, TypeError):
        return None


def reapply(old_affected, new_affected):
    """Re-apply onto ``new_affected`` the NVD widenings recorded on ``old_affected`` (its ``nvd_ranges`` notes), so a feed re-ingest that
    rewrites a CVE's ranges does not silently drop them. Unlike the ADP cross-check and ``range_corrections`` (re-applied inside
    ``entry_from_cve5``), the NVD widening is written by a separate pass and would otherwise be lost on the next refresh.

    A widening lapses — is not re-applied — when the feed has since moved the bound it widened (the ``from`` no longer matches), the same
    "the feed's new value stands" rule ``range_corrections`` uses. A branch the CNA still omits is re-added from the note's stored range.
    Pure data, no network."""
    if not isinstance(old_affected, list) or not isinstance(new_affected, list):
        return new_affected
    old_notes = {}
    for item in old_affected:
        if isinstance(item, dict) and item.get("nvd_ranges"):
            old_notes.setdefault(_name(item), []).extend(item["nvd_ranges"])
    if not old_notes:
        return new_affected
    out = []
    for item in new_affected:
        notes = old_notes.get(_name(item)) if isinstance(item, dict) else None
        if not notes:
            out.append(item)
            continue
        ranges = [dict(r) for r in item.get("ranges") or [] if isinstance(r, dict)]
        by_line = {}
        for i, r in enumerate(ranges):
            line = _line(r.get("introduced"))
            if line is not None:
                by_line.setdefault(line, i)
        kept = []
        for note in notes:
            line = _parse_line(note.get("line"))
            if note.get("field") == "branch":
                rng = note.get("range")
                if line is not None and line not in by_line and isinstance(rng, dict):
                    ranges.append(dict(rng))
                    by_line[line] = len(ranges) - 1
                    kept.append(note)
            elif line in by_line:
                r = ranges[by_line[line]]
                key = note.get("field")
                if key in ("introduced", *_UPPER_KEYS) and str(r.get(key)) == str(note.get("from")):  # feed bound unmoved: re-apply
                    r[key] = note["to"]
                    kept.append(note)
        if kept:
            out.append({**item, "ranges": ranges, "nvd_ranges": kept})
        else:
            out.append(item)
    return out


# ----------------------------------------------------------------------------- fetch (CVE id only) and backfill

def cache_dir():
    path = os.environ.get("CVENGINE_NVD_DIR") or os.path.join(os.environ.get("CVENGINE_INTEL_DIR", "/tmp"), "nvd-crosscheck")
    os.makedirs(path, mode=0o700, exist_ok=True)
    return path


def fetch_nvd(cve_id, directory=None, get=None):
    """The NVD CVE 2.0 record for ``cve_id`` (only the CVE id is sent), cached on disk. ``get`` overrides the HTTP call for tests."""
    import json
    import time
    import urllib.error
    import urllib.request
    key = os.environ.get("CVENGINE_NVD_API_KEY")
    headers = {"User-Agent": "cvengine-dev-nvd-crosscheck"}
    if key:
        headers["apiKey"] = key
    delay = 0.7 if key else 6.5  # keyless NVD allows ~5 requests / 30 s
    url = NVD_API + "?cveId=" + cve_id
    if get is not None:  # injected (tests): no disk cache, no network
        return get(url, headers)
    directory = directory or cache_dir()
    path = os.path.join(directory, cve_id + ".json")
    if os.path.exists(path):
        with open(path) as fh:
            return json.load(fh)
    last = None
    for attempt in (1, 2, 3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=45) as resp:
                doc = json.load(resp)
            break
        except urllib.error.HTTPError as exc:
            last = exc
            if exc.code in (403, 429) and attempt < 3:
                time.sleep(delay * attempt + 5)
                continue
            raise
    else:  # pragma: no cover
        raise last
    time.sleep(delay)
    with open(path, "w") as fh:
        json.dump(doc, fh)
    return doc


def _hosts_in_span(names, low, high):
    """``{project slug: hosts}`` of the current inventory whose version of a product named in ``names`` falls in ``[low, high)`` (parsed
    tuples). Mirrors ``range_corrections._widened_hosts`` for an arbitrary span."""
    import re

    from django.db.models import Q

    from cveFeed.correlation import latest_scan_q, parse_version, split_name_version
    from startScan.models import Subdomain
    if low is None or high is None or not (low < high):
        return {}
    query = None
    for name in names:
        part = Q(technologies__name__istartswith=f"{name}:")
        query = part if query is None else query | part
    if query is None:
        return {}
    rows = (Subdomain.objects.filter(latest_scan_q()).filter(query).distinct()
            .values_list("id", "target_domain__project__slug", "technologies__name"))
    out, seen = {}, set()
    for pk, slug, tech in rows.iterator(chunk_size=2000):
        product, version = split_name_version(tech or "")
        parsed = parse_version(version)
        if re.sub(r"[^a-z0-9]", "", (product or "").lower()) in names and isinstance(parsed, tuple) and low <= parsed < high:
            if (pk, slug) not in seen:
                seen.add((pk, slug))
                out[slug or "-"] = out.get(slug or "-", 0) + 1
    return out


def _note_span(note):
    """``(low, high)`` parsed tuples for the inventory span a widening note adds, or ``(None, None)`` when it adds none that can be counted."""
    if note["field"] == "introduced":
        return _bounded(note["to"]), _bounded(note["from"])  # [nvd introduced, cna introduced)
    if note["field"] in _UPPER_KEYS:
        return _bounded(note["from"]), _bounded(note["to"])  # [cna upper, nvd upper)
    if note["field"] == "branch" and isinstance(note.get("range"), dict):
        rng = note["range"]
        return _bounded(rng.get("introduced")), _bounded(rng.get("fixed") or rng.get("lastAffected"))
    return None, None


def backfill(cve_ids, apply=False, get=None):
    """Fetch NVD for each CVE id, widen the stored ranges, and report. ``{'cves': {id: changed}, 'hosts': {slug: n}, 'failed': [...]}``.
    With ``apply`` the widened ranges are written, the CVE is marked for re-correlation and its cached match verdicts are dropped (as a
    feed refresh that changes a range does); without it nothing is written."""
    from django.db import transaction
    from django.utils import timezone

    from cveFeed.models import CVEEntry, MatchVerdict
    out = {"cves": {}, "hosts": {}, "failed": []}
    for cve in CVEEntry.objects.filter(cve_id__in=sorted(set(cve_ids))).only("id", "cve_id", "affected"):
        try:
            doc = fetch_nvd(cve.cve_id, get=get)
        except Exception as exc:  # network / rate limit: reported, not fatal
            out["failed"].append((cve.cve_id, type(exc).__name__ + ":" + str(exc)[:60]))
            continue
        nvd_affected = affected_from_nvd(doc)
        new, changed = cross_check(cve.affected, nvd_affected)
        if not changed:
            continue
        out["cves"][cve.cve_id] = changed
        for item in new:
            name = _name(item)
            for note in item.get("nvd_ranges") or []:
                low, high = _note_span(note)
                for slug, count in _hosts_in_span((name,), low, high).items():
                    out["hosts"][slug] = out["hosts"].get(slug, 0) + count
        if apply:
            with transaction.atomic():
                CVEEntry.objects.filter(pk=cve.pk).update(affected=new, needs_recorrelation=True, synced_at=timezone.now())
                MatchVerdict.objects.filter(cve_entry_id=cve.pk).delete()
    return out
