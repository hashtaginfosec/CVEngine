"""Cross-check a CNA's affected range against CISA's ADP enrichment in the same CVE List V5 record, and widen a bound the CNA wrote
too narrow to the ADP's wider one.

cvENGINE takes a CVE's ranges from the CNA container of the CVE List V5 record. CISA's ADP container (Authorized Data Publisher) often
restates the same affected products with CPE applicability ranges, and those ranges sometimes reach versions the CNA's own range leaves
out. Today (``intel.entry_from_cve5``) the ADP ranges are read only as a fallback, when the CNA gave no range at all; when the CNA gave a
narrow range, a wider ADP range is ignored. That is the CVE-2020-11022 case (``cveFeed.range_corrections``) generalised: the CNA started
the range at jQuery 1.12.0, NVD's CPE kept 1.2, and a host on 1.2-1.11 was missed. This reads the ADP ranges already in the record and
widens a CNA bound the ADP extends.

The rules are deterministic and conservative, never a model:

  * widen only: adopt an ADP bound that makes the range *wider* (a lower ``introduced``, a higher upper bound), never one that narrows it;
  * bounded only: an ADP bound that is absent, ``*``, or unreadable as a version is never adopted (an open-below ADP range does not drop
    the CNA's start to zero);
  * single range only: applied only when both the CNA entry and the ADP entry for a product state exactly one range. Per-branch records
    (PHP's ``8.2.* < 8.2.35``, ``8.3.* < 8.3.36``) are left untouched here; the NVD cross-check phase covers those;
  * same upper key: an upper bound is widened only when the CNA and ADP ranges use the same key (``fixed`` with ``fixed``,
    ``lastAffected`` with ``lastAffected``), so a "fixed in" is never silently turned into a "last affected".

A widened range carries its provenance (``adp_ranges``: field, from, to, source), the way ``range_corrections`` does, so a reviewer sees
which bound is the CNA's and which cvENGINE took from the ADP. A host whose version falls in the widened span matches on the version
alone (version-only evidence), which triage already floors at needs validation and never auto-confirms or auto-closes
(``cveFeed.match_policy.has_hard_evidence``): the widening surfaces the host for validation, it never fires on its own.
"""
from cveFeed.range_corrections import _name

ADP_SOURCE = "CISA-ADP"
_UPPER_KEYS = ("fixed", "lastAffected")


def _bounded(value):
    """``value`` parsed as a plain version tuple, or None when it is absent, ``*``, a Cisco build, or otherwise not a readable bound."""
    from cveFeed.correlation import _Build, parse_version
    parsed = parse_version(value, strict=True)
    return parsed if isinstance(parsed, tuple) and not isinstance(parsed, _Build) else None


def _single_range(item):
    """The one range dict of an affected entry that states exactly one, else None (a per-branch record states several)."""
    ranges = [r for r in item.get("ranges") or [] if isinstance(r, dict)]
    return ranges[0] if len(ranges) == 1 else None


def _adp_index(adp_affected):
    """``{product name: its one range}`` for ADP entries that state exactly one range, keyed as ``range_corrections._name`` keys."""
    out = {}
    for item in adp_affected or []:
        if not isinstance(item, dict):
            continue
        rng = _single_range(item)
        if rng is not None:
            out.setdefault(_name(item), rng)
    return out


def _widen(rng, adp_rng):
    """``(range, notes)``: ``rng`` with any bound the ADP range widens, and the provenance notes for what changed. Nothing changes when the
    ADP range widens no bound."""
    out, notes = dict(rng), []
    cna_intro, adp_intro = _bounded(rng.get("introduced")), _bounded(adp_rng.get("introduced"))
    if cna_intro is not None and adp_intro is not None and adp_intro < cna_intro:
        notes.append({"field": "introduced", "from": str(rng["introduced"]), "to": str(adp_rng["introduced"]), "source": ADP_SOURCE})
        out["introduced"] = adp_rng["introduced"]
    for key in _UPPER_KEYS:
        cna_upper, adp_upper = _bounded(rng.get(key)), _bounded(adp_rng.get(key))
        if cna_upper is not None and adp_upper is not None and adp_upper > cna_upper:
            notes.append({"field": key, "from": str(rng[key]), "to": str(adp_rng[key]), "source": ADP_SOURCE})
            out[key] = adp_rng[key]
    return out, notes


def cross_check(affected, adp_affected):
    """``(affected, changed)``: ``affected`` (the CNA's) with every CNA range the ADP's own ranges widen extended to the ADP bound, and
    how many ranges changed. Entries the rules leave untouched are returned as they were."""
    if not isinstance(affected, list) or not adp_affected:
        return affected, 0
    index = _adp_index(adp_affected)
    if not index:
        return affected, 0
    out, changed = [], 0
    for item in affected:
        rng = _single_range(item) if isinstance(item, dict) else None
        adp_rng = index.get(_name(item)) if rng is not None else None
        if adp_rng is None:
            out.append(item)
            continue
        widened, notes = _widen(rng, adp_rng)
        if not notes:
            out.append(item)
            continue
        changed += 1
        existing = list(item.get("adp_ranges") or [])
        out.append({**item, "ranges": [widened], "adp_ranges": existing + [n for n in notes if n not in existing]})
    return out, changed
