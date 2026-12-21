"""Write a two-key-gated precondition rule onto a CVE's detection record (rules-only triage, design 2026-12-20).

The model-ask layer (reuse detection_author / ai_providers) gives two rules for one CVE -- the primary model's and the second model's -- in the
cveFeed.precond_rule schema. This module turns them into a stored rule: ``validate`` the primary, ``gate`` it against the second model (a requirement that
can close a finding keeps that power only where the second model agrees), build the ``precond`` strategy block, and persist it on the shared CVEDetection
record so service_features.requirements reads it (Option A). The deterministic engine, not the model, decides every finding after that.

Fork + dev only. A person's manual record is never overwritten. Reversible: delete the record (or the ``precond`` key) to undo."""
from cveFeed import detection, precond_rule


def precond_block(primary, second, meta=None, require_second=True):
    """``(precond, requires_features, problems)``: the strategy pieces for a gated rule, or ``(None, {}, problems)`` when the primary rule does
    not validate. ``precond`` carries each feature's advisory quote and the two-key ``can_close``; ``requires_features`` is the feature set that
    feeds the index. OS is kept in ``precond['os']`` for audit (its closing stays on change 1's platform_precond hook); modules are dropped
    (a reading cannot confirm a module, so they never close). ``require_second=False`` is single-key mode (see ``precond_rule.gate``)."""
    ok, problems = precond_rule.validate(primary)
    if not ok:
        return None, {}, problems
    gated = precond_rule.gate(primary, second, require_second=require_second)
    features, requires, os_block = {}, {}, None
    for req in gated["rule"].get("requires") or []:
        if req["kind"] == "feature":
            features[req["feature"]] = {"quote": str(req.get("quote") or ""), "can_close": bool(req.get("can_close"))}
            requires[req["feature"]] = True
        elif req["kind"] == "os":
            os_block = {"families": list(req.get("families") or []), "quote": str(req.get("quote") or ""), "can_close": bool(req.get("can_close"))}
    precond = {}
    if features:
        precond["features"] = features
    if os_block:
        precond["os"] = os_block
    precond["meta"] = {**(meta or {}), "audit": str(gated["audit"])}
    return (precond or None), requires, problems


def store(cve, primary, second, meta=None, require_second=True):
    """Persist a gated rule on ``cve``'s detection record and re-evaluate its matches. Returns ``(stored, problems)`` where ``stored`` is False
    when the primary rule did not validate or a person's manual record owns the CVE. The model's features are merged into the record's
    ``requires_features`` and its ``precond`` block; existing checks and guidance are kept. ``require_second=False`` is single-key mode."""
    from django.utils import timezone

    from cveFeed.models import CVEDetection
    from cveFeed import triage as triage_lib
    row = CVEDetection.objects.filter(cve_entry=cve).first()
    if row and row.source == "manual":  # a person wrote this record: the model never overwrites it
        return False, ["a person's manual record owns this CVE"]
    precond, requires, problems = precond_block(primary, second, meta, require_second=require_second)
    if precond is None:
        return False, problems
    base = (row.strategy if row else None) or detection.rules_strategy(cve) or {}
    merged = {**base, "requires_features": {**(base.get("requires_features") or {}), **requires}, "precond": precond}
    clean, more = detection.validate_strategy(merged)
    if clean is None:
        return False, problems + more
    final = detection.finalize(clean, cve.cvss_vector)
    before = triage_lib.strategy_key(row.strategy, row.source) if row and row.pk else triage_lib.strategy_key({}, "")
    CVEDetection.objects.update_or_create(cve_entry=cve, defaults={
        "strategy": final, "source": "ai", "schema_version": detection.SCHEMA_VERSION,
        "ai_model": str((meta or {}).get("model") or ""), "ai_attempted_at": timezone.now()})
    triage_lib.strategy_changed_after_commit(cve.pk, before, triage_lib.strategy_key(final, "ai"))
    return True, problems + more
