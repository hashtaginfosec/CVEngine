"""Per-CVE precondition rules (rules-only triage, design 2026-12-20).

The small local model reads a CVE advisory ONCE and writes a rule in the fixed schema below; the rule is stored and reused
deterministically for every finding of that CVE. The model only names WHICH known precondition applies (a service feature, an
operating-system family, or a sub-component/module) and the advisory sentence behind it. This module turns a stored rule plus the host's
own facts into a verdict -- the engine decides, never the model's prose.

Safety spine:
  * ``validate`` rejects a rule that names a feature outside the known vocabulary, an unknown OS family, or a closing requirement with no
    advisory quote. A rule that does not validate is never stored or applied.
  * ``verdict`` closes a finding (``ruled_out``) only on a host-observable fact that CONTRADICTS a requirement: a service-feature reading
    the feature's own rule counts as ruling it out, or a CONFIDENT operating-system mismatch (the same bar platform_precond uses). A missing
    or low-confidence fact is ``unknown`` -> needs_validation, never a close. Module ABSENCE never closes (not observing a module is not proof
    it is absent). Advisory text alone never closes.

Pure: no database, no model call, no network. The engine wiring (reading a match's host facts, storing the rule on the CVE) is separate."""
from cveFeed import detection_classes, platform_precond

SCHEMA = "precond-rule-v1"
KINDS = ("feature", "os", "module")
# the service features a rule may name: exactly those detection_classes knows how to read on a host
KNOWN_FEATURES = tuple(dict.fromkeys(r["feature"] for r in detection_classes.FEATURE_RULES))
KNOWN_OS = tuple(platform_precond.FAMILIES)

CLOSE = platform_precond.CLOSED  # "Closed automatically: precondition not met" -- shared close prefix


def _quote_ok(req):
    return bool(str(req.get("quote") or "").strip())


def validate(rule):
    """``(ok, errors)``: whether a rule parses into the schema and names only known checks. ``errors`` is a list of one-line reasons."""
    errors = []
    if not isinstance(rule, dict):
        return False, ["rule is not an object"]
    if rule.get("schema") != SCHEMA:
        errors.append(f"schema must be {SCHEMA!r}")
    reqs = rule.get("requires")
    if not isinstance(reqs, list):
        return False, errors + ["requires must be a list"]
    for i, req in enumerate(reqs):
        if not isinstance(req, dict):
            errors.append(f"requires[{i}] is not an object"); continue
        kind = req.get("kind")
        if kind not in KINDS:
            errors.append(f"requires[{i}].kind {kind!r} not in {KINDS}"); continue
        if kind == "feature":
            if req.get("feature") not in KNOWN_FEATURES:
                errors.append(f"requires[{i}].feature {req.get('feature')!r} is not a known feature")
            if not _quote_ok(req):  # a feature requirement can rule a host out, so it must cite the advisory
                errors.append(f"requires[{i}] (feature) has no advisory quote")
        elif kind == "os":
            fams = req.get("families")
            if not isinstance(fams, list) or not fams:
                errors.append(f"requires[{i}].families must be a non-empty list")
            else:
                bad = [f for f in fams if f not in KNOWN_OS]
                if bad:
                    errors.append(f"requires[{i}].families has unknown {bad}")
            if not _quote_ok(req):  # an OS requirement can rule a host out, so it must cite the advisory
                errors.append(f"requires[{i}] (os) has no advisory quote")
        elif kind == "module":
            names = req.get("names")
            if not isinstance(names, list) or not names or not all(isinstance(n, str) and n.strip() for n in names):
                errors.append(f"requires[{i}].names must be a non-empty list of strings")
            if not _quote_ok(req):
                errors.append(f"requires[{i}] (module) has no advisory quote")
    return (not errors), errors


def _feature_state(feature, reading):
    """``satisfied`` / ``contradicted`` / ``unknown`` for a host ``reading`` of ``feature``, read through the feature's own rule
    (detection_classes): a reading the rule lists as ruling the flaw out contradicts the requirement; one it lists as exposing it
    satisfies it; anything else (including no reading) is unknown."""
    rule = detection_classes.feature_rule(feature)
    if rule is None or not reading:
        return "unknown"
    if reading in (rule.get("rule_out") or ()):
        return "contradicted"
    if reading in (rule.get("exposed") or ()):
        return "satisfied"
    return "unknown"


def verdict(rule, facts):
    """``{'state', 'why', 'requirement'?}``: the deterministic verdict of a validated ``rule`` against a host's ``facts``.

    ``facts`` = ``{'features': {feature: reading}, 'os': {'family': str, 'confident': bool}, 'modules': set|list}``.
    ``state`` is one of ``ruled_out`` (a host fact contradicts a requirement -> close, reversible), ``exposed`` (every requirement is
    satisfied -> the version logic stands) or ``unknown`` (some requirement's fact is not known -> needs_validation). A rule with no
    requirements is ``exposed`` (it rules nothing out)."""
    features = (facts or {}).get("features") or {}
    os = (facts or {}).get("os") or {}
    modules = set((facts or {}).get("modules") or ())
    host_family, confident = os.get("family") or "", bool(os.get("confident"))

    any_unknown = None
    for req in rule.get("requires") or []:
        kind = req.get("kind")
        if kind == "feature":
            state = _feature_state(req["feature"], features.get(req["feature"]))
            if state == "contradicted":
                return {"state": "ruled_out", "requirement": req,
                        "why": f"the host does not offer {req['feature']}, which this CVE needs"}
            if state == "unknown":
                any_unknown = any_unknown or req
        elif kind == "os":
            fams = req.get("families") or []
            if confident and host_family and host_family not in fams:
                return {"state": "ruled_out", "requirement": req,
                        "why": f"the advisory names only {', '.join(fams)}; this host runs {host_family}"}
            if not (confident and host_family in fams):
                any_unknown = any_unknown or req
        elif kind == "module":
            if not (modules & set(req.get("names") or [])):  # absence is not proof -> unknown, never a close
                any_unknown = any_unknown or req
    if any_unknown is not None:
        return {"state": "unknown", "requirement": any_unknown,
                "why": "a precondition this CVE needs cannot be confirmed from the host's facts"}
    return {"state": "exposed", "why": "every precondition this CVE needs is met on the host"}


def closure_reason(rule, facts):
    """The reason to close, or '' when the rule does not rule the host out. Mirrors platform_precond.closure_reason's contract."""
    out = verdict(rule, facts)
    return f"{CLOSE}: {out['why']}" if out["state"] == "ruled_out" else ""


# --- the two-key gate -----------------------------------------------------------------------------------------------------------------------
# A rule the primary model writes may keep a finding at needs_validation on its own, but a requirement that can CLOSE a finding needs a second,
# independent model (the second model) to agree the same precondition applies. Where the second model does not, the requirement stays in the rule as evidence but
# is demoted so it can never close (``can_close`` False) -- the host reading still shows, the finding stays open. This is the "two-key" rule from
# the self-approval gate: fork + dev only; it runs at authoring time, and what it decides is persisted, not recomputed per finding.

def _closes(req):
    """Whether this requirement, satisfied by a contradicting host fact, could close a finding. A module requirement never closes (absence is
    not proof), so it needs no second key."""
    return req.get("kind") in ("feature", "os")


def _agrees(req, other):
    """Whether ``other`` (a requirement from the second model's rule) is the same precondition as ``req``: the same feature, or an OS
    requirement whose families overlap (the second model need not name the identical set, only agree the flaw is OS-scoped to it)."""
    if req.get("kind") != other.get("kind"):
        return False
    if req["kind"] == "feature":
        return req.get("feature") == other.get("feature")
    if req["kind"] == "os":
        return bool(set(req.get("families") or []) & set(other.get("families") or []))
    return False


def gate(rule, second, require_second=True):
    """``{'rule', 'demoted', 'audit'}``: ``rule`` with a ``can_close`` flag set on every requirement, by the two-key rule. A closing
    requirement keeps ``can_close`` True only where ``second`` (the independent model's rule for the same CVE) names the same precondition;
    otherwise it is demoted (``can_close`` False) and listed in ``demoted``. Non-closing requirements (module) are always ``can_close`` False.
    Both rules must validate first (the caller checks); a ``second`` of None demotes every closing requirement (no second key = no close).

    ``require_second=False`` is single-key mode (Q's decision C, 2026-12-20): a validated closing requirement keeps ``can_close`` True on the
    one model's say-so, no second model needed. The two-key safety is off; the remaining guards are ``validate`` (vocab binding), the replay gate
    and the known-answer cases. ``require_second`` is recorded in ``audit`` so a stored rule shows which mode wrote it. Fork + dev only."""
    second_reqs = (second or {}).get("requires") or []
    out, demoted = [], []
    for req in rule.get("requires") or []:
        req = dict(req)
        if not _closes(req):
            req["can_close"] = False
        elif not require_second or any(_agrees(req, o) for o in second_reqs):
            req["can_close"] = True
        else:
            req["can_close"] = False
            demoted.append(req)
        out.append(req)
    accepted = {**rule, "requires": out}
    audit = {"closing": sum(1 for r in out if _closes(r)),
             "agreed": sum(1 for r in out if r.get("can_close")),
             "demoted": len(demoted), "had_second": second is not None, "require_second": require_second}
    return {"rule": accepted, "demoted": demoted, "audit": audit}


def gated_verdict(rule, facts):
    """``verdict`` after the gate: a requirement with ``can_close`` False can never rule the host out, only leave the finding at
    needs_validation. Use on a gated rule (one ``gate`` produced); an ungated rule (no ``can_close`` keys) behaves like ``verdict``."""
    demoted = {id(req) for req in (rule.get("requires") or []) if _closes(req) and req.get("can_close") is False}
    if not demoted:
        return verdict(rule, facts)
    # a demoted closing requirement cannot contribute a ruled_out: evaluate the rule with those requirements removed from the close decision
    keep = [req for req in rule["requires"] if id(req) not in demoted]
    out = verdict({**rule, "requires": keep}, facts)
    return out if out["state"] != "exposed" else {"state": "unknown",
            "why": "a precondition a single model named could close this, but the second model did not agree, so it stays for validation"}
