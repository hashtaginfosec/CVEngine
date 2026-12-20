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
