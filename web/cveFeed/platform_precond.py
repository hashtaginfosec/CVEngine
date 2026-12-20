"""Deterministic platform / operating-system preconditions for a CVE match.

Some flaws only exist on one operating system: a Windows-only path-handling bug, a flaw in a macOS build, an flaw reached only through a
Windows code page. The advisory states this in structured fields the feed carries but that the ranges do not: ``affected[].platforms``
(``["Windows"]``), the applicability CPEs (an ``cpe:2.3:o:...`` operating-system CPE, or the ``target_sw`` / ``target_hw`` of an application
CPE), and the product itself when the advisory *is* an OS release (cveFeed.detection_classes ``os_platform``). cveFeed.intel.convert_affected
keeps these now; they were dropped before this and a Windows-only flaw matched a Linux host on the version string alone.

This module turns that into one of three states, the same shape the service-feature preconditions use (cveFeed.service_features):

* ``exposed``   the host's operating system is one the advisory names: the precondition is met. This is never proof (the version still
                decides), so it changes no classification; it only records that the OS is not a reason to rule the match out.
* ``ruled_out`` the advisory names the operating systems the flaw is on, the host's own is known with confidence, and it is not one of
                them. The match is closed as not applicable, through the one reversible deterministic path every precondition rule-out uses
                (cveFeed.correlation.close_invalid_correlation); a later reading that changes the host's OS reopens it at the next correlation.
                This is the ONLY case that auto-closes, and only on a *confident* host reading, so a weak or absent OS guess never closes a
                finding.
* ``unknown``   the advisory names the operating systems but the host's own is not known (or not known with confidence), or the precondition
                is a sub-component (``modules``) that a remote scan cannot read. The match is kept and tagged "needs validation": a person,
                or a confident OS reading, decides it. Never auto-closed.

Everything here is pure: ``assess`` is given the requirement and the host reading and returns the state, so it is unit tested without a
database. ``required_os`` reads only the CVE's own stored ``affected``; ``host_os`` reads the host's nmap OS guess.
"""
import logging
import re

logger = logging.getLogger(__name__)

FEATURE = "platform"
LABEL = "Operating system"
STATES = ("exposed", "ruled_out", "unknown")
MIN_OS_ACCURACY = 85  # an nmap OS guess below this (or with none recorded) is not confident enough to auto-close a finding

# The operating-system families the rule compares. A flaw's platforms and a host's OS are each folded to one of these; anything that does
# not fold to one is ignored (it cannot rule a match out or in). Order matters only for readability.
FAMILIES = ("windows", "macos", "linux", "freebsd", "openbsd", "netbsd", "solaris", "android", "ios", "aix", "hpux")
# A patance of substrings, tested in order, that name each family in a platform string, a host OS guess or a CPE field. Lower-cased first.
_FAMILY_TELLS = (
    ("windows", (r"\bwindows\b", r"\bwindows[_ ]?(?:server|nt|10|11|7|8|xp|vista|2k)", r"\bwin(?:32|64)\b", r"\bwin2k\b")),
    ("macos", (r"\bmac ?os\b", r"\bmacos\b", r"\bos ?x\b", r"\bdarwin\b", r"\bmac os x\b")),
    ("ios", (r"\biphone ?os\b", r"\bipados\b", r"\bwatchos\b", r"\btvos\b", r"\bios\b")),
    ("android", (r"\bandroid\b",)),
    ("freebsd", (r"\bfreebsd\b",)),
    ("openbsd", (r"\bopenbsd\b",)),
    ("netbsd", (r"\bnetbsd\b",)),
    ("solaris", (r"\bsolaris\b", r"\bsunos\b", r"\billumos\b")),
    ("aix", (r"\baix\b",)),
    ("hpux", (r"\bhp-?ux\b",)),
    # linux last: many distributions, and "linux" must not shadow a more specific BSD/Android tell above
    ("linux", (r"\blinux\b", r"\bdebian\b", r"\bubuntu\b", r"\bred ?hat\b", r"\brhel\b", r"\bcentos\b", r"\bfedora\b",
               r"\bsuse\b", r"\bsles\b", r"\balpine\b", r"\brocky\b", r"\balma\b", r"\bamazon linux\b", r"\boracle linux\b",
               r"\bgentoo\b", r"\barch linux\b", r"\bmint\b", r"\braspbian\b", r"\bkali\b")),
)
_FAMILY_RE = tuple((fam, re.compile("|".join(tells), re.IGNORECASE)) for fam, tells in _FAMILY_TELLS)
# Platform strings that name an architecture or "all", never an operating system: they carry no OS restriction on their own.
_ARCH_ONLY = re.compile(r"^(?:x86(?:[_-]?64)?|x64|amd64|arm(?:64|hf|v\d)?|aarch64|i[3-6]86|ppc(?:64(?:le)?)?|s390x?|mips\w*|riscv\d*"
                        r"|32[- ]?bit|64[- ]?bit|itanium|ia-?64|sparc\w*|all|any|n/a|\*|-)$", re.IGNORECASE)


def os_family(text):
    """The operating-system family a string names (a platform value, a host OS guess, a CPE OS token), or '' when it names none or only an
    architecture."""
    text = str(text or "").strip()
    if not text or _ARCH_ONLY.match(text):
        return ""
    for family, pattern in _FAMILY_RE:
        if pattern.search(text):
            return family
    return ""


def _cpe_os(cpe):
    """The operating-system family a CPE applicability statement restricts to, or '': an OS CPE (``cpe:2.3:o:microsoft:windows_10:...``)
    by its product, or an application CPE by its ``target_sw`` / ``target_hw`` (positions 9 and 10 after the part)."""
    text = str(cpe or "").strip().lower()
    if text.startswith("cpe:2.3:"):
        parts = text.split(":")[2:]
    elif text.startswith("cpe:/"):
        parts = text[5:].split(":")
    else:
        return ""
    if not parts:
        return ""
    if parts[0] == "o":  # an operating-system CPE: its vendor and product name the OS
        return os_family(" ".join(p for p in parts[1:3] if p and p not in ("*", "-")))
    if parts[0] == "a":  # an application CPE: target_sw (index 8) / target_hw (index 9) may pin the OS it runs on
        for idx in (8, 9):
            if len(parts) > idx and parts[idx] not in ("*", "-", ""):
                fam = os_family(parts[idx])
                if fam:
                    return fam
    return ""


def required_os(cve):
    """``(families, modules, basis)``: the operating-system families the CVE's advisory restricts the flaw to (empty set when it names
    none, which is the common case), the sub-component modules it names (a precondition a remote scan cannot read), and a short human basis.

    Read from the CVE's own stored ``affected`` (``platforms`` and the applicability ``cpes`` kept by convert_affected, and the
    ``os_platform`` product class). A restriction is only returned when every operating-system signal across the advisory agrees on a bounded
    set of families: a record that names Windows *and* Linux, or names only an architecture, restricts nothing."""
    from cveFeed.correlation import clean_affected
    from cveFeed import detection_classes as dc
    affected = clean_affected(getattr(cve, "affected", None))
    text = f"{getattr(cve, 'title', '') or ''} {getattr(cve, 'original_description', '') or getattr(cve, 'summary', '') or ''}"
    families, modules, signals = set(), [], []
    for item in affected:
        if not isinstance(item, dict):
            continue
        for value in item.get("platforms") or []:
            fam = os_family(value)
            if fam:
                families.add(fam)
                signals.append(str(value)[:60])
        for cpe in item.get("cpes") or []:
            fam = _cpe_os(cpe)
            if fam:
                families.add(fam)
        for mod in item.get("modules") or []:
            mod = str(mod or "").strip()[:80]
            if mod and mod not in modules:
                modules.append(mod)
        cls, _eco = dc.classify(item, text)
        if cls == "os_platform":
            fam = os_family(item.get("product") or "")
            if fam:
                families.add(fam)
                signals.append(str(item.get("product"))[:60])
    basis = ", ".join(dict.fromkeys(signals))[:200]
    return families, modules[:12], basis


def host_os(sub):
    """``(family, detail, confident)``: the operating-system family of the host ``sub`` from its nmap OS guess, the guess in words, and
    whether it is confident enough to rule a finding out (``os_accuracy`` at least ``MIN_OS_ACCURACY``). ('', '', False) when no address of
    the host carries a usable guess. The strongest (most accurate) guess that folds to a family wins."""
    best = ("", "", False, -1)
    try:
        ips = sub.ip_addresses.all()
    except Exception:
        return "", "", False
    for ip in ips:
        guess = (getattr(ip, "os_guess", "") or "").strip()
        if not guess:
            continue
        fam = os_family(guess)
        if not fam:
            continue
        acc = getattr(ip, "os_accuracy", None)
        acc = acc if isinstance(acc, (int, float)) and not isinstance(acc, bool) else -1
        if acc > best[3]:
            best = (fam, guess[:120], acc >= MIN_OS_ACCURACY, acc)
    return best[0], best[1], best[2]


def assess(required, modules, host_family, host_detail, confident, basis=""):
    """The platform precondition state (pure). ``required`` is the set of OS families the advisory restricts to (``required_os``), ``modules``
    the sub-components it names; ``host_family`` / ``host_detail`` / ``confident`` describe the host's own OS (``host_os``). Returns
    ``{'feature', 'label', 'state', 'required', 'host', 'detail', 'why'}`` or None when there is no platform precondition at all."""
    if not required and not modules:
        return None
    req = sorted(required)
    out = {"feature": FEATURE, "label": LABEL, "required": req, "host": host_family, "detail": host_detail, "state": "unknown", "why": ""}
    named = ", ".join(req) if req else ""
    if required:
        if not host_family or not confident:
            out["why"] = (f"the advisory names the operating system{'s' if len(req) > 1 else ''} the flaw is on ({named or basis}); the "
                          f"host's own operating system is {'not known' if not host_family else 'only a low-confidence guess'}, so the match "
                          "needs validation" + (f" (guessed {host_detail})" if host_family else ""))
            return out
        if host_family in required:
            out["state"] = "exposed"
            out["why"] = f"the host runs {host_detail or host_family}, which the advisory names; the operating system is not a reason to rule it out"
            return out
        out["state"] = "ruled_out"
        out["why"] = (f"the advisory names only {named}, and this host runs {host_detail or host_family}: the flaw is not on this operating "
                      "system. This closes this candidate match only; a later reading that shows a named operating system reopens it.")
        return out
    # modules only: a sub-component precondition a remote scan cannot read -> always a needs-validation tag, never a rule-out
    out["why"] = (f"the advisory says the flaw is in the {', '.join(modules)} module{'s' if len(modules) > 1 else ''}; whether this host "
                  "loads it cannot be read from outside, so the match needs validation")
    return out


def preconditions_for(sub, cve):
    """The platform precondition of one CVE on one host, or None when the CVE states none."""
    required, modules, basis = required_os(cve)
    if not required and not modules:
        return None
    family, detail, confident = host_os(sub) if sub is not None else ("", "", False)
    return assess(required, modules, family, detail, confident, basis)


def preconditions(match):
    item = preconditions_for(getattr(match, "subdomain", None), getattr(match, "cve_entry", None))
    return item


def evidence_entry(item):
    """The ``evidence['preconditions']['platform']`` a match stores (the shape service_features uses: state, detail, boost), plus the OS
    fields the match page shows."""
    if not item:
        return {}
    return {FEATURE: {"state": item["state"], "detail": str(item.get("detail") or "")[:120], "boost": 0.0,
                      "required": item.get("required") or [], "host": item.get("host") or ""}}


CLOSED = "Closed automatically: precondition not met"  # correlation.PRECONDITION_CLOSED / service_features.CLOSED


def closure_reason(match):
    """The reason to close a match whose host's confident OS is not one the advisory names, or '' when the platform does not rule it out."""
    item = preconditions(match)
    if not item or item["state"] != "ruled_out":
        return ""
    return f"{CLOSED}: {item['why']}"
