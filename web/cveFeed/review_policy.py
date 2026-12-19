"""Review policies at three levels (docs/AI-REVIEWER.md, "Review policies"): the server's (``ReviewerSettings.review_policy``), an
organization's and a project's (``ReviewPolicy``). The stages that call a finding real or a false positive (``ai_prompts.POLICY_STAGES``)
get all three that apply to the finding's project, each in its own marked section, most general first, and the model is told that the more
specific one wins (``ai_prompts.with_policies``). None of them can change the rules about data from hosts or the answer format.

What each answer was asked with is recorded as ``ids``: a short hash per layer (``{'server': ..., 'project': ...}``), kept on the stored
triage answer (``TriageVerdict``), on each finding review (``FindingReview``) and on each host review (``HostReview``). Each change of a policy
writes an audit row with the hash of its new text, so a hash on a verdict tells which text was in force.

The organization and project layers (``scoped_digest``) are part of what a triage answer and a finding review are keyed on
(``triage.describe``, ``reviewer.review_key``): a project with its own policy, or in an organization with one, never takes another project's
stored answer that was reached under other policies, and changing one of these two layers has that project's findings asked again (each
under the daily caps). A project with neither keeps exactly the keys it had. The server's layer is not part of any key: changing it applies to
the questions asked from then on (``rereview`` asks again where wanted).

Only a person changes a policy: an agent's request is refused (``save``), as it is for the server's (``settings_api.reviewer_put``)."""
import hashlib
import json
import time

from django.core.cache import cache
from django.db.models import Q

from cvengine import ai_prompts

LAYERS = tuple(name for name, _ in ai_prompts.POLICY_LAYERS)
DIGESTS_KEY = 'cvengine:review-policy:scoped'
DIGESTS_TTL = 300  # seconds; every save deletes it at once (``forget``), this only bounds a lost delete
LOCAL_TTL = 10  # seconds a process keeps the map without asking the cache: the key is read once per finding in long loops
_local = {'map': None, 'until': 0.0}
ID_LENGTH = 16


class PolicyError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status, self.message = status, message


def _hash(text):
    return hashlib.sha256(text.encode()).hexdigest()[:ID_LENGTH]


def server_text():
    from cveFeed.models import ReviewerSettings
    return ReviewerSettings.objects.order_by('pk').values_list('review_policy', flat=True).first() or ''


def scoped_texts(project_id):
    """``(organization policy, project policy)`` of ``project_id`` as stored ('' where none): one query."""
    from cveFeed.models import ReviewPolicy
    if not project_id:
        return '', ''
    org, own = '', ''
    for org_id, row_project, text in ReviewPolicy.objects.filter(Q(project_id=project_id) | Q(org__projects__pk=project_id)).values_list(
            'org_id', 'project_id', 'text'):
        if row_project:
            own = text or ''
        elif org_id:
            org = text or ''
    return org, own


def layers(project_id):
    """``{'server', 'organization', 'project'}`` -> the text of each policy that applies to ``project_id``, as it goes into a prompt; only
    the layers that are set."""
    org, own = scoped_texts(project_id)
    found = {'server': ai_prompts.applied_policy(server_text()), 'organization': ai_prompts.applied_policy(org),
             'project': ai_prompts.applied_policy(own)}
    return {name: text for name, text in found.items() if text}


def ids(found):
    """The record of ``found`` (``layers``'s answer): ``{layer: short hash of its text}``."""
    found = found if isinstance(found, dict) else {}
    return {name: _hash(ai_prompts.applied_policy(found.get(name))) for name in LAYERS if ai_prompts.applied_policy(found.get(name))}


def valid_ids(value):
    """``value`` if it is a record ``ids`` could have made (sent back by the reviewer container), else None."""
    if not isinstance(value, dict) or len(value) > len(LAYERS):
        return None
    for name, digest in value.items():
        if name not in LAYERS or not isinstance(digest, str) or len(digest) != ID_LENGTH or any(c not in '0123456789abcdef' for c in digest):
            return None
    return dict(value)


def _scoped_map():
    """``{project id: digest}`` of every project that has an organization or project policy (none: absent). Kept in the cache."""
    now = time.monotonic()
    if _local['map'] is not None and now < _local['until']:
        return _local['map']
    found = cache.get(DIGESTS_KEY)
    if found is None:
        from cveFeed.models import ReviewPolicy
        from dashboard.models import Project
        rows = list(ReviewPolicy.objects.values_list('org_id', 'project_id', 'text'))
        org_text = {org_id: ai_prompts.applied_policy(text) for org_id, project_id, text in rows if org_id}
        own_text = {project_id: ai_prompts.applied_policy(text) for org_id, project_id, text in rows if project_id}
        org_text = {k: v for k, v in org_text.items() if v}
        own_text = {k: v for k, v in own_text.items() if v}
        project_org = dict(Project.objects.filter(Q(pk__in=list(own_text)) | Q(org_id__in=list(org_text))).values_list('pk', 'org_id'))
        found = {}
        for project_id, org_id in project_org.items():
            pair = [org_text.get(org_id, ''), own_text.get(project_id, '')]
            if any(pair):
                found[project_id] = _hash(json.dumps(pair, separators=(',', ':')))
        cache.set(DIGESTS_KEY, found, DIGESTS_TTL)
    _local['map'], _local['until'] = found, now + LOCAL_TTL
    return found


def scoped_digest(project_id):
    """A short hash of the organization and project policies of ``project_id`` together; '' when it has neither (its keys are then the
    ones it always had)."""
    if not project_id:
        return ''
    return _scoped_map().get(int(project_id), '')


def forget():
    """Drop the kept map: a policy changed, or a project moved to another organization."""
    _local['map'], _local['until'] = None, 0.0
    cache.delete(DIGESTS_KEY)


def read(org=None, project=None):
    from cveFeed.models import ReviewPolicy
    row = ReviewPolicy.objects.filter(**({'org': org} if org is not None else {'project': project})).first()
    return {'review_policy': row.text if row else '', 'review_policy_max': ai_prompts.POLICY_MAX,
            'updated_at': row.updated_at.isoformat() if row else None,
            'id': _hash(ai_prompts.applied_policy(row.text)) if row and row.text else ''}


def check(value):
    """The text to store for ``value``, or a PolicyError: text only, within POLICY_MAX after cleaning, without anything shaped like a section
    marker."""
    if not isinstance(value, str):
        raise PolicyError(400, 'review_policy must be text (empty for none)')
    value = ai_prompts.clean_policy(value)
    if len(value) > ai_prompts.POLICY_MAX:
        raise PolicyError(400, f'the review policy is at most {ai_prompts.POLICY_MAX} characters (this one has {len(value)})')
    if ai_prompts.has_policy_marker(value):
        raise PolicyError(400, 'the review policy cannot contain a line like the markers cvENGINE puts around it ("=== BEGIN ... POLICY ===")')
    return value


def save(request, value, org=None, project=None):
    """Set (or, with '', remove) the policy of ``org`` or ``project`` for the person behind ``request``, who the caller has checked may
    administer it. An agent's request is refused, unless it changes nothing. Writes an audit row with the new text's hash."""
    from cveFeed.admin_api import audit
    from cveFeed.models import ReviewPolicy
    value = check(value)
    scope = {'org': org} if org is not None else {'project': project}
    row = ReviewPolicy.objects.filter(**scope).first()
    if value == (row.text if row else ''):
        return read(org=org, project=project)
    if getattr(request, 'via_agent', False):
        raise PolicyError(403, 'a review policy changes what the AI closes: only a person changes it, in Administration in the web interface')
    if value:
        ReviewPolicy.objects.update_or_create(**scope, defaults={'text': value, 'updated_by': request.user})
    else:
        ReviewPolicy.objects.filter(**scope).delete()
    forget()
    owner = org if org is not None else project.org
    target = f'organization {org.name}' if org is not None else f'project {project.name}'
    audit(request.user, 'review_policy.update', target, org=owner, layer='organization' if org is not None else 'project',
          policy_id=_hash(ai_prompts.applied_policy(value)) if value else '', length=len(value))
    return read(org=org, project=project)
