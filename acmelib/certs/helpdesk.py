# -*- coding: utf-8 -*-
"""
The helpdesk: incidents in Jira Service Management raised by acme itself (1.0.152,
docs/helpdesk-jira.md - Settings → Helpdesk (Jira)).

What acme sees wrong - the alerts (alert_problems: the nodes, the database, the backups, the
disks..., and through HOOKS['alerts'] the certificates: expired, renewal failed, deployment
failed, a test failing, the agents) - becomes a ticket in Jira: a customer request of a service
desk (servicedeskapi) or a plain issue of a project (api/2), on Jira Cloud or Data Center. Each
problem has one ticket while it lasts; a comment when it is still there (as set); a comment and
a transition (as set) when it is over. Nothing is sent until it is switched on, and a new
installation starts in the trial: it says what it would send and sends nothing.

The helpdesk must never be flooded with false positives - every one of these is a setting:

    categories      each kind of problem on or off, the level it needs (only "bad", or "warn"
                    too), how long it must last first (delay), its priority, its own labels
    routing         rules by category, team, level and words: another service desk, request
                    type, project, issue type, priority, labels, assignee - the first that matches
    limits          at most N new tickets an hour and M a day (the rest wait, oldest first);
                    a storm - more than S new at once - one ticket that lists them all
    quiet hours     no new ticket then (only "bad" ones, as set)
    after a ticket  comment while it lasts every R hours (or never); when it is over: after it
                    has been gone for G minutes (a flapping one is not closed and opened again),
                    a comment and the transition named; the same problem back within W hours:
                    the same ticket, commented (reopened as set) - not a new one; a ticket a
                    person closed while the problem lasts is left closed until it is over
    exclusions      words or keys never sent; problems muted one by one (until a time or for good)
    dedupe          before a new ticket, Jira asked for an open one with the problem's label

The state (which problem has which ticket) is kept in meta 'helpdesk:state', the settings in
'helpdesk:config' (the token sealed), the last 400 actions in 'helpdesk:log' - replicated as
every row, so the other node takes over as it is. The work is done by the node that leads (the
renewer's scan calls tick) at most once a minute, in a thread of its own.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from acmelib import engine as E

CONFIG_KEY = 'helpdesk:config'
STATE_KEY = 'helpdesk:state'
LOG_KEY = 'helpdesk:log'
TOKEN_PLACE = 'helpdesk:token'
LOG_MOST = 400
TICK_EVERY_S = 60
_TICK = {'at': 0.0, 'busy': False}
_LOCK = threading.Lock()
SECRET_MASK = '••••••••'

# ---------------------------------------------------------------------------
# The categories: what kind of problem a key of the alerts is
# ---------------------------------------------------------------------------
# (id, title, what it is, icon, key prefixes, default {on, level, delay_min, priority})
CATEGORIES = [
    ('cert_expired', 'Certificate expired', 'A certificate (or the twin of a dual one) has run '
     'out and is still in use.', 'flag', ('mod:cert-expired:', 'mod:cert-alt-expired:'),
     {'on': True, 'level': 'bad', 'delay_min': 0, 'priority': 'Highest'}),
    ('cert_failed', 'Renewal failed', 'Renewing a certificate failed - it is tried again by '
     'itself; a ticket only when it keeps failing.', 'refresh',
     ('mod:cert-failed:', 'mod:cert-alt-failed:'),
     {'on': True, 'level': 'bad', 'delay_min': 240, 'priority': 'High'}),
    ('cert_expiring', 'Ending, not renewed by itself', 'A certificate ends within the days of '
     'the notices and nothing renews it - a person must.', 'clock', ('mod:cert-expiring:',),
     {'on': True, 'level': 'warn', 'delay_min': 0, 'priority': 'Medium'}),
    ('cert_deploy', 'Deployment failed', 'Putting a certificate on a target failed - tried again '
     'by itself; a ticket only when it keeps failing.', 'upload', ('mod:cert-deploy:',),
     {'on': True, 'level': 'bad', 'delay_min': 120, 'priority': 'High'}),
    ('cert_test', 'A test fails', 'A server does not serve what it should (an older version, '
     'another certificate, no answer). Tests of servers being restarted fail for a moment.',
     'pulse', ('mod:cert-test:',),
     {'on': False, 'level': 'bad', 'delay_min': 180, 'priority': 'Medium'}),
    ('agents', 'Target agents', 'An agent not heard from, its policy blocking a deployment, its '
     'clock off, its own certificate ending.', 'router', ('mod:agent-',),
     {'on': False, 'level': 'warn', 'delay_min': 120, 'priority': 'Medium'}),
    ('acme_own', 'acme\'s own certificates', 'The certificate of a node or of the VIP address '
     'ends soon, or its CA did not renew it.', 'lock', ('acme:', 'cert:'),
     {'on': True, 'level': 'warn', 'delay_min': 60, 'priority': 'High'}),
    ('cluster', 'Nodes and the cluster', 'A node not heard from, two nodes under one name, the '
     'VIP address, the replication, the clocks, a node in maintenance for long.', 'ethernet',
     ('node:', 'split:', 'vip:', 'repl', 'clash:', 'maint:', 'versions', 'time:', 'clock:'),
     {'on': True, 'level': 'bad', 'delay_min': 15, 'priority': 'Highest'}),
    ('database', 'The database', 'The database, its guard, the key that opens the sealed '
     'secrets, the external database servers.', 'db',
     ('db:', 'dbguard:', 'key:', 'mod:dbagent:', 'mod:dbserver:'),
     {'on': True, 'level': 'bad', 'delay_min': 10, 'priority': 'Highest'}),
    ('backups', 'Backups', 'A backup that did not run, did not reach the other machine, or could '
     'not be checked.', 'archive', ('backup:', 'rbackup:', 'rbverify:'),
     {'on': True, 'level': 'bad', 'delay_min': 60, 'priority': 'High'}),
    ('disks', 'Disks', 'A file system of a node filling up (or out of inodes).', 'chart',
     ('disk:',), {'on': True, 'level': 'bad', 'delay_min': 30, 'priority': 'High'}),
    ('security', 'Security', 'The security check, high security, SELinux.', 'shield',
     ('sec:', 'hisec', 'selinux:'),
     {'on': False, 'level': 'bad', 'delay_min': 60, 'priority': 'Medium'}),
    ('updates', 'Updates', 'An upgrade or a system update that failed, a restart waiting.',
     'download', ('upgrade:', 'osup:', 'reboot:'),
     {'on': False, 'level': 'bad', 'delay_min': 60, 'priority': 'Medium'}),
    ('delivery', 'Mail, SMS and logs', 'Mails that do not go, the SMS gateway, logs not reaching '
     'isemon or the SIEM, SNMP.', 'mail', ('mailq', 'sms:', 'ship:', 'snmp:'),
     {'on': False, 'level': 'bad', 'delay_min': 60, 'priority': 'Medium'}),
    ('directory', 'Directories', 'An Active Directory none of whose servers answers.', 'people',
     ('dir:',), {'on': False, 'level': 'bad', 'delay_min': 30, 'priority': 'High'}),
    ('manual', 'Things to do by hand', 'A step on a node that waits for a person (a command '
     'as root).', 'terminal', ('hand:',),
     {'on': False, 'level': 'bad', 'delay_min': 60, 'priority': 'Medium'}),
    ('other', 'Anything else', 'What acme sees wrong that is in none of the above.', 'bell', (),
     {'on': False, 'level': 'bad', 'delay_min': 60, 'priority': 'Medium'}),
]
CAT_IDS = [c[0] for c in CATEGORIES]
CAT_BY_ID = {c[0]: c for c in CATEGORIES}
LEVELS = ('bad', 'warn')
PRIORITIES = ('Highest', 'High', 'Medium', 'Low', 'Lowest')
VARIANTS = ('cloud', 'dc')
AUTHS = ('basic', 'bearer')
HOWS = ('request', 'issue')
ON_RESOLVE = ('comment_transition', 'comment', 'nothing')
COMMENT_PUBLIC = ('internal', 'public')


def category_of(key):
    k = str(key or '')
    for cid, _t, _w, _i, prefixes, _d in CATEGORIES:
        for p in prefixes:
            if k.startswith(p):
                return cid
    return 'other'


# ---------------------------------------------------------------------------
# The settings
# ---------------------------------------------------------------------------
def defaults():
    cats = {}
    for cid, _t, _w, _i, _p, d in CATEGORIES:
        cats[cid] = dict(d, repeat_h=0, resolve=True, labels=[])
    return {
        'on': False, 'trial': True,
        # the connection
        'variant': 'cloud', 'url': '', 'auth': 'basic', 'user': '', 'token': '',
        'verify_tls': True, 'ca_pem': '', 'proxy': False, 'timeout_s': 20,
        # what is made
        'how': 'request', 'servicedesk_id': '', 'request_type_id': '', 'on_behalf': '',
        'participants': [], 'project_key': '', 'issue_type': 'Incident',
        'priority_field': True, 'labels': ['acme'], 'key_label': True, 'components': [],
        'extra_fields': {}, 'assignee': '',
        # the words
        'lang': '', 'summary': '[acme] {title}', 'description': '{said}\n\n{howto}\n\n{facts}\n\n{details}\n\n{steps}\n\n{link}',
        'summary_cs': '[acme] {title}', 'description_cs': '{said}\n\n{howto}\n\n{facts}\n\n{details}\n\n{steps}\n\n{link}', 'summary_both': 'first',
        'format': 'plain', 'details': True, 'steps_lines': 40,
        # the whole log as an attachment of the ticket
        'attach_log': True, 'attach_comments': False, 'attach_debug': False,
        'attach_max_kb': 512,
        'comment_public': 'internal',
        # what is sent
        'categories': cats, 'routes': [],
        'exclude': [], 'muted': {},
        # the floods
        'per_hour': 6, 'per_day': 30, 'storm': 5, 'storm_window_min': 10,
        'quiet': {'on': False, 'from': 22, 'to': 7, 'weekend': False, 'bad_through': True},
        'repeat_h': 24, 'resolve_after_min': 30, 'on_resolve': 'comment_transition',
        'resolve_transition': 'Resolve', 'resolution': '', 'reopen_h': 24,
        'reopen_transition': '', 'leave_human_closed': True, 'dedupe': True,
        'respect_maintenance': True, 'site_tag': '',
    }


def _jl(raw, default):
    try:
        got = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError:
        return default
    return got if isinstance(got, type(default)) else default


def config_raw(store):
    """The settings as kept (the token sealed) merged over the defaults."""
    got = _jl(store.get_meta(CONFIG_KEY) or '{}', {})
    out = defaults()
    for k, v in got.items():
        if k == 'categories' and isinstance(v, dict):
            for cid, c in v.items():
                if cid in out['categories'] and isinstance(c, dict):
                    out['categories'][cid].update(c)
        elif k == 'quiet' and isinstance(v, dict):
            out['quiet'].update(v)
        elif k in out:
            out[k] = v
    return out


def config(store):
    """The settings with the token opened (for the work, never for the pages)."""
    c = config_raw(store)
    tok = c.get('token') or ''
    if tok:
        got = E.unseal_secret(tok, TOKEN_PLACE)
        c['token'] = got if isinstance(got, str) else ''
    return c


def public(store):
    """The settings as the pages and the command line see them - the token only said to be set."""
    c = config_raw(store)
    c['token_set'] = bool(c.get('token'))
    c['token'] = SECRET_MASK if c['token_set'] else ''
    c['ca_set'] = bool(str(c.get('ca_pem') or '').strip())
    return c


def _s(v, n=300):
    return str(v if v is not None else '').strip()[:n]


def _int(v, what, lo, hi):
    if isinstance(v, bool):
        raise ValueError('%s is a number' % what)
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise ValueError('%s is a number' % what)
    if not lo <= n <= hi:
        raise ValueError('%s is %d to %d' % (what, lo, hi))
    return n


def _words_list(v, most=40, n=120):
    if isinstance(v, str):
        v = [x for x in re.split(r'[\n,;]+', v)]
    if not isinstance(v, (list, tuple)):
        raise ValueError('a list is expected')
    out = []
    for x in v:
        x = _s(x, n)
        if x and x not in out:
            out.append(x)
    return out[:most]


LABEL_RE = re.compile(r'^[^\s]{1,100}\Z')
KEY_RE = re.compile(r'^[A-Z][A-Z0-9_]{0,49}\Z')
ID_RE = re.compile(r'^[0-9]{1,18}\Z')


def _labels(v):
    out = _words_list(v, 20, 100)
    for x in out:
        if not LABEL_RE.match(x):
            raise ValueError('a Jira label has no spaces: "%s"' % x[:60])
    return out


def clean(store, b):
    """Settings sent by the page or the command line, checked and merged over those kept:
    the stored form (the token sealed; a masked token keeps the one kept)."""
    if not isinstance(b, dict):
        raise ValueError('the settings are an object')
    cur = config_raw(store)
    c = json.loads(json.dumps(cur))
    for k in ('on', 'trial', 'verify_tls', 'proxy', 'priority_field', 'key_label',
              'leave_human_closed', 'dedupe', 'respect_maintenance'):
        if k in b:
            c[k] = bool(b[k])
    if 'variant' in b:
        if b['variant'] not in VARIANTS:
            raise ValueError('the Jira is cloud or dc (Data Center / Server)')
        c['variant'] = b['variant']
    if 'url' in b:
        u = _s(b['url'], 300).rstrip('/')
        if u and not re.match(r'^https?://[^\s/?#]+(:\d+)?(/[^\s?#]*)?\Z', u):
            raise ValueError('the address of Jira starts https:// - e.g. https://firm.atlassian.net '
                             'or https://jira.firm.cz/jira')
        c['url'] = u
    if 'auth' in b:
        if b['auth'] not in AUTHS:
            raise ValueError('signing in is basic (a user and an API token or password) or '
                             'bearer (a personal access token)')
        c['auth'] = b['auth']
    if 'user' in b:
        c['user'] = _s(b['user'], 200)
    if 'token' in b:
        t = str(b['token'] or '')
        if t and t != SECRET_MASK:
            if any(ord(ch) < 32 for ch in t) or len(t) > 4000:
                raise ValueError('the token has characters it cannot have')
            c['token'] = E.seal_secret(t.strip(), TOKEN_PLACE)
        elif not t:
            c['token'] = ''
    if 'ca_pem' in b:
        pem = str(b['ca_pem'] or '').strip()
        if pem and '-----BEGIN CERTIFICATE-----' not in pem:
            raise ValueError('the CA is a PEM certificate (-----BEGIN CERTIFICATE-----)')
        c['ca_pem'] = pem[:60000]
    if 'timeout_s' in b:
        c['timeout_s'] = _int(b['timeout_s'], 'the timeout', 3, 120)
    if 'how' in b:
        if b['how'] not in HOWS:
            raise ValueError('a ticket is a service desk request or a Jira issue')
        c['how'] = b['how']
    for k in ('servicedesk_id', 'request_type_id'):
        if k in b:
            v = _s(b[k], 20)
            if v and not ID_RE.match(v):
                raise ValueError('%s is a number' % k.replace('_', ' '))
            c[k] = v
    if 'project_key' in b:
        v = _s(b['project_key'], 50).upper()
        if v and not KEY_RE.match(v):
            raise ValueError('a project key is capital letters and digits (e.g. HD)')
        c['project_key'] = v
    for k, n in (('issue_type', 80), ('on_behalf', 200), ('assignee', 200),
                 ('resolve_transition', 80), ('resolution', 80), ('reopen_transition', 80),
                 ('site_tag', 40)):
        if k in b:
            c[k] = _s(b[k], n)
    if 'participants' in b:
        c['participants'] = _words_list(b['participants'], 20, 200)
    if 'labels' in b:
        c['labels'] = _labels(b['labels'])
    if 'components' in b:
        c['components'] = _words_list(b['components'], 10, 100)
    if 'extra_fields' in b:
        ef = b['extra_fields']
        if isinstance(ef, str):
            ef = ef.strip()
            try:
                ef = json.loads(ef) if ef else {}
            except ValueError as e:
                raise ValueError('the other fields are JSON - %s' % e)
        if not isinstance(ef, dict):
            raise ValueError('the other fields are a JSON object, e.g. {"customfield_10010": '
                             '{"id": "10200"}}')
        if len(json.dumps(ef)) > 20000:
            raise ValueError('the other fields are too long')
        c['extra_fields'] = ef
    if 'lang' in b:
        if b['lang'] not in ('', 'cs', 'en', 'both'):
            raise ValueError('the language is cs, en, both or empty (the alerts\' own)')
        c['lang'] = b['lang']
    for k in ('details', 'attach_log', 'attach_comments', 'attach_debug'):
        if k in b:
            c[k] = bool(b[k])
    if 'format' in b:
        if b['format'] not in ('plain', 'wiki'):
            raise ValueError('the format is plain or wiki (Jira wiki markup)')
        c['format'] = b['format']
    if 'summary_both' in b:
        if b['summary_both'] not in ('first', 'both'):
            raise ValueError('the summary of both languages is first or both')
        c['summary_both'] = b['summary_both']
    for k, lo, hi in (('steps_lines', 0, 500), ('attach_max_kb', 16, 10240)):
        if k in b:
            c[k] = _int(b[k], k.replace('_', ' '), lo, hi)
    for k, n in (('summary', 250), ('description', 8000), ('summary_cs', 250),
                 ('description_cs', 8000)):
        if k in b:
            v = str(b[k] or '').strip()
            if not v:
                raise ValueError('the %s cannot be empty' % k)
            c[k] = v[:n]
    if 'comment_public' in b:
        if b['comment_public'] not in COMMENT_PUBLIC:
            raise ValueError('a comment is internal or public')
        c['comment_public'] = b['comment_public']
    if 'categories' in b:
        cats = b['categories']
        if not isinstance(cats, dict):
            raise ValueError('the categories are an object')
        for cid, one in cats.items():
            if cid not in CAT_BY_ID or not isinstance(one, dict):
                raise ValueError('there is no category %s' % str(cid)[:40])
            t = c['categories'][cid]
            if 'on' in one:
                t['on'] = bool(one['on'])
            if 'level' in one:
                if one['level'] not in LEVELS:
                    raise ValueError('the level is bad or warn')
                t['level'] = one['level']
            if 'delay_min' in one:
                t['delay_min'] = _int(one['delay_min'], 'the delay', 0, 43200)
            if 'repeat_h' in one:
                t['repeat_h'] = _int(one['repeat_h'], 'the repeat', 0, 8760)
            if 'priority' in one:
                t['priority'] = _s(one['priority'], 60)
            if 'resolve' in one:
                t['resolve'] = bool(one['resolve'])
            if 'labels' in one:
                t['labels'] = _labels(one['labels'])
    if 'routes' in b:
        c['routes'] = _routes(b['routes'])
    if 'exclude' in b:
        c['exclude'] = _words_list(b['exclude'], 100, 200)
    if 'muted' in b:
        m = b['muted']
        if not isinstance(m, dict):
            raise ValueError('the muted problems are an object {key: until}')
        c['muted'] = {str(k)[:300]: float(v or 0) for k, v in list(m.items())[:500]}
    for k, lo, hi in (('per_hour', 0, 1000), ('per_day', 0, 10000), ('storm', 0, 1000),
                      ('storm_window_min', 1, 240), ('repeat_h', 0, 8760),
                      ('resolve_after_min', 0, 10080), ('reopen_h', 0, 8760)):
        if k in b:
            c[k] = _int(b[k], k.replace('_', ' '), lo, hi)
    if 'on_resolve' in b:
        if b['on_resolve'] not in ON_RESOLVE:
            raise ValueError('when it is over: comment_transition, comment or nothing')
        c['on_resolve'] = b['on_resolve']
    if 'quiet' in b:
        q = b['quiet']
        if not isinstance(q, dict):
            raise ValueError('the quiet hours are an object')
        for k in ('on', 'weekend', 'bad_through'):
            if k in q:
                c['quiet'][k] = bool(q[k])
        for k in ('from', 'to'):
            if k in q:
                c['quiet'][k] = _int(q[k], 'the hour', 0, 23)
    # what it needs to be switched on
    if c['on']:
        if not c['url']:
            raise ValueError('the address of Jira is needed first')
        if not c['token']:
            raise ValueError('the token (or the password) is needed first')
        if c['auth'] == 'basic' and not c['user']:
            raise ValueError('signing in with a token as basic needs the user (on Jira Cloud '
                             'the e-mail of the account)')
        if c['how'] == 'request' and not (c['servicedesk_id'] and c['request_type_id']):
            raise ValueError('a service desk request needs the service desk and its request '
                             'type (Load from Jira)')
        if c['how'] == 'issue' and not (c['project_key'] and c['issue_type']):
            raise ValueError('a Jira issue needs the project and the issue type')
    return c


def _routes(v):
    if not isinstance(v, list):
        raise ValueError('the routing is a list of rules')
    out = []
    for i, r in enumerate(v[:50]):
        if not isinstance(r, dict):
            raise ValueError('rule %d is an object' % (i + 1))
        cats = [x for x in (r.get('categories') or []) if x in CAT_BY_ID]
        lv = r.get('level') or ''
        if lv not in ('', 'bad', 'warn'):
            raise ValueError('rule %d: the level is bad, warn or any' % (i + 1))
        one = {'name': _s(r.get('name'), 80) or ('Rule %d' % (i + 1)),
               'on': r.get('on', True) is not False,
               'categories': cats, 'teams': _words_list(r.get('teams') or [], 50, 120),
               'level': lv, 'words': _s(r.get('words'), 200),
               'skip': bool(r.get('skip')),
               'servicedesk_id': _s(r.get('servicedesk_id'), 20),
               'request_type_id': _s(r.get('request_type_id'), 20),
               'project_key': _s(r.get('project_key'), 50).upper(),
               'issue_type': _s(r.get('issue_type'), 80), 'priority': _s(r.get('priority'), 60),
               'assignee': _s(r.get('assignee'), 200),
               'labels': _labels(r.get('labels') or []),
               'components': _words_list(r.get('components') or [], 10, 100)}
        for k in ('servicedesk_id', 'request_type_id'):
            if one[k] and not ID_RE.match(one[k]):
                raise ValueError('rule %d: %s is a number' % (i + 1, k.replace('_', ' ')))
        if one['project_key'] and not KEY_RE.match(one['project_key']):
            raise ValueError('rule %d: a project key is capital letters and digits' % (i + 1))
        out.append(one)
    return out


def save(store, b, by):
    c = clean(store, b)
    store.set_meta(CONFIG_KEY, json.dumps(c))
    words = 'the helpdesk (Jira) settings were changed by %s - %s' % (
        by, 'on' + (' in the trial (nothing is sent)' if c['trial'] else '') if c['on'] else 'off')
    store.add_event('settings', words, 'info', by)
    return public(store)


# ---------------------------------------------------------------------------
# The state and the log
# ---------------------------------------------------------------------------
def state(store):
    st = _jl(store.get_meta(STATE_KEY) or '{}', {})
    st.setdefault('tickets', {})      # key -> ticket info while it is open (or waits to close)
    st.setdefault('closed', {})       # key -> {ticket, closed_at} - for reopening within W h
    st.setdefault('made', [])         # times new tickets were made (the limits)
    st.setdefault('seen', {})         # key -> first seen (the delays)
    st.setdefault('storms', [])       # times a storm ticket was made
    return st


def _save_state(store, st):
    now = time.time()
    st['made'] = [t for t in st.get('made', []) if now - float(t) < 86400][-20000:]
    st['trial_made'] = [t for t in st.get('trial_made', []) if now - float(t) < 86400][-20000:]
    st['storms'] = [t for t in st.get('storms', []) if now - float(t) < 86400][-200:]
    st['closed'] = {k: v for k, v in st.get('closed', {}).items()
                    if now - float((v or {}).get('closed_at') or 0) < 30 * 86400}
    store.set_meta(STATE_KEY, json.dumps(st))


def log_rows(store, limit=200):
    return _jl(store.get_meta(LOG_KEY) or '[]', [])[:limit]


def _log(store, action, words, key='', ticket='', cat='', level='', url=''):
    rows = _jl(store.get_meta(LOG_KEY) or '[]', [])
    rows.insert(0, {'ts': time.time(), 'action': action, 'key': key, 'ticket': ticket,
                    'category': cat, 'level': level, 'words': str(words)[:600], 'url': url})
    store.set_meta(LOG_KEY, json.dumps(rows[:LOG_MOST]))


# ---------------------------------------------------------------------------
# Jira itself
# ---------------------------------------------------------------------------
class JiraError(Exception):
    def __init__(self, words, status=0, retry_after=0, body=''):
        Exception.__init__(self, words)
        self.status = status
        self.retry_after = retry_after
        self.body = body


def _said(st, body):
    """What Jira said, in a line: errorMessage(s), errors{field: msg}."""
    try:
        d = json.loads(body or '{}')
    except ValueError:
        d = None
    bits = []
    if isinstance(d, dict):
        if d.get('errorMessage'):
            bits.append(str(d['errorMessage']))
        for m in d.get('errorMessages') or []:
            bits.append(str(m))
        for k, m in (d.get('errors') or {}).items():
            bits.append('%s: %s' % (k, m))
        if d.get('message') and not bits:
            bits.append(str(d['message']))
    if not bits:
        txt = re.sub(r'<[^>]+>', ' ', str(body or ''))
        txt = ' '.join(txt.split())[:200]
        if txt:
            bits.append(txt)
    words = '; '.join(bits)[:500]
    what = {400: 'refused (400)', 401: 'not signed in (401) - the user or the token is wrong, '
            'or the token ran out', 403: 'not allowed (403) - the account lacks a permission '
            '(or the CAPTCHA of Data Center after wrong passwords)', 404: 'not found (404) - '
            'it is not there, or the account may not see it', 409: 'in conflict (409)',
            429: 'too many requests (429) - Jira limits the rate', 412: 'refused (412)'}.get(
        st, 'answered %s' % st)
    return what + (' - ' + words if words else '')


class Jira(object):
    """One Jira, Cloud or Data Center: the calls acme makes and nothing else."""

    def __init__(self, cfg):
        self.c = cfg
        self.base = str(cfg.get('url') or '').rstrip('/')
        if not self.base:
            raise JiraError('the address of Jira is not set')
        self.calls = []

    # -- the wire
    def _ctx(self):
        if not self.base.startswith('https://'):
            return None
        if not self.c.get('verify_tls', True):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx
        ctx = ssl.create_default_context()
        pem = str(self.c.get('ca_pem') or '').strip()
        if pem:
            ctx.load_verify_locations(cadata=pem)
        return ctx

    def _auth(self):
        tok = str(self.c.get('token') or '')
        if self.c.get('auth') == 'bearer':
            return 'Bearer ' + tok
        raw = ('%s:%s' % (self.c.get('user') or '', tok)).encode('utf-8')
        return 'Basic ' + base64.b64encode(raw).decode('ascii')

    def _open(self, req, timeout):
        ctx = self._ctx()
        host = urllib.parse.urlsplit(req.full_url).hostname or ''
        proxy = ''
        if self.c.get('proxy') and E.proxy_set() and not E.proxy_skips(host):
            proxy = E.proxy_full('try')
        handlers = [urllib.request.ProxyHandler({'http': proxy, 'https': proxy} if proxy else {})]
        if ctx is not None:
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        return urllib.request.build_opener(*handlers).open(req, timeout=timeout)

    def call(self, method, path, body=None, ok=(200, 201, 204), query=None):
        url = self.base + path
        if query:
            url += '?' + urllib.parse.urlencode(query)
        data = None if body is None else json.dumps(body).encode('utf-8')
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header('Accept', 'application/json')
        req.add_header('Authorization', self._auth())
        req.add_header('User-Agent', 'acme-helpdesk/1')
        if data is not None:
            req.add_header('Content-Type', 'application/json')
        timeout = float(self.c.get('timeout_s') or 20)
        t0 = time.time()
        st, raw, rid = 0, b'', ''
        try:
            resp = self._open(req, timeout)
            st = resp.status
            rid = resp.headers.get('X-AREQUESTID') or ''
            raw = resp.read(4 * 1024 * 1024)
        except urllib.error.HTTPError as e:
            st = e.code
            rid = (e.headers.get('X-AREQUESTID') if e.headers else '') or ''
            try:
                raw = e.read(1024 * 1024)
            except Exception:                           # noqa: BLE001
                raw = b''
            ra = 0
            try:
                ra = int(float((e.headers or {}).get('Retry-After') or 0))
            except (TypeError, ValueError):
                ra = 0
            self.calls.append({'method': method, 'path': path, 'status': st,
                               'ms': int(1000 * (time.time() - t0)), 'id': rid})
            if st not in ok:
                raise JiraError(_said(st, raw.decode('utf-8', 'replace')), st, ra,
                                raw.decode('utf-8', 'replace')[:2000])
        except (urllib.error.URLError, OSError, ssl.SSLError) as e:
            why = getattr(e, 'reason', None) or e
            self.calls.append({'method': method, 'path': path, 'status': 0,
                               'ms': int(1000 * (time.time() - t0)), 'id': ''})
            raise JiraError('Jira could not be reached (%s): %s' % (
                urllib.parse.urlsplit(self.base).hostname, why))
        else:
            self.calls.append({'method': method, 'path': path, 'status': st,
                               'ms': int(1000 * (time.time() - t0)), 'id': rid})
        if st not in ok:
            raise JiraError(_said(st, raw.decode('utf-8', 'replace')), st)
        if not raw:
            return {}
        try:
            return json.loads(raw.decode('utf-8'))
        except ValueError:
            raise JiraError('Jira answered with something that is not JSON - is %s its '
                            'address (with its context path on Data Center)?' % self.base, st)

    # -- what it is
    def server_info(self):
        return self.call('GET', '/rest/api/2/serverInfo')

    def myself(self):
        return self.call('GET', '/rest/api/2/myself')

    def service_desks(self):
        out, start = [], 0
        while True:
            d = self.call('GET', '/rest/servicedeskapi/servicedesk',
                          query={'start': start, 'limit': 50})
            vals = d.get('values') or []
            out += [{'id': str(v.get('id')), 'key': v.get('projectKey') or '',
                     'name': v.get('projectName') or ''} for v in vals]
            if d.get('isLastPage', True) or not vals or len(out) > 500:
                return out
            start += len(vals)

    def request_types(self, sd):
        out, start = [], 0
        while True:
            d = self.call('GET', '/rest/servicedeskapi/servicedesk/%s/requesttype' % sd,
                          query={'start': start, 'limit': 50})
            vals = d.get('values') or []
            out += [{'id': str(v.get('id')), 'name': v.get('name') or '',
                     'about': v.get('description') or ''} for v in vals]
            if d.get('isLastPage', True) or not vals or len(out) > 500:
                return out
            start += len(vals)

    def request_fields(self, sd, rt):
        d = self.call('GET', '/rest/servicedeskapi/servicedesk/%s/requesttype/%s/field' % (sd, rt))
        return [{'id': f.get('fieldId'), 'name': f.get('name') or '',
                 'required': bool(f.get('required')),
                 'values': [{'id': str(v.get('value')), 'name': v.get('label') or ''}
                            for v in (f.get('validValues') or [])][:50]}
                for f in d.get('requestTypeFields') or []]

    def projects(self):
        d = self.call('GET', '/rest/api/2/project')
        return [{'key': p.get('key'), 'name': p.get('name') or '', 'id': str(p.get('id'))}
                for p in (d if isinstance(d, list) else [])][:500]

    def issue_types(self, project):
        try:
            d = self.call('GET', '/rest/api/2/project/%s' % urllib.parse.quote(project, safe=''))
            got = d.get('issueTypes') or []
        except JiraError:
            got = self.call('GET', '/rest/api/2/issuetype') or []
        return [{'id': str(t.get('id')), 'name': t.get('name') or ''}
                for t in got if not t.get('subtask')][:200]

    def priorities(self):
        d = self.call('GET', '/rest/api/2/priority')
        return [{'id': str(p.get('id')), 'name': p.get('name') or ''}
                for p in (d if isinstance(d, list) else [])][:50]

    # -- tickets
    def create(self, t):
        """{how, sd, rt, project, issue_type, summary, description, priority, labels,
        components, assignee, on_behalf, participants, extra} -> {key, id, url}."""
        if t['how'] == 'request':
            fv = {'summary': t['summary'], 'description': t['description']}
            if t.get('priority') and self.c.get('priority_field', True):
                fv['priority'] = {'name': t['priority']}
            if t.get('labels'):
                fv['labels'] = t['labels']
            if t.get('components'):
                fv['components'] = [{'name': n} for n in t['components']]
            fv.update(t.get('extra') or {})
            body = {'serviceDeskId': t['sd'], 'requestTypeId': t['rt'],
                    'requestFieldValues': fv}
            if t.get('on_behalf'):
                body['raiseOnBehalfOf'] = t['on_behalf']
            if t.get('participants'):
                body['requestParticipants'] = t['participants']
            try:
                d = self.call('POST', '/rest/servicedeskapi/request', body)
            except JiraError as e:
                # a request type without the priority, labels or components on its form: once
                # more without them (they are set on the issue after, where the account may)
                drop = [k for k in ('priority', 'labels', 'components') if k in fv]
                if e.status != 400 or not drop:
                    raise
                for k in drop:
                    fv.pop(k, None)
                d = self.call('POST', '/rest/servicedeskapi/request', body)
                self._after(d.get('issueKey'), t, drop)
            key = d.get('issueKey') or ''
            web = ((d.get('_links') or {}).get('web') or '') or self.browse(key)
            if t.get('assignee'):
                self._assign(key, t['assignee'])
            return {'key': key, 'id': str(d.get('issueId') or ''), 'url': web}
        fields = {'project': {'key': t['project']}, 'summary': t['summary'],
                  'description': t['description']}
        it = str(t.get('issue_type') or 'Task')
        fields['issuetype'] = {'id': it} if ID_RE.match(it) else {'name': it}
        if t.get('priority') and self.c.get('priority_field', True):
            fields['priority'] = {'name': t['priority']}
        if t.get('labels'):
            fields['labels'] = t['labels']
        if t.get('components'):
            fields['components'] = [{'name': n} for n in t['components']]
        if t.get('assignee'):
            fields['assignee'] = self._who(t['assignee'])
        fields.update(t.get('extra') or {})
        try:
            d = self.call('POST', '/rest/api/2/issue', {'fields': fields})
        except JiraError as e:
            drop = [k for k in ('priority', 'components', 'assignee') if k in fields]
            if e.status != 400 or not drop or not any(k in str(e) for k in drop):
                raise
            for k in drop:
                if k in str(e):
                    fields.pop(k, None)
            d = self.call('POST', '/rest/api/2/issue', {'fields': fields})
        key = d.get('key') or ''
        return {'key': key, 'id': str(d.get('id') or ''), 'url': self.browse(key)}

    def _who(self, who):
        who = str(who)
        if self.c.get('variant') == 'cloud':
            return {'accountId': who}
        return {'name': who}

    def _assign(self, key, who):
        try:
            self.call('PUT', '/rest/api/2/issue/%s/assignee' % key, self._who(who))
        except JiraError as e:
            E.log_sparing('helpdesk-assign', 'the helpdesk: %s could not be assigned: %s'
                          % (key, e), 'warn', every=3600)

    def _after(self, key, t, what):
        """Priority, labels, components put on an issue made from a request whose form has no
        such fields - where the account may edit the issue; else left as they are."""
        if not key:
            return
        upd = {}
        if 'priority' in what and t.get('priority'):
            upd.setdefault('fields', {})['priority'] = {'name': t['priority']}
        if 'labels' in what and t.get('labels'):
            upd.setdefault('update', {})['labels'] = [{'add': x} for x in t['labels']]
        if 'components' in what and t.get('components'):
            upd.setdefault('update', {})['components'] = [{'add': {'name': n}}
                                                          for n in t['components']]
        if not upd:
            return
        try:
            self.call('PUT', '/rest/api/2/issue/%s' % key, upd)
        except JiraError as e:
            E.log_sparing('helpdesk-after', 'the helpdesk: %s keeps no %s (%s)' % (
                key, ', '.join(what), e), 'info', every=3600)

    def upload(self, path, name, data, extra=None):
        """A multipart POST of one file (X-Atlassian-Token: no-check)."""
        bound = '----acme%s' % hashlib.sha256(data[:4096] + name.encode()).hexdigest()[:24]
        body = b''.join([
            b'--' + bound.encode() + b'\r\n',
            ('Content-Disposition: form-data; name="file"; filename="%s"\r\n' % name).encode(),
            b'Content-Type: text/plain; charset=utf-8\r\n\r\n', data, b'\r\n',
            b'--' + bound.encode() + b'--\r\n'])
        req = urllib.request.Request(self.base + path, data=body, method='POST')
        req.add_header('Accept', 'application/json')
        req.add_header('Authorization', self._auth())
        req.add_header('X-Atlassian-Token', 'no-check')
        req.add_header('Content-Type', 'multipart/form-data; boundary=%s' % bound)
        t0 = time.time()
        try:
            resp = self._open(req, float(self.c.get('timeout_s') or 20) * 3)
            st, raw = resp.status, resp.read(1024 * 1024)
        except urllib.error.HTTPError as e:
            st, raw = e.code, (e.read(65536) if hasattr(e, 'read') else b'')
        except (urllib.error.URLError, OSError, ssl.SSLError) as e:
            raise JiraError('Jira could not be reached: %s' % (getattr(e, 'reason', None) or e))
        self.calls.append({'method': 'POST', 'path': path, 'status': st,
                           'ms': int(1000 * (time.time() - t0)), 'id': ''})
        if st not in (200, 201):
            raise JiraError(_said(st, raw.decode('utf-8', 'replace')), st)
        try:
            return json.loads(raw.decode('utf-8') or '{}')
        except ValueError:
            return {}

    def attach(self, key, name, data, how, sd=''):
        """A file on a ticket: a request's through the service desk (a temporary file, then
        the attachment - not public), else (or where that is refused) on the issue."""
        if how == 'request' and sd:
            try:
                d = self.upload('/rest/servicedeskapi/servicedesk/%s/attachTemporaryFile' % sd,
                                name, data)
                ids = [x.get('temporaryAttachmentId') for x in
                       (d.get('temporaryAttachments') or []) if x.get('temporaryAttachmentId')]
                if ids:
                    self.call('POST', '/rest/servicedeskapi/request/%s/attachment' % key,
                              {'temporaryAttachmentIds': ids,
                               'public': self.c.get('comment_public') == 'public'})
                    return True
            except JiraError as e:
                if e.status not in (400, 403, 404, 415):
                    raise
        self.upload('/rest/api/2/issue/%s/attachments' % key, name, data)
        return True

    def browse(self, key):
        return '%s/browse/%s' % (self.base, key) if key else ''

    def comment(self, key, words, how):
        public = self.c.get('comment_public') == 'public'
        if how == 'request':
            try:
                return self.call('POST', '/rest/servicedeskapi/request/%s/comment' % key,
                                 {'body': words, 'public': public})
            except JiraError as e:
                if e.status not in (400, 403, 404):
                    raise
        return self.call('POST', '/rest/api/2/issue/%s/comment' % key, {'body': words})

    def status(self, key):
        """{name, done} of an issue - done: its status's category is Done."""
        d = self.call('GET', '/rest/api/2/issue/%s' % key, query={'fields': 'status'})
        s = ((d.get('fields') or {}).get('status') or {})
        cat = ((s.get('statusCategory') or {}).get('key') or '')
        return {'name': s.get('name') or '', 'done': cat == 'done'}

    def transition(self, key, name, resolution='', words=''):
        """The transition named (or numbered) - False where the issue has none such now."""
        if not name:
            return False
        d = self.call('GET', '/rest/api/2/issue/%s/transitions' % key)
        want = str(name).strip().lower()
        tid = None
        for t in d.get('transitions') or []:
            if str(t.get('id')) == want or str(t.get('name') or '').strip().lower() == want or \
                    str(((t.get('to') or {}).get('name') or '')).strip().lower() == want:
                tid = str(t.get('id'))
                break
        if not tid:
            return False
        body = {'transition': {'id': tid}}
        if resolution:
            body['fields'] = {'resolution': {'name': resolution}}
        try:
            self.call('POST', '/rest/api/2/issue/%s/transitions' % key, body)
        except JiraError as e:
            if not resolution or e.status != 400:
                raise
            self.call('POST', '/rest/api/2/issue/%s/transitions' % key,
                      {'transition': {'id': tid}})
        return True

    def find_open(self, label):
        """The key of an open issue with this label, or ''."""
        jql = 'labels = "%s" AND statusCategory != Done ORDER BY created DESC' % label
        if self.c.get('variant') == 'cloud':
            d = self.call('GET', '/rest/api/3/search/jql',
                          query={'jql': jql, 'fields': 'status', 'maxResults': 1})
        else:
            d = self.call('GET', '/rest/api/2/search',
                          query={'jql': jql, 'fields': 'status', 'maxResults': 1})
        got = d.get('issues') or []
        return str(got[0].get('key') or '') if got else ''


# ---------------------------------------------------------------------------
# A problem as a ticket
# ---------------------------------------------------------------------------
def key_label(key, cfg=None):
    """A label of the problem (dedupe): acme-<12 hex of the key> (and the site's tag)."""
    tag = re.sub(r'[^a-z0-9]+', '-', str((cfg or {}).get('site_tag') or '').lower()).strip('-')
    h = hashlib.sha256(('%s|%s' % (tag, key)).encode('utf-8')).hexdigest()[:12]
    return 'acme-%s%s' % (tag + '-' if tag else '', h)


def _owner_of(store, key, cache):
    """The team a problem belongs to (a certificate's, a target's) - '' acme's own."""
    m = re.match(r'^mod:(cert-[a-z-]+|agent-[a-z]+):(\d+)\Z', str(key))
    if not m:
        return ''
    kind, ident = m.group(1), int(m.group(2))
    ck = (kind, ident)
    if ck in cache:
        return cache[ck]
    who = ''
    try:
        if kind == 'cert-deploy':
            who = store.db.value('SELECT c.owner FROM cert_deploys d JOIN certs c ON c.id = '
                                 'd.cert_id WHERE d.id = ?', (ident,), '') or ''
        elif kind == 'cert-test':
            who = store.db.value('SELECT c.owner FROM cert_checks k JOIN certs c ON c.id = '
                                 'k.cert_id WHERE k.id = ?', (ident,), '') or ''
        elif kind.startswith('agent-'):
            who = store.db.value('SELECT owner FROM cert_targets WHERE id = ?', (ident,), '') or ''
        else:
            who = store.db.value('SELECT owner FROM certs WHERE id = ?', (ident,), '') or ''
    except Exception:                                   # noqa: BLE001
        who = ''
    cache[ck] = str(who or '')
    return cache[ck]


def _teams_up(store, team, cache):
    """The team and every team above it (a rule for a unit takes the teams below it)."""
    if not team:
        return []
    if '_tree' not in cache:
        try:
            from acmelib.certs import teams as T
            cache['_tree'] = T.tree(store)
        except Exception:                               # noqa: BLE001
            cache['_tree'] = None
    tr = cache['_tree']
    out = [team.lower()]
    if tr is None:
        return out
    k = team.lower()
    seen = set()
    while k in getattr(tr, 'rows', {}) and k not in seen:
        seen.add(k)
        p = str(tr.rows[k].get('parent') or '').lower()
        if not p:
            break
        out.append(p)
        k = p
    return out


def route_of(cfg, p, team_chain):
    """The first rule that matches the problem - None: the general settings."""
    words = ('%s %s %s' % (p.get('title'), p.get('said'), p.get('key'))).lower()
    for r in cfg.get('routes') or []:
        if not r.get('on', True):
            continue
        if r.get('categories') and p['category'] not in r['categories']:
            continue
        if r.get('level') and p['level'] != r['level']:
            continue
        if r.get('teams') and not ({t.lower() for t in r['teams']} & set(team_chain)):
            continue
        if r.get('words') and str(r['words']).lower() not in words:
            continue
        return r
    return None


def _fill(tpl, v):
    out = str(tpl)
    for k, val in v.items():
        out = out.replace('{%s}' % k, str(val))
    return out


def site():
    import socket
    return str(E.CONFIG.get('site_name') or socket.gethostname())


def _tr(lang, words):
    return E.mail_tr(words, lang) if lang and lang != 'en' else words


HOWTO = {
    'cert_expired': 'Renew it now (Certificates → the certificate → Renew now) and deploy it; '
                    'then find out why it was not renewed in time - its last job is below and '
                    'attached.',
    'cert_failed': 'Read the last job (below and attached): what the CA answered or how the '
                   'validation went. Put the source or the validation right, then Renew now.',
    'cert_expiring': 'Nothing renews it by itself: renew it by hand, or switch on its automatic '
                     'renewal (its source must be able to issue it again).',
    'cert_deploy': 'The target refused it or could not be reached - the last job is below and '
                   'attached. Check the target\'s address, its sign-in and the device itself, '
                   'then Deploy now.',
    'cert_test': 'The server does not serve the current certificate: restart its service, or '
                 'check that every node behind the name got it (What happens on the target).',
    'agents': 'Check that acme-agent runs on the server and reaches acme (the agents\' port), '
              'and what its policy allows.',
    'acme_own': 'acme\'s own certificate: Settings → Certificates and TLS (or Automatic '
                'certificates).',
    'cluster': 'Check the node and the link between the nodes: Settings → High availability.',
    'database': 'Check the database: Settings → The database.',
    'backups': 'Check the backup destination and the last backup: Settings → Backups.',
    'disks': 'Free space on the node: Settings → Disks and logs.',
    'security': 'See Settings → High security and SELinux.',
    'updates': 'See Settings → Upgrades and maintenance, and System updates.',
    'delivery': 'Check mail, the SMS gateway and the log shipping: Settings → Mail, Codes by '
                'e-mail and SMS, isemon, Syslog and SIEM.',
    'directory': 'Check the directory\'s servers and acme\'s account in it: Settings → '
                 'Directories.',
    'manual': 'A step waits for a person on the node - the command is in the text above.',
    'other': 'Open acme at the link below.',
}
STEP_LINES = 40


def _when_of(ts):
    try:
        return time.strftime('%Y-%m-%d %H:%M', time.localtime(float(ts))) if ts else '-'
    except (TypeError, ValueError):
        return '-'


def _left_words(na, lang):
    if not na:
        return ''
    d = int((float(na) - time.time()) // 86400)
    if d < 0:
        return _tr(lang, 'expired {0} days ago').replace('{0}', str(-d))
    return _tr(lang, 'in {0} days').replace('{0}', str(d))


def _scrub(text_):
    try:
        t = E.scrub_secret(text_)
    except Exception:                                   # noqa: BLE001
        t = str(text_)
    # bearer tokens, basic credentials, private keys - never into a ticket
    t = re.sub(r'(?i)(authorization:\s*)(bearer|basic)\s+\S+', r'\1\2 ***', t)
    t = re.sub(r'-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----',
               '-----(a private key, left out)-----', t, flags=re.S)
    return t


def _job_lines(row, debug=False, most=None):
    steps = []
    try:
        steps = json.loads(row.get('steps') or '[]')
    except ValueError:
        steps = []
    out = []
    for st in steps:
        if not isinstance(st, (list, tuple)) or len(st) < 3:
            continue
        if st[1] == 'debug' and not debug:
            continue
        mark = {'ok': 'OK  ', 'warn': 'WARN', 'bad': 'FAIL', 'debug': 'dbg '}.get(st[1], '    ')
        out.append('%s %s %s' % (time.strftime('%H:%M:%S', time.localtime(float(st[0]))), mark,
                                 _scrub(st[2]).replace('\n', ' | ')))
    if most and len(out) > most:
        out = ['…'] + out[-most:]
    return out


def _cert_rows(store, cid, lang):
    c = store.db.row('SELECT id, name, names, issuer, challenge, key_type, key_type_alt, state, '
                     'not_after, auto_renew, owner, last_error, last_try, fails, serial, '
                     'version FROM certs WHERE id = ?', (cid,))
    if not c:
        return None, []
    names = ', '.join((json.loads(c.get('names') or '[]') or [])[:20]) if c.get('names') else ''
    rows = [(_tr(lang, 'Certificate'), c['name']), (_tr(lang, 'Names'), names),
            (_tr(lang, 'Source'), c.get('issuer') or '-'),
            (_tr(lang, 'Validation'), c.get('challenge') or '-'),
            (_tr(lang, 'Key'), (c.get('key_type') or '-') + (' + ' + c['key_type_alt']
                                                             if c.get('key_type_alt') else '')),
            (_tr(lang, 'State'), c.get('state') or '-'),
            (_tr(lang, 'Valid until'), '%s (%s)' % (_when_of(c.get('not_after')),
                                                     _left_words(c.get('not_after'), lang))
             if c.get('not_after') else '-'),
            (_tr(lang, 'Renews itself'), _tr(lang, 'yes') if int(c.get('auto_renew') or 0)
             else _tr(lang, 'no')),
            (_tr(lang, 'Version'), str(c.get('version') or '-')),
            (_tr(lang, 'Serial'), c.get('serial') or '-')]
    if c.get('last_error'):
        rows.append((_tr(lang, 'Last error'), _scrub(' '.join(str(c['last_error']).split()))[:600]))
    if c.get('fails'):
        rows.append((_tr(lang, 'Failed in a row'), str(c['fails'])))
    deps = store.db.rows('SELECT target, state, deployed_version, enabled FROM cert_deploys '
                         'WHERE cert_id = ? ORDER BY position, id', (cid,))
    if deps:
        rows.append((_tr(lang, 'Deployments'), '; '.join(
            '%s (%s%s)' % (d['target'], d.get('state') or '-',
                           (', v%s' % d['deployed_version']) if d.get('deployed_version') else '')
            for d in deps[:20])))
    return c, rows


def _target_rows(store, name, lang):
    t = store.db.row('SELECT name, kind, config, owner, enabled, last_ok, last_error FROM '
                     'cert_targets WHERE name = ?', (name,))
    if not t:
        return []
    rows = [(_tr(lang, 'Target'), t['name']),
            (_tr(lang, 'Kind'), _title_of_kind(t.get('kind'))),
            (_tr(lang, 'Where'), _where_of(t.get('config')) or '-')]
    if t.get('owner'):
        rows.append((_tr(lang, 'Its team'), t['owner']))
    return rows


def _title_of_kind(kind, family='target'):
    try:
        from acmelib.certs import store as ST
        return str(getattr(ST.registry().get(family, kind), 'title', '') or kind or '-')
    except Exception:                                   # noqa: BLE001
        return str(kind or '-')


def _where_of(cfg):
    try:
        from acmelib.certs import reports as RP
        return RP._where(cfg)
    except Exception:                                   # noqa: BLE001
        return ''


def context_of(store, key, lang, cfg=None, debug=False):
    """What is known around a problem, for a person who has to put it right:
    {details: [(label, value)], jobs: [job rows, newest first], howto}."""
    cfg = cfg or {}
    out = {'details': [], 'jobs': [], 'howto': _tr(lang, HOWTO.get(category_of(key), HOWTO['other']))}
    m = re.match(r'^mod:(cert-[a-z-]+|agent-[a-z]+):(\d+)\Z', str(key))
    try:
        if not m:
            return out
        kind, ident = m.group(1), int(m.group(2))
        if kind == 'cert-deploy':
            d = store.db.row('SELECT id, cert_id, target, state, deployed_version, last_try, '
                             'last_ok, last_error, fails, next_try FROM cert_deploys WHERE id = ?',
                             (ident,))
            if d:
                c, crows = _cert_rows(store, d['cert_id'], lang)
                out['details'] += _target_rows(store, d['target'], lang)
                out['details'] += [
                    (_tr(lang, 'Deployment'), '%s → %s' % (c['name'] if c else '?', d['target'])),
                    (_tr(lang, 'Version on it'), '%s / %s' % (d.get('deployed_version') or '-',
                                                              (c or {}).get('version') or '-')),
                    (_tr(lang, 'Last tried'), _when_of(d.get('last_try'))),
                    (_tr(lang, 'Last deployed'), _when_of(d.get('last_ok'))),
                    (_tr(lang, 'Failed in a row'), str(d.get('fails') or 0)),
                    (_tr(lang, 'Tried again'), _when_of(d.get('next_try')))]
                if d.get('last_error'):
                    out['details'].append((_tr(lang, 'Last error'),
                                           _scrub(' '.join(str(d['last_error']).split()))[:800]))
                out['details'] += [r for r in crows if r[0] in (
                    _tr(lang, 'Certificate'), _tr(lang, 'Names'), _tr(lang, 'Valid until'),
                    _tr(lang, 'Key'))]
                out['jobs'] = store.db.rows('SELECT id, ts, kind, ok, state, said, steps, target '
                                            'FROM cert_jobs WHERE deploy_id = ? ORDER BY ts DESC '
                                            'LIMIT 3', (ident,))
        elif kind == 'cert-test':
            k = store.db.row('SELECT cert_id, test, last_at, last_ok, last_state, last_said, '
                             'fails FROM cert_checks WHERE id = ?', (ident,))
            if k:
                t = store.db.row('SELECT kind, config FROM cert_tests WHERE name = ?',
                                 (k['test'],)) or {}
                out['details'] += [(_tr(lang, 'Test'), k['test']),
                                   (_tr(lang, 'Kind'), _title_of_kind(t.get('kind'), 'check')),
                                   (_tr(lang, 'Where'), _where_of(t.get('config')) or '-'),
                                   (_tr(lang, 'Result'), k.get('last_state') or '-'),
                                   (_tr(lang, 'What it said'),
                                    _scrub(' '.join(str(k.get('last_said') or '').split()))[:600]),
                                   (_tr(lang, 'Last run'), _when_of(k.get('last_at'))),
                                   (_tr(lang, 'Last worked'), _when_of(k.get('last_ok'))),
                                   (_tr(lang, 'Failed in a row'), str(k.get('fails') or 0))]
                _c, crows = _cert_rows(store, k['cert_id'], lang)
                out['details'] += crows
                out['jobs'] = store.db.rows('SELECT id, ts, kind, ok, state, said, steps, target '
                                            'FROM cert_jobs WHERE cert_id = ? ORDER BY ts DESC '
                                            'LIMIT 2', (k['cert_id'],))
        elif kind.startswith('agent-'):
            t = store.db.row('SELECT name FROM cert_targets WHERE id = ?', (ident,))
            if t:
                out['details'] += _target_rows(store, t['name'], lang)
                out['jobs'] = store.db.rows('SELECT id, ts, kind, ok, state, said, steps, target '
                                            'FROM cert_jobs WHERE target = ? ORDER BY ts DESC '
                                            'LIMIT 2', (t['name'],))
        else:
            _c, crows = _cert_rows(store, ident, lang)
            out['details'] += crows
            out['jobs'] = store.db.rows('SELECT id, ts, kind, ok, state, said, steps, target '
                                        'FROM cert_jobs WHERE cert_id = ? ORDER BY ts DESC '
                                        'LIMIT 3', (ident,))
    except Exception as e:                              # noqa: BLE001
        E.log_sparing('helpdesk-ctx', 'the helpdesk: what is known of %s: %s' % (key, e),
                      'warn', every=3600)
    return out


def _events_near(store, p, lang, most=80):
    """For a problem of the nodes: the warnings and faults of the last day (of its node)."""
    try:
        rows = store.db.rows("SELECT ts, kind, level, node, words FROM events WHERE ts > ? AND "
                             "level IN ('warn', 'bad', 'error') ORDER BY id DESC LIMIT 400",
                             (time.time() - 86400,))
    except Exception:                                   # noqa: BLE001
        return []
    node = p.get('node') or ''
    got = [r for r in rows if not node or (r.get('node') or '') in ('', node)][:most]
    return ['%s %-5s %-12s %s' % (time.strftime('%m-%d %H:%M:%S', time.localtime(float(r['ts']))),
                                  r.get('level') or '', (r.get('kind') or '')[:12],
                                  _scrub(' '.join(str(r.get('words') or '').split()))[:400])
            for r in reversed(got)]


def _langs(cfg):
    """The languages of a ticket: [('cs'|'en', summary tpl, description tpl)] - two for both."""
    lg = cfg.get('lang') or ''
    if lg == 'both':
        return [('cs', cfg.get('summary_cs') or cfg['summary'],
                 cfg.get('description_cs') or cfg['description']),
                ('en', cfg['summary'], cfg['description'])]
    if not lg:
        lg = E.alerts_lang()
    if lg == 'cs':
        return [('cs', cfg.get('summary_cs') or cfg['summary'],
                 cfg.get('description_cs') or cfg['description'])]
    return [('en', cfg['summary'], cfg['description'])]


def say_in(cfg, words):
    """A sentence of acme's (a comment) in the ticket's language(s)."""
    ls = [x[0] for x in _langs(cfg)]
    got = [_tr(lg, words) for lg in ls]
    return got[0] if len(got) == 1 or got[0] == got[1] else '%s\n%s' % (got[0], got[1])


def _table(rows, wiki):
    rows = [(a, b) for a, b in rows if b not in (None, '')]
    if not rows:
        return ''
    if wiki:
        return '\n'.join('||%s|%s|' % (a, str(b).replace('|', '/').replace('\n', ' '))
                         for a, b in rows)
    w = min(24, max(len(a) for a, _b in rows))
    return '\n'.join('%s %s' % ((a + ':').ljust(w + 1), b) for a, b in rows)


def _fill_lang(store, cfg, p, lg, tpl_sum, tpl_desc, route, team, ctx, wiki):
    cat = CAT_BY_ID[p['category']]
    link = E.alerts_link() + '#settings/' + str(p.get('pane') or 'alerts')
    level_words = _tr(lg, 'a fault') if p['level'] == 'bad' else _tr(lg, 'a warning')
    since = float(p.get('since') or time.time())
    dur = max(0, int(time.time() - since))
    dur_words = ('%d h %d min' % (dur // 3600, dur % 3600 // 60)) if dur >= 3600 else \
        '%d min' % (dur // 60)
    facts = _table([(_tr(lg, 'Category'), _tr(lg, cat[1])), (_tr(lg, 'Level'), level_words),
                    (_tr(lg, 'Node'), p.get('node') or '-'), (_tr(lg, 'Team'), team or '-'),
                    (_tr(lg, 'Since'), _when_of(since)), (_tr(lg, 'Lasts'), dur_words),
                    (_tr(lg, 'Site'), site()),
                    (_tr(lg, 'acme'), getattr(E, 'VERSION', '') or ''),
                    (_tr(lg, 'Problem'), p['key'])], wiki)
    c = ctx or {}
    det = _table(c.get('details') or [], wiki)
    nlines = int(cfg.get('steps_lines') or STEP_LINES)
    steps = ''
    jobs = c.get('jobs') or []
    if jobs and nlines:
        j = jobs[0]
        lines = _job_lines(j, cfg.get('attach_debug'), nlines)
        head = '%s #%s (%s, %s, %s)' % (_tr(lg, 'The last job'), j['id'], j.get('kind') or '',
                                       _when_of(j.get('ts')),
                                       _tr(lg, 'went well') if int(j.get('ok') or 0) else
                                       _tr(lg, 'failed'))
        body = '\n'.join(lines)
        steps = ('h4. %s\n{noformat}\n%s\n{noformat}' % (head, body)) if wiki else \
            '%s:\n%s' % (head, body)
    hd = (lambda t: 'h4. %s\n' % t) if wiki else (lambda t: '%s:\n' % t)
    title = _tr(lg, p.get('title') or p['key'])
    said = _tr(lg, p.get('said') or '') if p.get('said') else title
    v = {'title': title, 'said': said, 'node': p.get('node') or '-', 'level': level_words,
         'category': _tr(lg, cat[1]), 'key': p['key'], 'team': team or '-',
         'facts': (hd(_tr(lg, 'The problem')) + facts) if facts else '',
         'details': (hd(_tr(lg, 'What acme knows of it')) + det) if det else '',
         'steps': steps,
         'howto': (hd(_tr(lg, 'What to do')) + c.get('howto', '')) if c.get('howto') else '',
         'link': _tr(lg, 'Open in acme:') + ' ' + link, 'url': link,
         'since': _when_of(since), 'duration': dur_words, 'site': site(),
         'version': getattr(E, 'VERSION', '') or '', 'route': (route or {}).get('name') or ''}
    summary = ' '.join(_fill(tpl_sum, v).split())
    desc = _fill(tpl_desc, v)
    desc = re.sub(r'\n{3,}', '\n\n', desc).strip()
    return summary, desc


def attachment_of(store, cfg, p, ctx, tk):
    """The whole log of a problem as a text file: what the ticket says, what is known, every
    step of its last jobs (debug lines as set), the warnings of the last day for the nodes'."""
    out = ['acme - %s' % tk['summary'], '=' * 72, '',
           'Problem: %s' % p['key'], 'Site: %s' % site(), 'Made: %s' % _when_of(time.time()), '',
           tk['description'], '']
    jobs = (ctx or {}).get('jobs') or []
    for j in jobs:
        out += ['-' * 72, 'Job #%s  %s  %s  %s' % (j['id'], j.get('kind') or '',
                                                  _when_of(j.get('ts')),
                                                  'ok' if int(j.get('ok') or 0) else
                                                  (j.get('state') or 'failed')),
                _scrub(j.get('said') or ''), '-' * 72]
        out += _job_lines(j, cfg.get('attach_debug'))
        out.append('')
    if not jobs:
        ev = _events_near(store, p, 'en')
        if ev:
            out += ['-' * 72, 'Warnings and faults of the last 24 h', '-' * 72] + ev
    data = '\n'.join(out).encode('utf-8')
    most = int(cfg.get('attach_max_kb') or 512) * 1024
    if len(data) > most:
        data = data[:most] + b'\n... (cut at %d kB)\n' % (most // 1024)
    name = 'acme-%s-%s.log' % (re.sub(r'[^A-Za-z0-9]+', '-', p['key']).strip('-')[:60],
                               time.strftime('%Y%m%d-%H%M'))
    return name, data


def ticket_of(store, cfg, p, lang, route=None, team='', ctx=None):
    """What the ticket of a problem says and where it goes - in its language or in both."""
    cc = cfg['categories'][p['category']]
    r = route or {}
    wiki = cfg.get('format') == 'wiki'
    if ctx is None and cfg.get('details', True):
        ctx = context_of(store, p['key'], (_langs(cfg)[0][0]), cfg)
    sums, descs = [], []
    for lg, ts_, td in _langs(cfg):
        c2 = ctx
        if ctx is not None and len(_langs(cfg)) > 1:
            c2 = context_of(store, p['key'], lg, cfg) if cfg.get('details', True) else ctx
        s1, d1 = _fill_lang(store, cfg, p, lg, ts_, td, r, team, c2, wiki)
        sums.append(s1)
        descs.append(d1)
    summary = sums[0] if len(sums) == 1 or sums[0] == sums[1] else \
        (sums[0] if cfg.get('summary_both') != 'both' else '%s / %s' % (sums[0], sums[1]))
    desc = descs[0] if len(descs) == 1 else '%s\n\n----\n\n%s' % (descs[0], descs[1])
    labels = list(cfg.get('labels') or []) + list(cc.get('labels') or []) + \
        list(r.get('labels') or [])
    if cfg.get('key_label', True):
        labels.append(key_label(p['key'], cfg))
    seen = []
    for x in labels:
        if x not in seen:
            seen.append(x)
    return {'how': cfg['how'], 'sd': r.get('servicedesk_id') or cfg['servicedesk_id'],
            'rt': r.get('request_type_id') or cfg['request_type_id'],
            'project': r.get('project_key') or cfg['project_key'],
            'issue_type': r.get('issue_type') or cfg['issue_type'],
            'priority': r.get('priority') or cc.get('priority') or '',
            'labels': seen[:30], 'components': list(r.get('components') or
                                                    cfg.get('components') or []),
            'assignee': r.get('assignee') or cfg.get('assignee') or '',
            'on_behalf': cfg.get('on_behalf') or '', 'participants': cfg.get('participants') or [],
            'extra': cfg.get('extra_fields') or {}, 'summary': summary[:250],
            'description': desc[:30000], 'route': r.get('name') or '', '_ctx': ctx}


def _storm_ticket(cfg, ps, lang):
    lines = ['- %s%s' % (p.get('title') or p['key'], (' (%s)' % p['node']) if p.get('node')
                         else '') for p in ps[:60]]
    if len(ps) > 60:
        lines.append(_tr(lang, '...and more') + ' (%d)' % (len(ps) - 60))
    summary = '[acme] ' + _tr(lang, '{0} problems at once').replace('{0}', str(len(ps)))
    desc = '%s\n\n%s\n\n%s %s' % (
        _tr(lang, 'More problems began together than the storm limit lets through one by one - '
                  'often one cause (a network, a node, a CA). They are listed here; this ticket '
                  'is commented when they are over.'),
        '\n'.join(lines), _tr(lang, 'Open in acme:'), E.alerts_link() + '#settings/alerts')
    worst = 'bad' if any(p['level'] == 'bad' for p in ps) else 'warn'
    pr = 'Highest' if worst == 'bad' else 'High'
    labels = list(cfg.get('labels') or []) + ['acme-storm']
    return {'how': cfg['how'], 'sd': cfg['servicedesk_id'], 'rt': cfg['request_type_id'],
            'project': cfg['project_key'], 'issue_type': cfg['issue_type'], 'priority': pr,
            'labels': labels, 'components': list(cfg.get('components') or []),
            'assignee': cfg.get('assignee') or '', 'on_behalf': cfg.get('on_behalf') or '',
            'participants': cfg.get('participants') or [], 'extra': cfg.get('extra_fields') or {},
            'summary': summary[:250], 'description': desc, 'route': ''}


# ---------------------------------------------------------------------------
# The decisions
# ---------------------------------------------------------------------------
def in_quiet(cfg, now=None):
    q = cfg.get('quiet') or {}
    if not q.get('on'):
        return False
    t = time.localtime(now or time.time())
    if q.get('weekend') and t.tm_wday >= 5:
        return True
    a, b, h = int(q.get('from') or 0), int(q.get('to') or 0), t.tm_hour
    if a == b:
        return False
    return (a <= h < b) if a < b else (h >= a or h < b)


def _muted(cfg, key, now):
    until = (cfg.get('muted') or {}).get(key)
    if until is None:
        return False
    return float(until) == 0 or float(until) > now


def _excluded(cfg, p):
    text = ('%s %s %s' % (p.get('key'), p.get('title'), p.get('said'))).lower()
    for w in cfg.get('exclude') or []:
        if w and w.lower() in text:
            return w
    return ''


def plan(store, cfg, problems, st, now=None):
    """What each problem gets now: [{key, category, level, title, said, node, since, team,
    verdict, why, wait_s, ticket}] - verdict: ticket (there is one), make, wait, skip, off,
    held, quiet, muted. Nothing is sent here."""
    now = now or time.time()
    out = []
    cache = {}
    seen = st.get('seen') or {}
    for k, p in problems.items():
        cat = category_of(k)
        cc = cfg['categories'].get(cat) or {}
        team = _owner_of(store, k, cache)
        one = {'key': k, 'category': cat, 'level': p.get('level') or 'warn',
               'title': p.get('title') or k, 'said': p.get('said') or '', 'node': p.get('node') or '',
               'pane': p.get('pane') or '', 'since': float(seen.get(k) or now), 'team': team,
               'verdict': '', 'why': '', 'wait_s': 0, 'ticket': ''}
        t = (st.get('tickets') or {}).get(k)
        if t:
            one.update(verdict='ticket', ticket=t.get('ticket') or '', url=t.get('url') or '',
                       why='a ticket is open for it')
            out.append(one)
            continue
        if not cc.get('on'):
            one.update(verdict='off', why='its category is switched off')
        elif cc.get('level') == 'bad' and one['level'] != 'bad':
            one.update(verdict='off', why='only faults of this category make a ticket - this is '
                                          'a warning')
        elif _muted(cfg, k, now):
            one.update(verdict='muted', why='muted' + (
                ' until ' + time.strftime('%Y-%m-%d %H:%M', time.localtime(
                    float(cfg['muted'][k]))) if float(cfg['muted'][k]) else ' for good'))
        elif _excluded(cfg, one):
            one.update(verdict='skip', why='its words hold "%s" - never sent' % _excluded(cfg, one))
        else:
            chain = _teams_up(store, team, cache)
            r = route_of(cfg, one, chain)
            if r and r.get('skip'):
                one.update(verdict='skip', why='the rule "%s" leaves it out' % r['name'])
            else:
                one['route'] = r['name'] if r else ''
                wait = float(cc.get('delay_min') or 0) * 60 - (now - one['since'])
                if wait > 0:
                    one.update(verdict='wait', wait_s=int(wait),
                               why='it must last %d min first' % int(cc.get('delay_min') or 0))
                else:
                    one.update(verdict='make', why='due')
        out.append(one)
    return out


def _budget(cfg, st, now, trial=False):
    made = [float(t) for t in st.get('trial_made' if trial else 'made', [])]
    h = len([t for t in made if now - t < 3600])
    d = len([t for t in made if now - t < 86400])
    ph, pd = int(cfg.get('per_hour') or 0), int(cfg.get('per_day') or 0)
    left_h = (ph - h) if ph else 10 ** 6
    left_d = (pd - d) if pd else 10 ** 6
    return max(0, min(left_h, left_d)), h, d


def _cfg_ready(cfg):
    if not cfg.get('url') or not cfg.get('token'):
        return 'the connection is not set'
    if cfg['how'] == 'request' and not (cfg.get('servicedesk_id') and cfg.get('request_type_id')):
        return 'the service desk and its request type are not set'
    if cfg['how'] == 'issue' and not (cfg.get('project_key') and cfg.get('issue_type')):
        return 'the project and the issue type are not set'
    return ''


def _lang(cfg):
    return cfg.get('lang') or E.alerts_lang()


def run(store, now=None, problems=None, jira=None, force=False):
    """One turn: the problems now against the tickets - made, commented, closed (or, in the
    trial, only said). -> {made, commented, closed, held, said, trial, error}."""
    with _LOCK:
        return _run(store, now, problems, jira, force)


def _run(store, now, problems, jira, force):
    now = now or time.time()
    cfg = config(store)
    res = {'made': 0, 'commented': 0, 'closed': 0, 'held': 0, 'trial': bool(cfg['trial']),
           'error': '', 'said': []}
    if not cfg['on'] and not force:
        return res
    lang = _lang(cfg)
    st = state(store)
    if problems is None:
        problems = E.alert_problems(store, lang)
    # first seen (the delays count from when acme saw it, not from when it began)
    seen = st.setdefault('seen', {})
    for k in problems:
        seen.setdefault(k, now)
    for k in list(seen):
        if k not in problems and k not in st['tickets']:
            seen.pop(k, None)
    trial = bool(cfg['trial'])
    if not trial:
        # what the trial noted as made is no ticket: out of the trial, those are made for real
        for k in [k for k, t in st['tickets'].items() if t.get('ticket') == 'TRIAL']:
            st['tickets'].pop(k, None)
        st['closed'] = {k: v for k, v in st['closed'].items() if v.get('ticket') != 'TRIAL'}
    ready = _cfg_ready(cfg)
    if ready and not trial:
        st['last_error'] = ready
        _save_state(store, st)
        res['error'] = ready
        return res
    # Jira not asked again for a while after it failed (5 min, doubling to an hour)
    back = float(st.get('back_until') or 0)
    if not trial and back > now and not force:
        res['error'] = 'waiting after an error until %s' % time.strftime(
            '%H:%M', time.localtime(back))
        return res
    maint = cfg.get('respect_maintenance', True) and E.alerts_quiet_until(store) > now
    j = None

    def J():
        nonlocal j
        if j is None:
            j = jira or Jira(cfg)
        return j

    try:
        rows = plan(store, cfg, problems, st, now)
        # 1. tickets of problems still there: a comment every R hours
        for r in rows:
            if r['verdict'] != 'ticket':
                continue
            t = st['tickets'][r['key']]
            t.pop('gone_at', None)
            if t.get('storm'):
                continue
            cc = cfg['categories'].get(r['category']) or {}
            rep = int(cc.get('repeat_h') or 0) or int(cfg.get('repeat_h') or 0)
            if rep and now - float(t.get('said_at') or t.get('made_at') or now) >= rep * 3600 and \
                    not t.get('human_closed'):
                words = '%s\n%s: %s' % (
                    say_in(cfg, 'Still there.'), say_in(cfg, 'Since'),
                    time.strftime('%Y-%m-%d %H:%M', time.localtime(float(t.get('made_at') or now))))
                if r.get('said'):
                    words += '\n' + r['said']
                if trial:
                    _log(store, 'trial', 'would comment %s: still there' % t['ticket'], r['key'],
                         t['ticket'], r['category'], r['level'])
                else:
                    if _human_closed(J(), cfg, t):
                        t['human_closed'] = True
                        _log(store, 'left', '%s was closed in Jira while it lasts - left '
                             'closed until it is over' % t['ticket'], r['key'], t['ticket'],
                             r['category'], r['level'], t.get('url', ''))
                    else:
                        J().comment(t['ticket'], words, t.get('how') or cfg['how'])
                        if cfg.get('attach_log', True) and cfg.get('attach_comments'):
                            _attach(store, cfg, J(), t['ticket'], t.get('how') or cfg['how'],
                                    dict(problems[r['key']], key=r['key'], category=r['category'],
                                         since=r['since']), lang)
                        _log(store, 'comment', 'still there', r['key'], t['ticket'],
                             r['category'], r['level'], t.get('url', ''))
                        res['commented'] += 1
                t['said_at'] = now
        # 2. tickets whose problem is over: after G minutes gone, comment and transition
        gone_after = int(cfg.get('resolve_after_min') or 0) * 60
        storms = {}
        for k in list(st['tickets']):
            t = st['tickets'][k]
            if k in problems:
                continue
            t.setdefault('gone_at', now)
            if now - float(t['gone_at']) < gone_after:
                continue
            if t.get('storm'):
                storms.setdefault(t['ticket'], []).append(k)
                continue
            cat = t.get('category') or category_of(k)
            cc = cfg['categories'].get(cat) or {}
            _close(store, cfg, J, t, k, cc.get('resolve', True), lang, trial, res, now)
            st['tickets'].pop(k, None)
            st['closed'][k] = {'ticket': t['ticket'], 'url': t.get('url', ''),
                               'closed_at': now, 'how': t.get('how')}
        for tk, keys in storms.items():
            left = [k for k, t in st['tickets'].items() if t.get('ticket') == tk and
                    k not in keys]
            if left:
                continue
            t = st['tickets'][keys[0]]
            _close(store, cfg, J, t, 'storm', True, lang, trial, res, now)
            for k in keys:
                st['tickets'].pop(k, None)
        # 3. new tickets: the limits, the quiet hours, the storm
        due = [r for r in rows if r['verdict'] == 'make']
        if maint:
            for r in due:
                r.update(verdict='quiet', why='a node is in maintenance or upgraded - held')
            due = []
        if due and in_quiet(cfg, now):
            q = cfg['quiet']
            keep = [r for r in due if q.get('bad_through', True) and r['level'] == 'bad']
            for r in due:
                if r not in keep:
                    r.update(verdict='quiet', why='the quiet hours - it waits')
            due = keep
        due.sort(key=lambda r: (r['level'] != 'bad', r['since']))
        storm = int(cfg.get('storm') or 0)
        fresh = [r for r in due if now - r['since'] <= 60 * int(cfg.get('storm_window_min') or 10)
                 + 60 * int((cfg['categories'].get(r['category']) or {}).get('delay_min') or 0)]
        left, _h, _d = _budget(cfg, st, now, trial)
        if storm and len(fresh) > storm and left > 0:
            ps = sorted(fresh, key=lambda r: r['since'])
            tk = _storm_ticket(cfg, ps, lang)
            got = _make(store, cfg, J, tk, None, trial, res, now, st, lang,
                        words='%d problems at once' % len(ps))
            if got:
                for r in ps:
                    st['tickets'][r['key']] = {'ticket': got['key'], 'url': got['url'],
                                               'made_at': now, 'storm': True, 'how': cfg['how'],
                                               'category': r['category'], 'level': r['level'],
                                               'title': r['title']}
                    r.update(verdict='ticket', ticket=got['key'], why='in the storm ticket')
            due = [r for r in due if r not in fresh]
            left, _h, _d = _budget(cfg, st, now, trial)
        for r in due:
            if left <= 0:
                r.update(verdict='held', why='the limit of new tickets is reached - it waits')
                res['held'] += 1
                continue
            back = st['closed'].get(r['key'])
            reopen = int(cfg.get('reopen_h') or 0)
            if back and reopen and now - float(back.get('closed_at') or 0) < reopen * 3600:
                # the same problem back soon: the same ticket, commented (and reopened)
                if trial:
                    _log(store, 'trial', 'would comment (back) %s' % back['ticket'], r['key'],
                         back['ticket'], r['category'], r['level'])
                else:
                    try:
                        J().comment(back['ticket'], '%s\n%s' % (
                            say_in(cfg, 'It is back.'), r.get('said') or r['title']),
                            back.get('how') or cfg['how'])
                        if cfg.get('reopen_transition'):
                            J().transition(back['ticket'], cfg['reopen_transition'])
                        _log(store, 'reopen', 'back within %d h' % reopen, r['key'],
                             back['ticket'], r['category'], r['level'], back.get('url', ''))
                        res['commented'] += 1
                    except JiraError as e:
                        if e.status not in (403, 404):
                            raise
                        back = None
                if back:
                    st['tickets'][r['key']] = {'ticket': back['ticket'], 'url': back.get('url', ''),
                                               'made_at': now, 'said_at': now,
                                               'how': back.get('how') or cfg['how'],
                                               'category': r['category'], 'level': r['level'],
                                               'title': r['title']}
                    st['closed'].pop(r['key'], None)
                    r.update(verdict='ticket', ticket=back['ticket'])
                    continue
            route = None
            for x in cfg.get('routes') or []:
                if x.get('name') == r.get('route'):
                    route = x
                    break
            tk = ticket_of(store, cfg, dict(problems[r['key']], key=r['key'],
                                            category=r['category'], since=r['since']),
                           lang, route, r.get('team') or '')
            # dedupe: an open issue with its label (made before the state was lost)
            if cfg.get('dedupe', True) and cfg.get('key_label', True) and not trial:
                try:
                    have = J().find_open(key_label(r['key'], cfg))
                except JiraError as e:
                    have = ''
                    if e.status in (401, 0):
                        raise
                if have:
                    st['tickets'][r['key']] = {'ticket': have, 'url': J().browse(have),
                                               'made_at': now, 'said_at': now,
                                               'how': cfg['how'], 'category': r['category'],
                                               'level': r['level'], 'title': r['title']}
                    _log(store, 'found', 'an open issue had its label already - taken',
                         r['key'], have, r['category'], r['level'], J().browse(have))
                    r.update(verdict='ticket', ticket=have)
                    continue
            got = _make(store, cfg, J, tk, r, trial, res, now, st, lang)
            if got:
                st['tickets'][r['key']] = {'ticket': got['key'], 'url': got['url'],
                                           'made_at': now, 'said_at': now, 'how': cfg['how'],
                                           'category': r['category'], 'level': r['level'],
                                           'title': r['title'], 'route': tk.get('route')}
                r.update(verdict='ticket', ticket=got['key'])
            left -= 1
        st['back_until'] = 0
        st['fails'] = 0
        st['last_ok'] = now
        st['last_error'] = ''
    except JiraError as e:
        fails = int(st.get('fails') or 0) + 1
        st['fails'] = fails
        wait = e.retry_after or min(3600, 300 * (2 ** min(fails - 1, 4)))
        st['back_until'] = now + wait
        st['last_error'] = str(e)
        res['error'] = str(e)
        _log(store, 'error', str(e))
        if fails == 1 or fails % 6 == 0:
            store.add_event('helpdesk', 'the helpdesk (Jira) could not be reached or refused: %s'
                            % str(e)[:300], 'warn')
    st['checked'] = now
    _save_state(store, st)
    return res


def _human_closed(j, cfg, t):
    try:
        return j.status(t['ticket'])['done']
    except JiraError as e:
        if e.status == 404:
            return True
        raise


def _attach(store, cfg, j, key, how, p, lang, ctx=None, tk=None):
    """The whole log of the problem attached to its ticket - never failing the turn."""
    try:
        if ctx is None:
            ctx = context_of(store, p['key'], _langs(cfg)[0][0], cfg)
        if tk is None:
            tk = ticket_of(store, cfg, p, lang, None, p.get('team') or '', ctx)
        name, data = attachment_of(store, cfg, p, ctx, tk)
        j.attach(key, name, data, how, tk.get('sd') or cfg.get('servicedesk_id'))
        _log(store, 'attach', '%s (%d kB)' % (name, max(1, len(data) // 1024)), p['key'], key)
    except JiraError as e:
        _log(store, 'error', 'the log could not be attached to %s: %s' % (key, e), p['key'], key)
    except Exception as e:                              # noqa: BLE001
        E.log_sparing('helpdesk-attach', 'the helpdesk: the log of %s: %s' % (key, e), 'warn',
                      every=3600)


def _make(store, cfg, J, tk, r, trial, res, now, st, lang, words=''):
    key = r['key'] if r else 'storm'
    cat = r['category'] if r else ''
    lvl = r['level'] if r else ''
    if trial:
        _log(store, 'trial', 'would make: %s%s' % (tk['summary'], (' (rule %s)' % tk['route'])
                                                    if tk.get('route') else ''), key, '', cat, lvl)
        res['said'].append(tk['summary'])
        # in the trial the problem is noted as said, so it is not said again every minute
        st.setdefault('trial_made', []).append(now)
        return {'key': 'TRIAL', 'url': ''}
    got = J().create(tk)
    st.setdefault('made', []).append(now)
    if not r:
        st.setdefault('storms', []).append(now)
    res['made'] += 1
    _log(store, 'make', words or tk['summary'], key, got['key'], cat, lvl, got.get('url', ''))
    store.add_event('helpdesk', 'a ticket %s was raised in Jira: %s' % (got['key'], tk['summary']),
                    'info')
    if r and cfg.get('attach_log', True) and got.get('key'):
        _attach(store, cfg, J(), got['key'], tk['how'], dict(r, key=r['key']), lang,
                tk.get('_ctx'), tk)
    return got


def _close(store, cfg, J, t, key, resolve, lang, trial, res, now):
    how = cfg.get('on_resolve') or 'comment_transition'
    if how == 'nothing' or not resolve or t.get('ticket') == 'TRIAL':
        if t.get('ticket') == 'TRIAL':
            _log(store, 'trial', 'would close: over', key, '', t.get('category', ''),
                 t.get('level', ''))
        return
    if trial:
        _log(store, 'trial', 'would close %s: over' % t['ticket'], key, t['ticket'],
             t.get('category', ''), t.get('level', ''))
        return
    words = say_in(cfg, 'It is over - acme sees it no more.') + '\n%s: %s' % (
        say_in(cfg, 'Since'), time.strftime('%Y-%m-%d %H:%M', time.localtime(
            float(t.get('gone_at') or now))))
    try:
        if t.get('human_closed') or _human_closed(J(), cfg, t):
            _log(store, 'over', 'over - the ticket was closed in Jira already', key, t['ticket'],
                 t.get('category', ''), t.get('level', ''), t.get('url', ''))
            return
        J().comment(t['ticket'], words, t.get('how') or cfg['how'])
        did = False
        if how == 'comment_transition':
            did = J().transition(t['ticket'], cfg.get('resolve_transition') or '',
                                 cfg.get('resolution') or '')
        _log(store, 'close', 'over' + (' - moved to %s' % cfg.get('resolve_transition')
                                       if did else (' - commented (no transition "%s" there)'
                                                    % cfg.get('resolve_transition')
                                                    if how == 'comment_transition' else
                                                    ' - commented')),
             key, t['ticket'], t.get('category', ''), t.get('level', ''), t.get('url', ''))
        res['closed'] += 1
    except JiraError as e:
        if e.status == 404:
            _log(store, 'over', 'over - the ticket is gone from Jira', key, t['ticket'])
            return
        raise


# ---------------------------------------------------------------------------
# For the pages
# ---------------------------------------------------------------------------
def overview(store):
    cfg = config(store)
    st = state(store)
    lang = _lang(cfg)
    try:
        problems = E.alert_problems(store, lang)
    except Exception as e:                              # noqa: BLE001
        problems = {}
        E.log_sparing('helpdesk-view', 'the helpdesk: the alerts: %s' % e, 'warn', every=600)
    now = time.time()
    rows = plan(store, cfg, problems, st, now)
    left, h, d = _budget(cfg, st, now, bool(cfg.get('trial')))
    counts = {}
    for r in rows:
        counts[r['category']] = counts.get(r['category'], 0) + 1
    open_ = []
    for k, t in (st.get('tickets') or {}).items():
        open_.append(dict(t, key=k, gone=bool(t.get('gone_at')),
                          category=t.get('category') or category_of(k)))
    open_.sort(key=lambda t: -float(t.get('made_at') or 0))
    return {'config': public(store), 'problems': rows, 'tickets': open_[:300],
            'counts': counts, 'made_hour': h, 'made_day': d, 'left': left,
            'quiet_now': in_quiet(cfg, now),
            'maintenance': bool(cfg.get('respect_maintenance', True) and
                                E.alerts_quiet_until(store) > now),
            'last_ok': st.get('last_ok'), 'last_error': st.get('last_error') or '',
            'checked': st.get('checked'), 'back_until': st.get('back_until') or 0,
            'ready': _cfg_ready(cfg),
            'categories': [{'id': c[0], 'title': c[1], 'says': c[2], 'icon': c[3],
                            'prefixes': list(c[4])} for c in CATEGORIES],
            'priorities': list(PRIORITIES), 'log': log_rows(store, 60),
            'lead': True}


def connection_try(cfg_over=None, store=None):
    """Try the connection, step by step: [{step, ok, words, ms}] and what Jira is."""
    cfg = config(store) if store is not None else {}
    if cfg_over:
        for k, v in cfg_over.items():
            if k == 'token' and (not v or v == SECRET_MASK):
                continue
            cfg[k] = v
    steps, info = [], {}
    try:
        j = Jira(cfg)
    except JiraError as e:
        return {'ok': False, 'steps': [{'step': 'the address', 'ok': False, 'words': str(e)}],
                'info': {}}
    for name, fn in (('what Jira it is', j.server_info), ('who acme signs in as', j.myself)):
        t0 = time.time()
        try:
            d = fn()
            if name == 'what Jira it is':
                info.update(version=d.get('version') or '', kind=d.get('deploymentType') or '',
                            title=d.get('serverTitle') or '', base=d.get('baseUrl') or '')
                words = '%s %s%s' % (d.get('deploymentType') or 'Jira', d.get('version') or '',
                                     (' - ' + d['serverTitle']) if d.get('serverTitle') else '')
                kind = str(d.get('deploymentType') or '').lower()
                if kind and ((kind == 'cloud') != (cfg.get('variant') == 'cloud')):
                    words += ' - set as %s here' % ('Cloud' if cfg.get('variant') == 'cloud'
                                                    else 'Data Center')
            else:
                info.update(me=d.get('displayName') or d.get('name') or '',
                            account=d.get('accountId') or d.get('name') or '',
                            mail=d.get('emailAddress') or '')
                words = '%s%s' % (d.get('displayName') or d.get('name') or '?',
                                  (' <%s>' % d['emailAddress']) if d.get('emailAddress') else '')
            steps.append({'step': name, 'ok': True, 'words': words,
                          'ms': int(1000 * (time.time() - t0))})
        except JiraError as e:
            steps.append({'step': name, 'ok': False, 'words': str(e),
                          'ms': int(1000 * (time.time() - t0))})
            return {'ok': False, 'steps': steps, 'info': info}
    t0 = time.time()
    if cfg.get('how') == 'issue':
        try:
            ps = j.projects()
            info['projects'] = ps
            ok = not cfg.get('project_key') or any(p['key'] == cfg['project_key'] for p in ps)
            steps.append({'step': 'the projects', 'ok': ok, 'ms': int(1000 * (time.time() - t0)),
                          'words': '%d seen%s' % (len(ps), '' if ok else
                                                  ' - %s is not among them' % cfg['project_key'])})
        except JiraError as e:
            steps.append({'step': 'the projects', 'ok': False, 'words': str(e)})
    else:
        try:
            sds = j.service_desks()
            info['servicedesks'] = sds
            sd = str(cfg.get('servicedesk_id') or '')
            ok = not sd or any(x['id'] == sd for x in sds)
            steps.append({'step': 'the service desks', 'ok': ok,
                          'ms': int(1000 * (time.time() - t0)),
                          'words': '%d seen%s' % (len(sds), '' if ok else
                                                  ' - %s is not among them' % sd)})
            if sd and ok:
                t0 = time.time()
                rts = j.request_types(sd)
                info['request_types'] = rts
                rt = str(cfg.get('request_type_id') or '')
                ok = not rt or any(x['id'] == rt for x in rts)
                steps.append({'step': 'its request types', 'ok': ok,
                              'ms': int(1000 * (time.time() - t0)),
                              'words': '%d seen%s' % (len(rts), '' if ok else
                                                      ' - %s is not among them' % rt)})
        except JiraError as e:
            steps.append({'step': 'the service desks', 'ok': False, 'words': str(e)})
    return {'ok': all(s['ok'] for s in steps), 'steps': steps, 'info': info,
            'calls': j.calls}


def lookup(store, what, b):
    """What the pickers offer, read from Jira: servicedesks, request_types, fields, projects,
    issue_types, priorities."""
    cfg = config(store)
    for k, v in (b.get('config') or {}).items():
        if k == 'token' and (not v or v == SECRET_MASK):
            continue
        cfg[k] = v
    j = Jira(cfg)
    if what == 'servicedesks':
        return {'items': j.service_desks()}
    if what == 'request_types':
        return {'items': j.request_types(_s(b.get('servicedesk_id'), 20))}
    if what == 'fields':
        return {'items': j.request_fields(_s(b.get('servicedesk_id'), 20),
                                          _s(b.get('request_type_id'), 20))}
    if what == 'projects':
        return {'items': j.projects()}
    if what == 'issue_types':
        return {'items': j.issue_types(_s(b.get('project_key'), 50))}
    if what == 'priorities':
        return {'items': j.priorities()}
    raise ValueError('nothing to look up as %s' % what)


EXAMPLE_JOB = [[0, 'info', 'deploying www.example.com (version 4) to lb-web (ssh)'],
               [2, 'info', 'connecting to 10.0.0.15:22 as acme-deploy'],
               [12, 'bad', 'connection refused - nothing listens on 10.0.0.15:22'],
               [12, 'info', 'tried again in 30 min (3rd attempt)']]


def _examples(store):
    """A problem of each kind for the preview: a real certificate, deployment or test of this
    installation where there is one, else made up."""
    out = []
    def one(key, cat, title, level='bad', pane='certs'):
        out.append({'key': key, 'category': cat, 'level': level, 'title': title, 'said': '',
                    'node': '', 'pane': pane, 'since': time.time() - 3 * 3600, 'example': True})
    try:
        c = store.db.row('SELECT id, name FROM certs ORDER BY id LIMIT 1')
        d = store.db.row('SELECT d.id, d.target, c.name FROM cert_deploys d JOIN certs c ON '
                         'c.id = d.cert_id ORDER BY d.id LIMIT 1')
        k = store.db.row('SELECT k.id, k.test, c.name FROM cert_checks k JOIN certs c ON '
                         'c.id = k.cert_id ORDER BY k.id LIMIT 1')
    except Exception:                                   # noqa: BLE001
        c = d = k = None
    if d:
        one('mod:cert-deploy:%s' % d['id'], 'cert_deploy', 'deploying %s to %s failed: '
            'connection refused' % (d['name'], d['target']))
    else:
        one('mod:cert-deploy:0', 'cert_deploy', 'deploying www.example.com to lb-web failed: '
            'connection refused')
    if c:
        one('mod:cert-failed:%s' % c['id'], 'cert_failed', 'renewing the certificate %s failed: '
            'the CA refused the order (rateLimited)' % c['name'])
        one('mod:cert-expired:%s' % c['id'], 'cert_expired', 'the certificate %s has expired'
            % c['name'])
    if k:
        one('mod:cert-test:%s' % k['id'], 'cert_test', 'the test %s of %s fails: an older '
            'version is served' % (k['test'], k['name']))
    one('node:b', 'cluster', 'b is not heard from', pane='ha')
    one('disk:a:/var', 'disks', 'a: /var is 96 % full', pane='logs')
    return out


def sample(store, b=None, key=None):
    """The ticket a problem would make, as set now (the page's preview): the ticket, its log
    file (its name, size and text) and the problems to choose from."""
    cfg = config(store)
    if b:
        over = clean(store, dict(b, on=False))
        for k in ('summary', 'description', 'summary_cs', 'description_cs', 'summary_both',
                  'format', 'details', 'steps_lines', 'attach_log', 'attach_debug',
                  'attach_max_kb', 'labels', 'components', 'lang', 'categories',
                  'routes', 'key_label', 'site_tag', 'how', 'project_key', 'issue_type',
                  'servicedesk_id', 'request_type_id', 'assignee', 'extra_fields'):
            cfg[k] = over[k]
    lang = _lang(cfg)
    st = state(store)
    try:
        probs = E.alert_problems(store, lang)
    except Exception:                                   # noqa: BLE001
        probs = {}
    rows = plan(store, cfg, probs, st)
    choices = [{'key': r['key'], 'title': r['title'], 'category': r['category'],
                'level': r['level'], 'real': True} for r in rows]
    ex = _examples(store)
    choices += [{'key': e['key'], 'title': e['title'], 'category': e['category'],
                 'level': e['level'], 'real': False} for e in ex
                if e['key'] not in {c['key'] for c in choices}]
    pick = None
    if key:
        pick = next((r for r in rows if r['key'] == key), None)
        if pick is None:
            e = next((e for e in ex if e['key'] == key), None)
            if e:
                pick = dict(e)
    if pick is None:
        pick = next((r for r in rows if r['verdict'] in ('make', 'wait', 'ticket')), None) or \
            (dict(ex[0]) if ex else None)
    if pick.get('example'):
        p = dict(pick)
        team = _owner_of(store, p['key'], {})
    else:
        p = dict(probs[pick['key']], key=pick['key'], category=pick['category'],
                 since=pick['since'])
        team = pick.get('team') or ''
    chain = _teams_up(store, team, {})
    r = route_of(cfg, dict(p, title=p.get('title'), said=p.get('said', '')), chain)
    ctx = context_of(store, p['key'], _langs(cfg)[0][0], cfg) if cfg.get('details', True) \
        else None
    if ctx is not None and p['key'] == 'mod:cert-deploy:0':
        now = time.time() - 600
        ctx['details'] = [(_tr(_langs(cfg)[0][0], a), b) for a, b in (
            ('Target', 'lb-web'), ('Kind', 'Linux / Unix server (SSH)'), ('Where', '10.0.0.15:22'),
            ('Deployment', 'www.example.com → lb-web'), ('Version on it', '3 / 4'),
            ('Failed in a row', '3'), ('Last error', 'connection refused'))]
        ctx['jobs'] = [{'id': 1234, 'ts': now, 'kind': 'deploy', 'ok': 0, 'state': 'failed',
                        'said': 'connection refused', 'target': 'lb-web',
                        'steps': json.dumps([[now + a, lv, w] for a, lv, w in EXAMPLE_JOB])}]
    tk = ticket_of(store, cfg, p, lang, r, team, ctx)
    name, data = attachment_of(store, cfg, p, ctx, tk)
    tk.pop('_ctx', None)
    return {'ticket': tk, 'key': p['key'], 'choices': choices[:80],
            'attachment': {'on': bool(cfg.get('attach_log', True)), 'name': name,
                           'size': len(data), 'text': data.decode('utf-8', 'replace')[:20000]}}


def test_ticket(store, by):
    """A real ticket that says it is a test - made at once, whatever the limits, never in the
    trial's place."""
    cfg = config(store)
    why = _cfg_ready(cfg)
    if why:
        raise ValueError(why)
    lang = _lang(cfg)
    p = {'key': 'test:%d' % int(time.time()), 'category': 'other', 'level': 'warn',
         'title': _tr(lang, 'A test from acme - it can be closed'),
         'said': _tr(lang, 'acme can raise tickets here. Nothing is wrong.'), 'node': '',
         'pane': 'helpdesk', 'since': time.time()}
    tk = ticket_of(store, cfg, p, lang, None, '')
    tk['priority'] = ''
    tk['labels'] = [x for x in tk['labels'] if not x.startswith('acme-')] + ['acme-test']
    j = Jira(cfg)
    got = j.create(tk)
    _log(store, 'test', 'a test ticket by %s' % by, p['key'], got['key'], 'other', 'warn',
         got.get('url', ''))
    store.add_event('helpdesk', 'a test ticket %s was raised in Jira by %s' % (got['key'], by),
                    'info', by)
    return got


def mute(store, key, until, by):
    c = config_raw(store)
    m = dict(c.get('muted') or {})
    if until is None:
        m.pop(key, None)
        words = 'the helpdesk: %s is no longer muted (%s)' % (key, by)
    else:
        m[key] = float(until)
        words = 'the helpdesk: %s muted %s by %s' % (
            key, 'for good' if not until else 'until ' + time.strftime(
                '%Y-%m-%d %H:%M', time.localtime(float(until))), by)
    c['muted'] = m
    store.set_meta(CONFIG_KEY, json.dumps(c))
    store.add_event('settings', words, 'info', by)
    return m


def forget(store, key, by):
    """A problem's ticket forgotten here (Jira untouched): the next turn may make a new one."""
    st = state(store)
    t = st['tickets'].pop(key, None)
    st['closed'].pop(key, None)
    _save_state(store, st)
    if t:
        _log(store, 'forget', 'forgotten here by %s (Jira untouched)' % by, key, t.get('ticket', ''))
    return bool(t)


def tick(store, force=False, wait=False):
    """On the node that leads (the renewer's scan): at most once a minute, in a thread of its
    own. Never raises."""
    if _TICK['busy'] or (not force and time.time() - _TICK['at'] < TICK_EVERY_S):
        return
    _TICK['at'] = time.time()
    try:
        raw = store.get_meta(CONFIG_KEY)
    except Exception:                                   # noqa: BLE001
        return
    if not raw or not _jl(raw, {}).get('on'):
        return
    _TICK['busy'] = True

    def go():
        try:
            run(store)
        except Exception as e:                          # noqa: BLE001
            E.log_sparing('helpdesk', 'the helpdesk (Jira): %s' % e, 'warn', every=900)
        finally:
            _TICK['busy'] = False
    if wait:
        go()
    else:
        threading.Thread(target=go, name='acme-helpdesk', daemon=True).start()
