#!/usr/bin/env python3
"""The helpdesk: incidents in Jira raised by acme (1.0.152, docs/helpdesk-jira.md).

    python3 test/test_helpdesk.py
    ACME_SHOTS=DIR keeps the page's screenshots.

- Units (in this process, its own database, a Jira of its own on 127.0.0.1 - Cloud and Data
  Center shapes): the settings checked (the token sealed, never shown), the categories of the
  alerts, the trial (nothing sent), a request made once and never twice, the delays, the levels,
  muted, excluded, the routing (another request type, a team, left out), the limits (held), a
  storm as one ticket, the quiet hours, a comment while it lasts, closed when it has been over
  long enough (not when it flaps), back soon on the same ticket, a ticket a person closed left
  closed, dedupe by its label, a Jira issue on Data Center with a personal access token, a field
  a request type lacks, Jira refusing (it waits, an event), the connection tried step by step.
- Pages (Chromium, test/helpdesk_page.js): Settings → Helpdesk (Jira) in English and Czech,
  1400 and 390 px wide - no error, nothing wider than the page.
"""
import base64
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
try:
    import tmpclean  # noqa: F401,E402
except ImportError:
    from test import tmpclean  # noqa: F401,E402
import threading
import time
import unittest
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, ROOT)
TMP = tempfile.mkdtemp(prefix='acme-helpdesk-')
with open(os.path.join(TMP, 'config.json'), 'w') as f:
    f.write('{}')
_ENV_BEFORE = {k: os.environ.get(k) for k in ('ACME_CONFIG', 'ACME_STATE', 'ACME_RUN',
                                               'ACME_LOGDIR')}
os.environ.update(ACME_CONFIG=os.path.join(TMP, 'config.json'), ACME_STATE=TMP, ACME_RUN=TMP,
                  ACME_LOGDIR=TMP)
import acme  # noqa: E402
from acmelib import engine as E  # noqa: E402
from acmelib.certs import api as A  # noqa: E402,F401
from acmelib.certs import helpdesk as H  # noqa: E402
for _k, _v in _ENV_BEFORE.items():
    if _v is None:
        os.environ.pop(_k, None)
    else:
        os.environ[_k] = _v

STORE = acme.Storage(acme.open_db())
E.HA_STORE['store'] = STORE
E.sealing_key(make=True)
TOKEN = 'Jira-Token-Secret-42'


class Jira(object):
    """A Jira of its own: Cloud or Data Center, the calls acme makes."""

    def __init__(self):
        self.reset()

    def reset(self, variant='cloud'):
        self.variant = variant
        self.calls = []
        self.issues = {}
        self.n = 100
        self.fail = None               # (status, body) for every call
        self.no_priority = False       # a request type without the priority on its form
        self.done = set()              # issues a person closed
        self.labels_open = {}          # label -> key (the JQL search)
        self.auth_ok = None

    def handle(self, h, method):
        u = urllib.parse.urlsplit(h.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        n = int(h.headers.get('Content-Length') or 0)
        raw = h.rfile.read(n) if n else b''
        if 'multipart/form-data' in (h.headers.get('Content-Type') or ''):
            body = {'multipart': raw, 'xsrf': h.headers.get('X-Atlassian-Token')}
        else:
            body = json.loads(raw.decode('utf-8')) if raw else None
        auth = h.headers.get('Authorization') or ''
        self.calls.append({'method': method, 'path': u.path, 'query': q, 'body': body,
                           'auth': auth})
        if self.fail:
            return self.fail
        want = ('Basic ' + base64.b64encode(('jan@firm.test:' + TOKEN).encode()).decode()
                if self.variant == 'cloud' else 'Bearer ' + TOKEN)
        if auth != want:
            return 401, {'errorMessages': ['You are not authenticated']}
        p = u.path
        if p == '/rest/api/2/serverInfo':
            return 200, {'deploymentType': 'Cloud' if self.variant == 'cloud' else 'DataCenter',
                         'version': '1001.0.0' if self.variant == 'cloud' else '10.3.4',
                         'serverTitle': 'Firm Jira', 'baseUrl': 'x'}
        if p == '/rest/api/2/myself':
            return 200, {'displayName': 'acme robot', 'accountId': '5b10ac', 'name': 'acme',
                         'emailAddress': 'jan@firm.test'}
        if p == '/rest/servicedeskapi/servicedesk':
            return 200, {'size': 2, 'start': 0, 'limit': 50, 'isLastPage': True,
                         'values': [{'id': '10', 'projectKey': 'HD', 'projectName': 'Helpdesk'},
                                    {'id': '11', 'projectKey': 'NET', 'projectName': 'Network'}]}
        if p.startswith('/rest/servicedeskapi/servicedesk/') and p.endswith('/requesttype'):
            return 200, {'isLastPage': True, 'values': [
                {'id': '25', 'name': 'Incident', 'description': 'Something broke'},
                {'id': '26', 'name': 'Certificate problem', 'description': ''}]}
        if p == '/rest/servicedeskapi/request' and method == 'POST':
            fv = body['requestFieldValues']
            if self.no_priority and ('priority' in fv or 'labels' in fv):
                return 400, {'errorMessage': 'The field priority is not on the form',
                             'i18nErrorMessage': {}}
            self.n += 1
            key = 'HD-%d' % self.n
            self.issues[key] = {'via': 'request', 'body': body, 'comments': [],
                                'status': 'Open', 'labels': list(fv.get('labels') or [])}
            for lb in fv.get('labels') or []:
                self.labels_open[lb] = key
            return 201, {'issueId': str(self.n), 'issueKey': key,
                         '_links': {'web': 'http://portal/%s' % key}}
        if p == '/rest/api/2/issue' and method == 'POST':
            self.n += 1
            key = '%s-%d' % (body['fields']['project']['key'], self.n)
            self.issues[key] = {'via': 'issue', 'body': body, 'comments': [], 'status': 'Open',
                                'labels': list(body['fields'].get('labels') or [])}
            for lb in body['fields'].get('labels') or []:
                self.labels_open[lb] = key
            return 201, {'id': str(self.n), 'key': key}
        parts = p.split('/')
        if p.endswith('/attachTemporaryFile'):
            self.temp = body
            return 201, {'temporaryAttachments': [{'temporaryAttachmentId': 'tmp-1',
                                                   'fileName': 'x'}]}
        if p.startswith('/rest/servicedeskapi/request/') and p.endswith('/attachment'):
            self.issues[parts[4]].setdefault('files', []).append(self.temp['multipart'])
            return 201, {}
        if p.startswith('/rest/api/2/issue/') and p.endswith('/attachments'):
            self.issues[parts[5]].setdefault('files', []).append(body['multipart'])
            return 200, [{'id': '1'}]
        if p.startswith('/rest/servicedeskapi/request/') and p.endswith('/comment'):
            key = parts[4]
            if key not in self.issues:
                return 404, {'errorMessage': 'no such request'}
            self.issues[key]['comments'].append(('sd', body))
            return 201, {'id': '1'}
        if p.startswith('/rest/api/2/issue/') and p.endswith('/comment'):
            key = parts[5]
            if key not in self.issues:
                return 404, {'errorMessages': ['Issue does not exist']}
            self.issues[key]['comments'].append(('api', body))
            return 201, {'id': '1'}
        if p.startswith('/rest/api/2/issue/') and p.endswith('/transitions'):
            key = parts[5]
            if method == 'GET':
                return 200, {'transitions': [{'id': '761', 'name': 'Resolve this issue',
                                              'to': {'name': 'Resolved'}},
                                             {'id': '5', 'name': 'Resolve',
                                              'to': {'name': 'Resolved'}},
                                             {'id': '901', 'name': 'Reopen',
                                              'to': {'name': 'Open'}}]}
            t = body['transition']['id']
            self.issues[key]['status'] = 'Resolved' if t in ('5', '761') else 'Open'
            if t in ('5', '761'):
                self.done.add(key)
                for lb in self.issues[key]['labels']:
                    if self.labels_open.get(lb) == key:
                        self.labels_open.pop(lb)
            else:
                self.done.discard(key)
            self.issues[key].setdefault('moves', []).append(t)
            return 204, None
        if p.startswith('/rest/api/2/issue/') and len(parts) == 6 and method == 'GET':
            key = parts[5]
            if key not in self.issues:
                return 404, {'errorMessages': ['Issue does not exist']}
            done = key in self.done
            return 200, {'key': key, 'fields': {'status': {
                'name': 'Done' if done else 'Open',
                'statusCategory': {'key': 'done' if done else 'new'}}}}
        if p.startswith('/rest/api/2/issue/') and len(parts) == 6 and method == 'PUT':
            return 204, None
        if p in ('/rest/api/3/search/jql', '/rest/api/2/search'):
            want_api = '/rest/api/3/search/jql' if self.variant == 'cloud' else '/rest/api/2/search'
            if p != want_api:
                return 410, {'errorMessages': ['gone']}
            import re
            m = re.search(r'labels = "([^"]+)"', q.get('jql', ''))
            key = self.labels_open.get(m.group(1)) if m else None
            return 200, {'issues': [{'key': key}] if key and key not in self.done else []}
        if p == '/rest/api/2/project':
            return 200, [{'key': 'OPS', 'name': 'Operations', 'id': '3'}]
        if p.startswith('/rest/api/2/project/'):
            return 200, {'issueTypes': [{'id': '1', 'name': 'Incident'},
                                        {'id': '2', 'name': 'Sub', 'subtask': True}]}
        if p == '/rest/api/2/priority':
            return 200, [{'id': '1', 'name': 'Highest'}, {'id': '2', 'name': 'High'}]
        return 404, {'errorMessages': ['no %s %s here' % (method, p)]}


JIRA = Jira()


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _go(self, method):
        st, d = JIRA.handle(self, method)
        raw = b'' if d is None else json.dumps(d).encode()
        self.send_response(st)
        self.send_header('Content-Type', 'application/json')
        self.send_header('X-AREQUESTID', 'req-1')
        if st == 429:
            self.send_header('Retry-After', '120')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self._go('GET')

    def do_POST(self):
        self._go('POST')

    def do_PUT(self):
        self._go('PUT')


SRV = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
threading.Thread(target=SRV.serve_forever, daemon=True).start()
URL = 'http://127.0.0.1:%d' % SRV.server_address[1]


def P(level='bad', title='deploying shop to lb-web failed: connection refused', node='',
      pane='certs'):
    return {'level': level, 'node': node, 'title': title, 'said': '', 'pane': pane}


def cloud(**more):
    b = {'on': True, 'trial': False, 'variant': 'cloud', 'url': URL, 'auth': 'basic',
         'user': 'jan@firm.test', 'token': TOKEN, 'how': 'request', 'servicedesk_id': '10',
         'request_type_id': '25', 'resolve_after_min': 30, 'reopen_h': 24, 'repeat_h': 24,
         'per_hour': 6, 'per_day': 30, 'storm': 5, 'quiet': {'on': False}, 'routes': [],
         'exclude': [], 'muted': {}, 'lang': 'en'}
    cats = {c: {'on': True, 'level': 'warn', 'delay_min': 0, 'repeat_h': 0} for c in H.CAT_IDS}
    b['categories'] = cats
    b.update(more)
    return b


class Units(unittest.TestCase):
    def setUp(self):
        JIRA.reset()
        for k in (H.CONFIG_KEY, H.STATE_KEY, H.LOG_KEY):
            STORE.set_meta(k, '')
        E.CONFIG['alerts_url'] = 'https://acme.example.test/admin/'

    def setup(self, **more):
        H.save(STORE, cloud(**more), 'test')

    def test_settings_checked_and_token_sealed(self):
        with self.assertRaises(ValueError):
            H.clean(STORE, {'on': True})                # no address, no token
        with self.assertRaises(ValueError):
            H.clean(STORE, {'url': 'ftp://x'})
        with self.assertRaises(ValueError):
            H.clean(STORE, {'project_key': 'not a key'})
        with self.assertRaises(ValueError):
            H.clean(STORE, {'labels': ['two words']})
        with self.assertRaises(ValueError):
            H.clean(STORE, {'extra_fields': '{not json'})
        with self.assertRaises(ValueError):
            H.clean(STORE, cloud(servicedesk_id=''))
        self.setup()
        raw = STORE.get_meta(H.CONFIG_KEY)
        self.assertNotIn(TOKEN, raw)
        self.assertIn('sealed:', raw)
        pub = H.public(STORE)
        self.assertTrue(pub['token_set'])
        self.assertNotIn(TOKEN, json.dumps(pub))
        self.assertEqual(H.config(STORE)['token'], TOKEN)
        # the mask sent back keeps the token
        H.save(STORE, {'token': H.SECRET_MASK, 'per_hour': 3}, 'test')
        self.assertEqual(H.config(STORE)['token'], TOKEN)
        self.assertEqual(H.config(STORE)['per_hour'], 3)

    def test_categories(self):
        for k, c in (('mod:cert-expired:3', 'cert_expired'), ('mod:cert-deploy:9', 'cert_deploy'),
                     ('mod:cert-test:1', 'cert_test'), ('mod:agent-quiet:4', 'agents'),
                     ('node:b', 'cluster'), ('repl:behind', 'cluster'), ('disk:a:/', 'disks'),
                     ('backup:x', 'backups'), ('mod:dbagent:a', 'database'),
                     ('cert:node:a', 'acme_own'), ('acme:vip', 'acme_own'),
                     ('hand:3:a', 'manual'), ('weird', 'other')):
            self.assertEqual(H.category_of(k), c, k)

    def test_trial_sends_nothing(self):
        self.setup(trial=True)
        got = H.run(STORE, problems={'mod:cert-deploy:1': P()})
        self.assertEqual(got['made'], 0)
        self.assertEqual(JIRA.calls, [])
        self.assertEqual(len(got['said']), 1)
        self.assertEqual(H.log_rows(STORE)[0]['action'], 'trial')
        # said once, not every minute
        H.run(STORE, problems={'mod:cert-deploy:1': P()})
        self.assertEqual(len([r for r in H.log_rows(STORE) if r['action'] == 'trial']), 1)
        # out of the trial: made for real
        H.save(STORE, {'trial': False}, 'test')
        got = H.run(STORE, problems={'mod:cert-deploy:1': P()})
        self.assertEqual(got['made'], 1)

    def test_made_once_commented_closed_reopened(self):
        self.setup()
        t0 = time.time()
        pr = {'mod:cert-deploy:1': P()}
        got = H.run(STORE, problems=pr, now=t0)
        self.assertEqual(got['made'], 1, got)
        made = [c for c in JIRA.calls if c['path'] == '/rest/servicedeskapi/request']
        self.assertEqual(len(made), 1)
        fv = made[0]['body']['requestFieldValues']
        self.assertEqual(made[0]['body']['serviceDeskId'], '10')
        self.assertEqual(made[0]['body']['requestTypeId'], '25')
        self.assertIn('deploying shop to lb-web failed', fv['summary'])
        self.assertTrue(fv['summary'].startswith('[acme] '))
        self.assertIn('https://acme.example.test/admin/#settings/certs', fv['description'])
        self.assertIn(H.key_label('mod:cert-deploy:1', H.config(STORE)), fv['labels'])
        self.assertEqual(fv['priority'], {'name': 'High'})
        self.assertNotIn(TOKEN, json.dumps(made))
        # not twice
        H.run(STORE, problems=pr, now=t0 + 60)
        self.assertEqual(len([c for c in JIRA.calls if c['path'] ==
                              '/rest/servicedeskapi/request']), 1)
        key = list(JIRA.issues)[0]
        # still there after 24 h: a comment
        H.run(STORE, problems=pr, now=t0 + 25 * 3600)
        self.assertEqual(len(JIRA.issues[key]['comments']), 1)
        self.assertFalse(JIRA.issues[key]['comments'][0][1]['public'])
        # gone a moment (a flap): not closed
        H.run(STORE, problems={}, now=t0 + 26 * 3600)
        H.run(STORE, problems=pr, now=t0 + 26 * 3600 + 600)
        self.assertNotIn(key, JIRA.done)
        # gone for long enough: a comment and the transition
        H.run(STORE, problems={}, now=t0 + 27 * 3600)
        H.run(STORE, problems={}, now=t0 + 27 * 3600 + 31 * 60)
        self.assertIn(key, JIRA.done)
        self.assertEqual(JIRA.issues[key]['moves'], ['5'])
        self.assertEqual(H.log_rows(STORE)[0]['action'], 'close')
        # back within the day: the same ticket, commented - not a new one
        H.save(STORE, {'reopen_transition': 'Reopen'}, 'test')
        H.run(STORE, problems=pr, now=t0 + 30 * 3600)
        self.assertEqual(len(JIRA.issues), 1)
        self.assertEqual(JIRA.issues[key]['moves'], ['5', '901'])
        self.assertIn('It is back.', JIRA.issues[key]['comments'][-1][1]['body'])
        self.assertEqual(H.state(STORE)['tickets']['mod:cert-deploy:1']['ticket'], key)

    def test_delay_level_off_muted_excluded(self):
        cats = cloud()['categories']
        cats['cert_deploy'].update(delay_min=120)
        cats['cert_test'].update(on=False)
        cats['disks'].update(level='bad')
        self.setup(categories=cats, exclude=['staging'])
        t0 = time.time()
        pr = {'mod:cert-deploy:1': P(), 'mod:cert-test:2': P(), 'disk:a:/': P('warn', 'full'),
              'node:b': P('bad', 'b is not heard from - staging lab'),
              'backup:a': P('bad', 'no backup')}
        H.mute(STORE, 'backup:a', 0, 'test')
        rows = {r['key']: r for r in H.plan(STORE, H.config(STORE), pr, H.state(STORE), t0)}
        self.assertEqual(rows['mod:cert-deploy:1']['verdict'], 'wait')
        self.assertEqual(rows['mod:cert-test:2']['verdict'], 'off')
        self.assertEqual(rows['disk:a:/']['verdict'], 'off')
        self.assertEqual(rows['node:b']['verdict'], 'skip')
        self.assertEqual(rows['backup:a']['verdict'], 'muted')
        H.run(STORE, problems=pr, now=t0)
        self.assertEqual(JIRA.issues, {})
        H.run(STORE, problems=pr, now=t0 + 121 * 60)
        self.assertEqual(len(JIRA.issues), 1)
        # muted until a time: made after it
        H.mute(STORE, 'backup:a', t0 + 3 * 3600, 'test')
        H.run(STORE, problems=pr, now=t0 + 4 * 3600)
        self.assertEqual(len(JIRA.issues), 2)

    def test_routing(self):
        from acmelib.certs import teams as T
        T.save_team(STORE, {'name': 'Europe', 'kind': 'unit'}, 'x')
        T.save_team(STORE, {'name': 'Web', 'parent': 'Europe'}, 'x')
        cid = A.cert_save(STORE, {'name': 'shop-h', 'names': ['shop-h.example.test'],
                                  'issuer': 'self', 'key_type': 'ec-256', 'owner': 'Web'}, 't') \
            if STORE.db.row("SELECT id FROM cert_issuers WHERE name = 'self'") else None
        if cid is None:
            STORE.db.insert('cert_issuers', {'name': 'self', 'kind': 'selfsigned',
                                             'config': '{}', 'enabled': 1})
            cid = A.cert_save(STORE, {'name': 'shop-h', 'names': ['shop-h.example.test'],
                                      'issuer': 'self', 'key_type': 'ec-256', 'owner': 'Web'}, 't')
        self.setup(routes=[
            {'name': 'Leave the lab out', 'words': 'lab', 'skip': True},
            {'name': 'Europe certificates', 'teams': ['Europe'],
             'categories': ['cert_expired'], 'request_type_id': '26', 'priority': 'Highest',
             'labels': ['europe']}])
        pr = {'mod:cert-expired:%d' % cid: P('bad', 'the certificate shop-h has expired'),
              'node:lab': P('bad', 'lab is not heard from')}
        H.run(STORE, problems=pr)
        self.assertEqual(len(JIRA.issues), 1)
        b = list(JIRA.issues.values())[0]['body']
        self.assertEqual(b['requestTypeId'], '26')
        self.assertEqual(b['requestFieldValues']['priority'], {'name': 'Highest'})
        self.assertIn('europe', b['requestFieldValues']['labels'])
        self.assertIn('Web', b['requestFieldValues']['description'])

    def test_limits_hold(self):
        self.setup(per_hour=2, storm=0)
        t0 = time.time()
        pr = {'node:%d' % i: P('bad', 'node %d down' % i) for i in range(5)}
        got = H.run(STORE, problems=pr, now=t0)
        self.assertEqual((got['made'], got['held']), (2, 3))
        got = H.run(STORE, problems=pr, now=t0 + 600)
        self.assertEqual(got['made'], 0)
        got = H.run(STORE, problems=pr, now=t0 + 3700)
        self.assertEqual(got['made'], 2)

    def test_storm_one_ticket(self):
        self.setup(storm=3)
        t0 = time.time()
        pr = {'node:%d' % i: P('bad', 'node %d down' % i) for i in range(7)}
        got = H.run(STORE, problems=pr, now=t0)
        self.assertEqual(got['made'], 1)
        self.assertEqual(len(JIRA.issues), 1)
        key, iss = list(JIRA.issues.items())[0]
        self.assertIn('7', iss['body']['requestFieldValues']['summary'])
        self.assertIn('node 6 down', iss['body']['requestFieldValues']['description'])
        # some over: still open; all over: closed once
        H.run(STORE, problems={k: v for k, v in list(pr.items())[:2]}, now=t0 + 3600)
        self.assertNotIn(key, JIRA.done)
        H.run(STORE, problems={}, now=t0 + 2 * 3600)
        H.run(STORE, problems={}, now=t0 + 3 * 3600)
        self.assertIn(key, JIRA.done)
        self.assertEqual(len(JIRA.issues), 1)

    def test_quiet_hours(self):
        h = time.localtime().tm_hour
        self.setup(quiet={'on': True, 'from': h, 'to': (h + 2) % 24, 'bad_through': True})
        pr = {'disk:a:/': P('warn', 'nearly full'), 'node:b': P('bad', 'b down')}
        H.run(STORE, problems=pr)
        self.assertEqual(len(JIRA.issues), 1)
        self.assertIn('b down', list(JIRA.issues.values())[0]['body']['requestFieldValues'][
            'summary'])

    def test_person_closed_left_closed(self):
        self.setup()
        t0 = time.time()
        pr = {'node:b': P('bad', 'b down')}
        H.run(STORE, problems=pr, now=t0)
        key = list(JIRA.issues)[0]
        JIRA.done.add(key)
        H.run(STORE, problems=pr, now=t0 + 25 * 3600)
        self.assertEqual(JIRA.issues[key]['comments'], [])
        self.assertEqual(H.log_rows(STORE)[0]['action'], 'left')
        H.run(STORE, problems={}, now=t0 + 26 * 3600)
        H.run(STORE, problems={}, now=t0 + 27 * 3600)
        self.assertEqual(JIRA.issues[key]['comments'], [])
        self.assertNotIn('moves', JIRA.issues[key])

    def test_dedupe_by_label(self):
        self.setup()
        cfg = H.config(STORE)
        JIRA.issues['HD-7'] = {'via': 'request', 'comments': [], 'labels': [], 'status': 'Open'}
        JIRA.labels_open[H.key_label('node:b', cfg)] = 'HD-7'
        H.run(STORE, problems={'node:b': P('bad', 'b down')})
        self.assertEqual(list(JIRA.issues), ['HD-7'])
        self.assertEqual(H.state(STORE)['tickets']['node:b']['ticket'], 'HD-7')
        self.assertEqual(H.log_rows(STORE)[0]['action'], 'found')

    def test_data_center_issue_with_a_pat(self):
        JIRA.reset('dc')
        self.setup(variant='dc', auth='bearer', user='', how='issue', project_key='OPS',
                   issue_type='Incident', servicedesk_id='', request_type_id='',
                   assignee='jsmith', components=['PKI'])
        H.run(STORE, problems={'mod:cert-expired:1': P('bad', 'the certificate x has expired')})
        self.assertEqual(list(JIRA.issues), ['OPS-101'])
        f = JIRA.issues['OPS-101']['body']['fields']
        self.assertEqual(f['issuetype'], {'name': 'Incident'})
        self.assertEqual(f['assignee'], {'name': 'jsmith'})
        self.assertEqual(f['components'], [{'name': 'PKI'}])
        self.assertEqual(f['priority'], {'name': 'Highest'})
        self.assertTrue(any(c['path'] == '/rest/api/2/search' for c in JIRA.calls))
        self.assertTrue(all(c['auth'] == 'Bearer ' + TOKEN for c in JIRA.calls))

    def test_request_type_without_priority(self):
        self.setup()
        JIRA.no_priority = True
        H.run(STORE, problems={'node:b': P('bad', 'b down')})
        self.assertEqual(len(JIRA.issues), 1)
        fv = list(JIRA.issues.values())[0]['body']['requestFieldValues']
        self.assertNotIn('priority', fv)
        # the label put on the issue after (the dedupe still finds it)
        self.assertTrue(any(c['method'] == 'PUT' for c in JIRA.calls))

    def test_jira_refuses_waits_and_says(self):
        self.setup()
        JIRA.fail = (500, {'errorMessages': ['database down']})
        t0 = time.time()
        got = H.run(STORE, problems={'node:b': P()}, now=t0)
        self.assertIn('database down', got['error'])
        st = H.state(STORE)
        self.assertGreater(st['back_until'], t0 + 200)
        n = len(JIRA.calls)
        got = H.run(STORE, problems={'node:b': P()}, now=t0 + 60)
        self.assertEqual(len(JIRA.calls), n, 'not asked again at once')
        ev = STORE.db.rows("SELECT words FROM events WHERE kind = 'helpdesk' ORDER BY id DESC "
                           "LIMIT 1")
        self.assertIn('database down', ev[0]['words'])
        JIRA.fail = None
        got = H.run(STORE, problems={'node:b': P()}, now=t0 + 400)
        self.assertEqual(got['made'], 1)
        # a wrong token: 401 said so
        H.save(STORE, {'token': 'wrong'}, 'test')
        got = H.connection_try(None, STORE)
        self.assertFalse(got['ok'])
        self.assertIn('401', got['steps'][0]['words'])

    def test_connection_try_and_lookups(self):
        self.setup()
        got = H.connection_try(None, STORE)
        self.assertTrue(got['ok'], got)
        self.assertEqual([s['step'] for s in got['steps']],
                         ['what Jira it is', 'who acme signs in as', 'the service desks',
                          'its request types'])
        self.assertEqual(got['info']['me'], 'acme robot')
        self.assertEqual([x['id'] for x in H.lookup(STORE, 'servicedesks', {})['items']],
                         ['10', '11'])
        self.assertEqual(H.lookup(STORE, 'request_types', {'servicedesk_id': '10'})['items'][1][
            'name'], 'Certificate problem')
        self.assertEqual(H.lookup(STORE, 'issue_types', {'project_key': 'OPS'})['items'],
                         [{'id': '1', 'name': 'Incident'}])

    def test_sample_and_test_ticket(self):
        self.setup(summary='ACME: {title} ({category})')
        t = H.sample(STORE)['ticket']
        self.assertTrue(t['summary'].startswith('ACME: '))
        got = H.test_ticket(STORE, 'jan')
        self.assertTrue(got['key'].startswith('HD-'))
        fv = JIRA.issues[got['key']]['body']['requestFieldValues']
        self.assertIn('acme-test', fv['labels'])

    def test_rich_ticket_both_languages_and_the_log_attached(self):
        STORE.db.run('DELETE FROM cert_jobs')
        cid = STORE.db.value("SELECT id FROM certs WHERE name = 'shop-r'", (), None)
        if cid is None:
            if not STORE.db.row("SELECT id FROM cert_issuers WHERE name = 'self'"):
                STORE.db.insert('cert_issuers', {'name': 'self', 'kind': 'selfsigned',
                                                 'config': '{}', 'enabled': 1})
            cid = A.cert_save(STORE, {'name': 'shop-r', 'names': ['shop-r.example.test'],
                                      'issuer': 'self', 'key_type': 'ec-256'}, 't')
        STORE.db.run("DELETE FROM cert_targets WHERE name = 'lb-h'")
        STORE.db.insert('cert_targets', {'name': 'lb-h', 'kind': 'ssh', 'enabled': 1,
                                         'config': json.dumps({'host': 'lb.example.test',
                                                               'password': 'Pw-Secret-9'})})
        did = STORE.db.insert('cert_deploys', {'cert_id': cid, 'target': 'lb-h', 'enabled': 1,
                                               'state': 'failed', 'fails': 3,
                                               'last_error': 'connection refused'})
        now = time.time()
        STORE.db.insert('cert_jobs', {'ts': now, 'kind': 'deploy', 'cert_id': cid,
                                      'deploy_id': did, 'target': 'lb-h', 'state': 'failed',
                                      'ok': 0, 'said': 'connection refused', 'steps': json.dumps(
                                          [[now, 'info', 'connecting to lb.example.test:22'],
                                           [now, 'debug', 'Authorization: Bearer abc.def'],
                                           [now, 'bad', 'connection refused']])})
        self.setup(lang='both', format='wiki', summary_cs='[acme] {title} (cz)')
        key = 'mod:cert-deploy:%d' % did
        H.run(STORE, problems={key: P('bad', 'deploying shop-h to lb-h failed: refused')})
        iss = list(JIRA.issues.values())[0]
        d = iss['body']['requestFieldValues']['description']
        self.assertTrue(iss['body']['requestFieldValues']['summary'].endswith('(cz)'))
        for w in ('lb.example.test', 'connection refused', 'Co dělat', 'What to do', '{noformat}',
                  '||', '----', 'shop-r'):
            self.assertIn(w, d)
        self.assertNotIn('Pw-Secret-9', d)
        self.assertNotIn('abc.def', d, 'debug lines and tokens never go')
        self.assertEqual(len(iss.get('files') or []), 1)
        f = iss['files'][0].decode('utf-8', 'replace')
        self.assertIn('connecting to lb.example.test:22', f)
        self.assertNotIn('abc.def', f)
        self.assertEqual([r['action'] for r in H.log_rows(STORE)[:2]], ['attach', 'make'])
        smp = H.sample(STORE, None, key)
        self.assertEqual(smp['key'], key)
        self.assertIn('connection refused', smp['attachment']['text'])
        self.assertTrue(any(c['key'] == 'node:b' for c in smp['choices']))

    def test_forget(self):
        self.setup()
        H.run(STORE, problems={'node:b': P()})
        self.assertTrue(H.forget(STORE, 'node:b', 'test'))
        self.assertNotIn('node:b', H.state(STORE)['tickets'])


PAGE = os.path.join(HERE, 'helpdesk_page.js')
import test_certs_core as TCC  # noqa: E402
import test_teams_admin_ui as TAU  # noqa: E402


class Api(unittest.TestCase):
    """A real daemon: the routes, their roles, Jira asked from the daemon."""
    call = TCC.CertsCore.__dict__['call']
    login = TCC.CertsCore.__dict__['login']
    py = TCC.CertsCore.__dict__['py']
    cli = TCC.CertsCore.__dict__['cli']
    cli_ok = TCC.CertsCore.__dict__['cli_ok']

    @classmethod
    def setUpClass(cls):
        TCC.CertsCore.setUpClass.__func__(cls)
        st, got = cls.call('POST', '/api/users', {'action': 'add', 'name': 'jan', 'role': 'readonly',
                                                  'password': cls.pw, 'must_change': 0},
                           cls.admin)
        assert st == 200, got

    @classmethod
    def tearDownClass(cls):
        TCC.CertsCore.tearDownClass.__func__(cls)

    def setUp(self):
        JIRA.reset()

    def test_10_routes(self):
        st, got = self.call('GET', '/api/helpdesk', None, self.admin)
        self.assertEqual(st, 200, got)
        self.assertFalse(got['config']['on'])
        self.assertTrue(got['config']['trial'], 'a new installation starts in the trial')
        self.assertEqual(len(got['categories']), len(H.CATEGORIES))
        jan = self.login('jan')
        st, _ = self.call('GET', '/api/helpdesk', None, jan)
        self.assertEqual(st, 403)
        st, _ = self.call('POST', '/api/helpdesk/save', {'settings': {'per_hour': 1}}, jan)
        self.assertEqual(st, 403)
        st, got = self.call('POST', '/api/helpdesk/save', {'settings': {'on': True}}, self.admin)
        self.assertEqual(st, 400)
        self.assertIn('address', got.get('error') or got.get('message') or str(got))
        st, got = self.call('POST', '/api/helpdesk/try', {'config': dict(cloud(), on=False)},
                            self.admin)
        self.assertEqual(st, 200, got)
        self.assertTrue(got['ok'], got)
        st, got = self.call('POST', '/api/helpdesk/save', {'settings': cloud(trial=True)},
                            self.admin)
        self.assertEqual(st, 200, got)
        self.assertEqual(got['config']['token'], H.SECRET_MASK)
        st, got = self.call('GET', '/api/helpdesk', None, self.admin)
        self.assertNotIn(TOKEN, json.dumps(got))
        st, got = self.call('POST', '/api/helpdesk/lookup', {'what': 'request_types',
                                                             'servicedesk_id': '10'}, self.admin)
        self.assertEqual(st, 200, got)
        self.assertEqual([x['id'] for x in got['items']], ['25', '26'])
        st, got = self.call('POST', '/api/helpdesk/run', {}, self.admin)
        self.assertEqual(st, 200, got)
        st, got = self.call('POST', '/api/helpdesk/test', {}, self.admin)
        self.assertEqual(st, 200, got)
        self.assertTrue(got['ticket']['key'].startswith('HD-'))
        st, got = self.call('POST', '/api/helpdesk/mute', {'key': 'node:x', 'until': 0},
                            self.admin)
        self.assertEqual(got['muted'], {'node:x': 0.0})
        st, got = self.call('POST', '/api/helpdesk/sample', {}, self.admin)
        self.assertEqual(st, 200, got)
        self.assertTrue(got['ticket']['summary'])
        # the command line
        out = self.cli_ok('--helpdesk')
        self.assertIn('the trial', out.stdout)
        out = self.cli_ok('--helpdesk-try')
        self.assertIn('who acme signs in as', out.stdout)
        self.cli_ok('--helpdesk-mode', 'live')
        st, got = self.call('GET', '/api/helpdesk', None, self.admin)
        self.assertFalse(got['config']['trial'])
        self.assertNotEqual(self.cli('--helpdesk-test').returncode, 0, 'asks first')
        self.cli_ok('--helpdesk-run')
        out = self.cli_ok('--helpdesk-log')
        self.assertIn('test', out.stdout)
        self.cli_ok('--helpdesk-mode', 'off')
        st, got = self.call('POST', '/api/helpdesk/save', {'settings': {'on': False}}, self.admin)
        self.assertEqual(st, 200, got)


class Pages(Api):
    test_10_routes = None
    pages = classmethod(TAU.Pages.__dict__['pages'].__func__)

    def test_pages(self):
        node = shutil.which('node')
        if not node or not shutil.which('php'):
            self.skipTest('no node or php here')
        if subprocess.run([node, '-e', 'require("playwright")'], capture_output=True,
                          cwd=ROOT).returncode:
            self.skipTest('no playwright for node here')
        php, base = self.pages()
        try:
            got = subprocess.run([node, PAGE, base, self.pw, URL, TOKEN,
                                  os.environ.get('ACME_SHOTS', '')],
                                 capture_output=True, text=True, timeout=1500, cwd=ROOT)
            self.assertEqual(got.returncode, 0, got.stderr[-3000:])
            seen = json.loads(got.stdout.strip().splitlines()[-1])
        finally:
            php.terminate()
            php.wait(10)
        self.assertNotIn('error', seen, seen.get('error'))
        self.assertEqual(seen['errors'], [], seen['errors'])
        self.assertEqual(seen['dirty'], 1)
        self.assertEqual((seen['steps'], seen['stepsBad']), (3, 0), seen)
        self.assertEqual(seen['rtOptions'], 3, seen)
        self.assertEqual((seen['savedMode'], seen['savebarAfter']), ('trial', 0), seen)
        self.assertEqual(seen['rules'], 1, seen)
        self.assertEqual(seen['cats'], len(H.CATEGORIES))
        self.assertEqual(seen['catsOn'], len([c for c in H.CATEGORIES if c[5]['on']]))
        self.assertTrue(any(c['path'] == '/rest/api/2/myself' for c in JIRA.calls))
        for w, over in seen['overflow'].items():
            self.assertEqual(over, [], (w, over))
        self.assertEqual(seen['english'], [], seen['english'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
