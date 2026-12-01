# -*- coding: utf-8 -*-
"""
The helpdesk (Jira) on the command line (1.0.152, docs/helpdesk-jira.md) - the same routes as
Settings → Helpdesk (Jira), as 'command line' (a full administrator):

    acme --helpdesk [--json]                 its state: on, the trial, where tickets go, the
                                             limits used, what each problem gets now, the tickets
    acme --helpdesk-try [--json]             the connection tried, step by step
    acme --helpdesk-run [--json]             a turn now (in the trial: only said)
    acme --helpdesk-test --yes               a real test ticket in Jira
    acme --helpdesk-mode off|trial|live      switched off, to the trial or live
    acme --helpdesk-log [--json]             the last actions
"""
from __future__ import annotations

import time

KEYS = ('helpdesk', 'helpdesk_try', 'helpdesk_run', 'helpdesk_test', 'helpdesk_mode',
        'helpdesk_log')


def add_args(p):
    g = p.add_argument_group('HELPDESK (JIRA)', 'Problems raised as tickets in Jira Service '
                             'Management (Settings → Helpdesk (Jira), docs/helpdesk-jira.md). '
                             'With --json each answers JSON.')
    g.add_argument('--helpdesk', action='store_true', help='its state, what each problem gets '
                   'now, the tickets open')
    g.add_argument('--helpdesk-try', dest='helpdesk_try', action='store_true',
                   help='the connection to Jira tried, step by step')
    g.add_argument('--helpdesk-run', dest='helpdesk_run', action='store_true',
                   help='a turn now (in the trial: only said)')
    g.add_argument('--helpdesk-test', dest='helpdesk_test', action='store_true',
                   help='a real ticket that says it is a test (--yes)')
    g.add_argument('--helpdesk-mode', dest='helpdesk_mode', choices=('off', 'trial', 'live'),
                   help='switched off, to the trial (nothing sent) or live')
    g.add_argument('--helpdesk-log', dest='helpdesk_log', action='store_true',
                   help='the last actions')


def run(args):
    given = [k for k in KEYS if getattr(args, k, None) not in (None, False, '')]
    if not given:
        return None
    if len(given) > 1:
        raise SystemExit('acme: --%s - one of them at a time' % ', --'.join(
            k.replace('_', '-') for k in given))
    from acmelib.certs.cli import Cli
    c = Cli(args)
    c.open()
    return globals()['_' + given[0]](c, getattr(args, given[0]))


def _when(ts):
    return time.strftime('%Y-%m-%d %H:%M', time.localtime(float(ts))) if ts else '-'


def _helpdesk(c, _v):
    got = c.api('GET', '/api/helpdesk')
    if c.json:
        c.out(got)
        return 0
    cf = got['config']
    mode = 'off' if not cf['on'] else ('the trial (nothing is sent)' if cf['trial'] else 'live')
    where = ('issue of project %s, type %s' % (cf['project_key'] or '?', cf['issue_type'] or '?')
             if cf['how'] == 'issue' else 'request in service desk %s, request type %s' % (
                 cf['servicedesk_id'] or '?', cf['request_type_id'] or '?'))
    c.kv([('helpdesk', mode), ('jira', '%s %s' % ('Cloud' if cf['variant'] == 'cloud' else
                                                   'Data Center', cf['url'] or '(not set)')),
          ('tickets', where), ('raised', '%d this hour (of %s), %d in 24 h (of %s)' % (
              got['made_hour'], cf['per_hour'] or 'no limit', got['made_day'],
              cf['per_day'] or 'no limit')),
          ('last turn', _when(got.get('checked')) + (' - ' + got['last_error']
                                                     if got.get('last_error') else '')),
          ('open', str(len(got['tickets'])))])
    rows = [[p['key'], p['category'], p['level'], (p.get('ticket') or p['verdict']),
             p.get('why') or ''] for p in got['problems']]
    if rows:
        print()
        c.table(rows, ['problem', 'category', 'level', 'gets', 'why'])
    return 0


def _helpdesk_try(c, _v):
    got = c.api('POST', '/api/helpdesk/try', {})
    if c.json:
        c.out(got)
        return 0 if got.get('ok') else 1
    for s in got.get('steps') or []:
        print('%s %-22s %s' % ('ok ' if s['ok'] else 'NO ', s['step'], s.get('words') or ''))
    return 0 if got.get('ok') else 1


def _helpdesk_run(c, _v):
    got = c.api('POST', '/api/helpdesk/run', {})
    r = got.get('result') or {}
    return c.done(r.get('error') or '%d raised, %d commented, %d closed, %d held%s' % (
        r.get('made', 0), r.get('commented', 0), r.get('closed', 0), r.get('held', 0),
        ' (the trial: nothing sent)' if r.get('trial') else ''), got, ok=not r.get('error'))


def _helpdesk_test(c, _v):
    if not getattr(c.args, 'yes', False):
        raise SystemExit('acme: a real ticket is raised in Jira - say --yes')
    got = c.api('POST', '/api/helpdesk/test', {})
    return c.done(got.get('message') or 'raised', got)


def _helpdesk_mode(c, mode):
    got = c.api('POST', '/api/helpdesk/save', {'settings': {'on': mode != 'off',
                                                            'trial': mode == 'trial'}})
    return c.done('the helpdesk is %s' % {'off': 'off', 'trial': 'in the trial (nothing is '
                                          'sent)', 'live': 'live'}[mode], got)


def _helpdesk_log(c, _v):
    got = c.api('GET', '/api/helpdesk/log')
    if c.json:
        c.out(got)
        return 0
    rows = [[_when(r['ts']), r['action'], r.get('ticket') or '', r.get('words') or ''][:4]
            for r in got['log'][:100]]
    if not rows:
        print('nothing yet')
        return 0
    c.table(rows, ['when', 'action', 'ticket', 'what'])
    return 0
