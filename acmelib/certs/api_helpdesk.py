# -*- coding: utf-8 -*-
"""
Settings → Helpdesk (Jira) in the administration (1.0.152, docs/helpdesk-jira.md) - a full
administrator's:

    GET  /api/helpdesk                       the settings (the token only said to be set), what
                                             each problem gets now, the tickets open, the limits
                                             used, the last turn, the log
    POST /api/helpdesk/save {settings}       the settings changed (only what is sent)
    POST /api/helpdesk/try {config?}         the connection tried, step by step
    POST /api/helpdesk/lookup {what, config?, servicedesk_id?, request_type_id?, project_key?}
                                             what the pickers offer, read from Jira
    POST /api/helpdesk/sample {settings?}    the ticket a problem would make, as set
    POST /api/helpdesk/test                  a real ticket that says it is a test
    POST /api/helpdesk/run                   a turn now (in the trial: only said)
    POST /api/helpdesk/mute {key, until}     a problem muted (until: 0 for good, null: unmuted)
    POST /api/helpdesk/forget {key}          a problem's ticket forgotten here (Jira untouched)
    GET  /api/helpdesk/log                   the last actions
"""
from __future__ import annotations

from acmelib import engine as E
from acmelib.certs import api as A
from acmelib.certs import helpdesk as H


def _body(h):
    b = h.body() if hasattr(h, 'body') else {}
    return b if isinstance(b, dict) else {}


@A.api('GET', '/api/helpdesk', 'fulladmin')
def _helpdesk(h, s):
    out = H.overview(h.store)
    out['lead'] = bool(E.alerts_lead(h.store))
    return out


@A.api('POST', '/api/helpdesk/save', 'fulladmin')
def _helpdesk_save(h, s):
    b = _body(h)
    try:
        got = H.save(h.store, b.get('settings') if isinstance(b.get('settings'), dict) else b,
                     A.who(s))
    except ValueError as e:
        raise E.ApiError(400, str(e))
    return {'ok': True, 'message': 'saved', 'config': got}


@A.api('POST', '/api/helpdesk/try', 'fulladmin')
def _helpdesk_try(h, s):
    b = _body(h)
    over = b.get('config') if isinstance(b.get('config'), dict) else None
    if over:
        try:
            over = H.clean(h.store, dict(over, on=False))
            tok = (b.get('config') or {}).get('token')
            if tok and tok != H.SECRET_MASK:
                over['token'] = tok
            else:
                over.pop('token', None)
        except ValueError as e:
            raise E.ApiError(400, str(e))
    return H.connection_try(over, h.store)


@A.api('POST', '/api/helpdesk/lookup', 'fulladmin')
def _helpdesk_lookup(h, s):
    b = _body(h)
    over = b.get('config') if isinstance(b.get('config'), dict) else {}
    if over:
        try:
            tok = over.get('token')
            over = H.clean(h.store, dict(over, on=False))
            if tok and tok != H.SECRET_MASK:
                over['token'] = tok
            else:
                over.pop('token', None)
        except ValueError as e:
            raise E.ApiError(400, str(e))
    try:
        return H.lookup(h.store, str(b.get('what') or ''), dict(b, config=over))
    except H.JiraError as e:
        raise E.ApiError(400, str(e))
    except ValueError as e:
        raise E.ApiError(400, str(e))


@A.api('POST', '/api/helpdesk/sample', 'fulladmin')
def _helpdesk_sample(h, s):
    b = _body(h)
    try:
        return {'ticket': H.sample(h.store, b.get('settings') if isinstance(b.get('settings'),
                                                                             dict) else None)}
    except ValueError as e:
        raise E.ApiError(400, str(e))


@A.api('POST', '/api/helpdesk/test', 'fulladmin')
def _helpdesk_test(h, s):
    try:
        got = H.test_ticket(h.store, A.who(s))
    except (ValueError, H.JiraError) as e:
        raise E.ApiError(400, str(e))
    return {'ok': True, 'ticket': got, 'message': 'the test ticket %s was raised' % got['key']}


@A.api('POST', '/api/helpdesk/run', 'fulladmin')
def _helpdesk_run(h, s):
    got = H.run(h.store, force=True)
    return {'ok': not got.get('error'), 'result': got}


@A.api('POST', '/api/helpdesk/mute', 'fulladmin')
def _helpdesk_mute(h, s):
    b = _body(h)
    key = str(b.get('key') or '').strip()
    if not key:
        raise E.ApiError(400, 'which problem?')
    until = b.get('until')
    if until is not None:
        try:
            until = float(until)
        except (TypeError, ValueError):
            raise E.ApiError(400, 'until is a time (0: for good)')
    return {'ok': True, 'muted': H.mute(h.store, key, until, A.who(s))}


@A.api('POST', '/api/helpdesk/forget', 'fulladmin')
def _helpdesk_forget(h, s):
    b = _body(h)
    key = str(b.get('key') or '').strip()
    if not key:
        raise E.ApiError(400, 'which problem?')
    return {'ok': True, 'forgotten': H.forget(h.store, key, A.who(s))}


@A.api('GET', '/api/helpdesk/log', 'fulladmin')
def _helpdesk_log(h, s):
    return {'log': H.log_rows(h.store, 400)}
