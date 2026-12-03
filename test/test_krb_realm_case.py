#!/usr/bin/env python3
"""A keytab whose realm is written in other letters (1.0.164): ktpass -princ
HTTP/acme.corp.loc@corp.loc while the tickets are of CORP.LOC. The library says "Request ticket
server ... not found in keytab"; acme says why, the card no longer shows the name as in the
keytab, and the keytab's card warns.

    python3 test/test_krb_realm_case.py
"""
import os
import sys
import tempfile
try:
    import tmpclean  # noqa: F401,E402
except ImportError:
    from test import tmpclean  # noqa: F401,E402
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix='acme-krbcase-')
with open(os.path.join(TMP, 'config.json'), 'w') as f:
    f.write('{}')
os.environ.update(ACME_CONFIG=os.path.join(TMP, 'config.json'), ACME_STATE=TMP,
                  ACME_RUN=TMP, ACME_LOGDIR=TMP)
sys.path.insert(0, ROOT)
import acme  # noqa: E402,F401
from acmelib import engine as E  # noqa: E402

WHY = ('not taken: Unspecified GSS failure.  Minor code may provide more information; Request '
       'ticket server HTTP/acme.fnol.loc@FNOL.LOC not found in keytab (ticket kvno 3)')


class Hint(unittest.TestCase):
    def test_same_name_other_letters(self):
        got = E.krb_keytab_hint(WHY, [{'principal': 'HTTP/acme.fnol.loc@fnol.loc'}])
        self.assertIn('HTTP/acme.fnol.loc@fnol.loc', got)
        self.assertIn('case-sensitive', got)
        self.assertIn('-princ HTTP/acme.fnol.loc@FNOL.LOC', got)

    def test_other_name_realm_in_other_letters(self):
        why = WHY.replace('HTTP/acme.fnol.loc', 'HTTP/acme01.fnol.loc')
        got = E.krb_keytab_hint(why, [{'principal': 'HTTP/acme.fnol.loc@fnol.loc'}])
        self.assertIn("realm is fnol.loc, the ticket's FNOL.LOC", got)

    def test_right_realm_other_name(self):
        why = WHY.replace('HTTP/acme.fnol.loc', 'HTTP/other.fnol.loc')
        got = E.krb_keytab_hint(why, [{'principal': 'HTTP/acme.fnol.loc@FNOL.LOC'}])
        self.assertEqual(got, ' - the keytab has HTTP/acme.fnol.loc@FNOL.LOC')

    def test_other_errors_untouched(self):
        self.assertEqual(E.krb_keytab_hint('not taken: replay', [{'principal': 'x@Y'}]), '')

    def test_realm_case_list(self):
        e = [{'principal': 'HTTP/a.fnol.loc@fnol.loc'}, {'principal': 'HTTP/b.fnol.loc@FNOL.LOC'},
             {'principal': 'HTTP/c.x@OTHER.LOC'}]
        self.assertEqual(E.krb_realm_case(e, ['FNOL.LOC']), ['HTTP/a.fnol.loc@fnol.loc'])
        self.assertEqual(E.krb_realm_case(e, []), [])


class Card(unittest.TestCase):
    """krb_view: the names compared exactly, realm included."""
    def view(self, principals):
        import json
        store = E.Storage(E.open_db())
        store.set_meta(E.KRB_META, json.dumps({'entries': [
            {'principal': p, 'kvno': 3, 'kind': 'aes256-cts-hmac-sha1-96'} for p in principals],
            'sha': 'x', 'at': 1, 'by': 't'}))

        class H(object):
            pass
        h = H()
        h.store, h.headers, h.d = store, {}, None
        old = (E.krb_keytab_row, E.krb_realm, E.krb_names, E.krb_domain_names, E.krb_realm_warning,
               E.krb_directory_name)
        try:
            E.krb_keytab_row = lambda s: json.loads(s.get_meta(E.KRB_META))
            E.krb_realm = lambda d, part: ('FNOL.LOC', 'set')
            E.krb_names = lambda s, host: [{'name': 'acme.fnol.loc', 'of': 'vip'},
                                           {'name': 'acme01.fnol.loc', 'of': 'acme01'}]
            E.krb_domain_names = lambda h, part: {'netbios': 'FNOL', 'dns': 'fnol.loc'}
            E.krb_realm_warning = lambda d, part: ''
            E.krb_directory_name = lambda part: 'fnol.loc'
            return E.krb_view(h)
        finally:
            (E.krb_keytab_row, E.krb_realm, E.krb_names, E.krb_domain_names, E.krb_realm_warning,
             E.krb_directory_name) = old

    def test_lower_case_realm(self):
        v = self.view(['HTTP/acme.fnol.loc@fnol.loc'])
        self.assertEqual([n['in_keytab'] for n in v['names']], ['case', 'case'])
        self.assertEqual(v['keytab']['realm_case'], ['HTTP/acme.fnol.loc@fnol.loc'])

    def test_right_realm(self):
        v = self.view(['HTTP/acme.fnol.loc@FNOL.LOC'])
        self.assertEqual([n['in_keytab'] for n in v['names']], ['name', 'key'])
        self.assertEqual(v['keytab']['realm_case'], [])


if __name__ == '__main__':
    unittest.main(verbosity=2)
