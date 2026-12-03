#!/usr/bin/env python3
"""Who may reach the pages from the command line and the console (1.0.163):
acme --web-access PART=WHO, and the console's item under Cluster, VIP address and
maintenance - through the same route as Settings - Firewall and access, so the trial,
the events and the checks are the pages'.

    python3 test/test_web_access.py
"""
import json
import os
import subprocess
import sys
import tempfile
try:
    import tmpclean  # noqa: F401,E402  (what the tests make taken away at exit, also when stopped)
except ImportError:
    from test import tmpclean  # noqa: F401,E402
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
ACME = [sys.executable, os.path.join(ROOT, 'acme.py')]
TMP = tempfile.mkdtemp(prefix='acme-webaccess-')
with open(os.path.join(TMP, 'config.json'), 'w') as f:
    f.write('{}')
ENV = {k: v for k, v in os.environ.items() if not k.startswith('ACME_')}
ENV.update(ACME_STAY_ROOT='1', ACME_CONFIG=os.path.join(TMP, 'config.json'), ACME_STATE=TMP,
           ACME_RUN=TMP, ACME_LOGDIR=TMP, NO_COLOR='1')
os.environ.update({k: v for k, v in ENV.items() if k.startswith('ACME_')})

import acme  # noqa: E402,F401
from acmelib import engine as E  # noqa: E402
import test_hunt_rt4_console as RT  # noqa: E402

RT.ENV = ENV            # the fake console's commands run against this test's state


def run(*args):
    return subprocess.run(ACME + [str(a) for a in args], env=ENV, capture_output=True,
                          text=True, timeout=120, input='')


def access():
    return json.loads(run('--web-access', '--json').stdout)['access']


class Cli(unittest.TestCase):
    def tearDown(self):
        run('--change-keep', 'fw')

    def test_1_shown(self):
        got = run('--web-access')
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertIn('who may reach the pages', got.stdout)
        self.assertIn('/admin/', got.stdout)

    def test_2_everybody_and_a_list(self):
        got = run('--web-access', 'admin=everybody', 'portal=10.0.0.0/8,192.168.1.5')
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertIn('--change-keep fw', got.stdout)
        a = access()
        self.assertEqual(a['admin'], {'any': True, 'from': []})
        self.assertEqual(a['portal'], {'any': False, 'from': ['10.0.0.0/8', '192.168.1.5/32']})
        # a part not named stays as it was
        got = run('--web-access', 'health=127.0.0.1')
        self.assertEqual(got.returncode, 0, got.stderr)
        a2 = access()
        self.assertEqual(a2['admin'], a['admin'])
        self.assertEqual(a2['portal'], a['portal'])
        self.assertEqual(a2['health']['from'], ['127.0.0.1/32'])
        ev = run('--events', '--limit', '5').stdout
        self.assertIn('set who may reach the pages', ev)

    def test_3_all_at_once(self):
        self.assertEqual(run('--web-access', 'all=all').returncode, 0)
        self.assertTrue(all(v['any'] for v in access().values()))
        self.assertEqual(run('--web-access', 'all=10.1.2.0/24').returncode, 0)
        self.assertTrue(all(v['from'] == ['10.1.2.0/24'] and not v['any']
                            for v in access().values()))

    def test_4_refused(self):
        for bad, words in ((['admin=nonsense'], 'not an address'),
                           (['nobody=all'], 'the part is'),
                           (['admin'], 'PART=WHO'),
                           (['admin=all,10.0.0.1'], 'not both')):
            got = run('--web-access', *bad)
            self.assertNotEqual(got.returncode, 0, bad)
            self.assertIn(words, got.stderr, bad)

    def test_5_on_trial_and_back(self):
        run('--web-access', 'all=10.9.9.0/24')
        run('--change-keep', 'fw')
        run('--web-access', 'admin=everybody')
        self.assertIn('waits to be kept', run('--web-access').stdout)
        got = run('--change-back', 'fw')
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual(access()['admin'], {'any': False, 'from': ['10.9.9.0/24']})

    def test_6_parse(self):
        now = {'admin': {'any': False, 'from': ['10.0.0.0/8']}, 'portal': {'any': True},
               'health': {'any': True}}
        got = E.web_access_parse(['portal=1.2.3.4 ; 5.6.7.0/24'], now)
        self.assertEqual(got['portal'], {'any': False, 'from': ['1.2.3.4', '5.6.7.0/24']})
        self.assertEqual(got['admin'], {'any': False, 'from': ['10.0.0.0/8']})
        with self.assertRaises(SystemExit):
            E.web_access_parse(['=all'], now)


class Console(unittest.TestCase):
    def tearDown(self):
        run('--change-keep', 'fw')

    def menu_item(self, con):
        E.Console.m_cluster(con)
        return next(fn for k, words, fn in con.items if 'Who may reach' in words)

    def test_only_from_then_kept(self):
        con = RT.Con(chooses=['admin'], forms=[{'who': 'from', 'nets': '10.0.0.0/8, 192.168.5.5'}],
                     confirms=[True, True])
        con.st = {}
        self.menu_item(con)()
        self.assertEqual(con.acts[0][0], ('--web-access', 'admin=10.0.0.0/8,192.168.5.5'))
        self.assertEqual(con.acts[0][1], 0, con.acts[0][2])
        self.assertEqual(con.acts[1][0], ('--change-keep', 'fw'))
        self.assertEqual(access()['admin']['from'], ['10.0.0.0/8', '192.168.5.5/32'])

    def test_everybody_all_three(self):
        con = RT.Con(chooses=['all'], forms=[{'who': 'any'}], confirms=[True, False])
        con.st = {}
        self.menu_item(con)()
        self.assertEqual(con.acts[0][0], ('--web-access', 'all=everybody'))
        self.assertEqual(len(con.acts), 1)              # not kept: on trial still
        self.assertTrue(all(v['any'] for v in access().values()))

    def test_empty_list_refused_and_esc(self):
        con = RT.Con(chooses=['portal'], forms=[{'who': 'from', 'nets': ''}])
        con.st = {}
        with self.assertRaises(AssertionError):
            self.menu_item(con)()
        con = RT.Con(chooses=[None])
        con.st = {}
        self.menu_item(con)()
        self.assertEqual(con.acts, [])


if __name__ == '__main__':
    unittest.main(verbosity=2)
