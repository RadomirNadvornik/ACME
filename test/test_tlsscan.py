#!/usr/bin/env python3
"""The TLS test of a server (1.0.157, acmelib/certs/tlsscan.py) against openssl's own servers:
versions, suites, groups, weak DH, the grade; DANE (TLSA) matched against the chain (1.0.158).

    python3 test/test_tlsscan.py
"""
import hashlib
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from acmelib.certs import dnssets, tlsscan as T  # noqa: E402


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Scan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='acme-tlsscan-')
        cls.crt, cls.key = os.path.join(cls.tmp, 'c.pem'), os.path.join(cls.tmp, 'k.pem')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout',
                        cls.key, '-out', cls.crt, '-days', '30', '-subj', '/CN=t.example.test',
                        '-addext', 'subjectAltName=DNS:t.example.test'], check=True,
                       capture_output=True, timeout=60)
        dh = os.path.join(cls.tmp, 'dh.pem')
        subprocess.run(['openssl', 'dhparam', '-out', dh, '1024'], check=True,
                       capture_output=True, timeout=120)
        cls.procs = []
        cls.modern = cls.serve([])
        cls.old = cls.serve(['-no_tls1_3', '-cipher',
                             'ECDHE+AESGCM:DHE+AESGCM:AES128-SHA:@SECLEVEL=0', '-dhparam', dh])

    @classmethod
    def serve(cls, more):
        port = free_port()
        p = subprocess.Popen(['openssl', 's_server', '-accept', '127.0.0.1:%d' % port, '-cert',
                              cls.crt, '-key', cls.key, '-www'] + more,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.procs.append(p)
        for _ in range(60):
            try:
                socket.create_connection(('127.0.0.1', port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.1)
        return port

    @classmethod
    def tearDownClass(cls):
        for p in cls.procs:
            p.kill()
            p.wait(10)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_modern(self):
        r = T.scan('127.0.0.1', self.modern, 't.example.test', budget=60)
        on = {p['name']: p['offered'] for p in r['protocols']}
        self.assertTrue(on['TLS 1.3'] and on['TLS 1.2'])
        self.assertFalse(on['SSL 3'] or on['SSL 2'])
        self.assertIn('x25519', r['groups']['tls13'])
        self.assertEqual(r['rating']['grade'], 'T')
        self.assertTrue(all(s['ok'] for s in r['sims'] if s['client'].startswith('Chrome 131')))

    def test_old_and_weak(self):
        r = T.scan('127.0.0.1', self.old, 't.example.test', budget=60)
        on = {p['name']: p['offered'] for p in r['protocols']}
        self.assertFalse(on['TLS 1.3'])
        self.assertTrue(on['TLS 1.0'])
        dh = [s['dh_bits'] for s in r['suites']['TLS 1.2']['suites'] if s['dh_bits']]
        self.assertEqual(set(dh), {1024})
        v = {x['name']: x for x in r['vulns']}
        self.assertEqual(v['Logjam / weak DH']['state'], 'yes')
        self.assertEqual(v['BEAST']['state'], 'yes')
        caps = [c['why'] for c in r['rating']['caps']]
        self.assertIn('TLS 1.0 or 1.1 is spoken', caps)
        self.assertIn('Diffie-Hellman under 2048 bits', caps)

    def test_tlsa(self):
        der = ssl.PEM_cert_to_DER_cert(open(self.crt).read())
        spki = T._spki_der(der)

        class RR(object):
            def __init__(self, raw):
                self.rtype, self.raw = 52, raw

        class M(object):
            flags = 0x8120
            answer = [RR(bytes([3, 1, 1]) + hashlib.sha256(spki).digest()),
                      RR(bytes([3, 0, 2]) + hashlib.sha512(der).digest()),
                      RR(bytes([2, 0, 1]) + b'x' * 32)]

        asked = []

        class R(object):
            def ask_any(self, name, qtype, **k):
                asked.append((name, qtype))
                return M()
        was = dnssets.resolver
        dnssets.resolver = lambda *a, **k: R()
        try:
            got = T._tlsa('t.example.test', 443, [der], None)
        finally:
            dnssets.resolver = was
        self.assertEqual(got['name'], '_443._tcp.t.example.test')
        # asked as a number: the DNS module knows no TLSA by name (1.0.158 said "unknown record
        # type TLSA"), and a question is made of it as acme makes every question
        from acmelib.plugins.challenges import _dns as D
        self.assertEqual(asked, [('_443._tcp.t.example.test', 52)])
        self.assertEqual(D.make_query(asked[0][0], asked[0][1]).question[0][1], 52)
        self.assertTrue(got['dnssec'])
        self.assertEqual([x['match'] for x in got['records']], [True, True, False])
        self.assertTrue(got['matches'])
        self.assertEqual(T._tlsa('192.0.2.1', 443, [der], None)['error'],
                         'an IP address has no TLSA')


if __name__ == '__main__':
    unittest.main(verbosity=2)
