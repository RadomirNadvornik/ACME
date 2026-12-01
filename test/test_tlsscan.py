#!/usr/bin/env python3
"""The TLS test of a server (1.0.157, acmelib/certs/tlsscan.py) against openssl's own servers:
versions, suites, groups, weak DH, the grade; DANE (TLSA) matched against the chain (1.0.158);
the deeper probes (1.0.161, tlsprobe.py): the DH prime named (ffdhe2048), the signature
algorithms, intolerance, Heartbleed and CCS refused, resumption, the chain sent in order, and
revocation - a CA of its own with an OCSP responder (openssl ocsp), a CRL over HTTP and an OCSP
answer stapled by s_server; a certificate revoked, then one that is not.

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
from acmelib.certs import dnssets, tlsprobe as P, tlsscan as T  # noqa: E402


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


def rd(path):
    with open(path) as fh:
        return fh.read()


def sh(*a, **k):
    r = subprocess.run(list(a), capture_output=True, timeout=120, **k)
    if r.returncode:
        raise AssertionError('%s: %s' % (' '.join(a[:2]), r.stderr.decode()[-600:]))
    return r


class Probes(unittest.TestCase):
    """A CA of its own: root -> intermediate -> two server certificates (one revoked)."""

    @classmethod
    def setUpClass(cls):
        import http.server
        import threading
        cls.tmp = d = tempfile.mkdtemp(prefix='acme-tlsprobe-')
        cls.procs = []
        cls.ocsp_port, cls.http_port = free_port(), free_port()
        j = lambda *x: os.path.join(d, *x)                     # noqa: E731
        cls.j = staticmethod(j)
        open(j('index.txt'), 'w').close()
        with open(j('serial'), 'w') as fh:
            fh.write('1000\n')
        with open(j('ca.cnf'), 'w') as fh:
            fh.write("""[ca]
default_ca = CA
[CA]
dir = %s
database = $dir/index.txt
new_certs_dir = $dir
serial = $dir/serial
default_md = sha256
policy = pol
default_days = 30
default_crl_days = 7
copy_extensions = copy
unique_subject = no
[pol]
commonName = supplied
[srv]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
authorityInfoAccess = OCSP;URI:http://127.0.0.1:%d/
crlDistributionPoints = URI:http://127.0.0.1:%d/ca.crl
[ocsp]
basicConstraints = CA:FALSE
keyUsage = digitalSignature
extendedKeyUsage = OCSPSigning
[inter]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
""" % (d, cls.ocsp_port, cls.http_port))
        sh('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
           '-nodes', '-keyout', j('root.key'), '-out', j('root.pem'), '-days', '60', '-subj',
           '/CN=Probe Root')
        sh('openssl', 'req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
           '-keyout', j('ca.key'), '-out', j('ca.csr'), '-subj', '/CN=Probe Intermediate')
        sh('openssl', 'ca', '-batch', '-config', j('ca.cnf'), '-cert', j('root.pem'), '-keyfile',
           j('root.key'), '-extensions', 'inter', '-in', j('ca.csr'), '-out', j('ca.pem'),
           '-notext')
        # the intermediate's own database: the server certificates
        os.makedirs(j('i'))
        open(j('i', 'index.txt'), 'w').close()
        with open(j('i', 'serial'), 'w') as fh:
            fh.write('2000\n')
        with open(j('i.cnf'), 'w') as fh:
            with open(j('ca.cnf')) as src:
                fh.write(src.read().replace('dir = %s' % d, 'dir = %s' % j('i')))
        for name in ('good', 'bad', 'ocspsign'):
            sh('openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', j(name + '.key'),
               '-out', j(name + '.csr'), '-subj', '/CN=%s.example.test' % name, '-addext',
               'subjectAltName=DNS:%s.example.test' % name)
            sh('openssl', 'ca', '-batch', '-config', j('i.cnf'), '-cert', j('ca.pem'), '-keyfile',
               j('ca.key'), '-extensions', 'ocsp' if name == 'ocspsign' else 'srv', '-in',
               j(name + '.csr'), '-out', j(name + '.pem'), '-notext')
        sh('openssl', 'ca', '-batch', '-config', j('i.cnf'), '-cert', j('ca.pem'), '-keyfile',
           j('ca.key'), '-revoke', j('bad.pem'), '-crl_reason', 'keyCompromise')
        sh('openssl', 'ca', '-batch', '-config', j('i.cnf'), '-cert', j('ca.pem'), '-keyfile',
           j('ca.key'), '-gencrl', '-out', j('ca.crl.pem'))
        os.makedirs(j('www'))
        sh('openssl', 'crl', '-in', j('ca.crl.pem'), '-outform', 'DER', '-out',
           j('www', 'ca.crl'))
        # (a connection that sends nothing holds openssl's responder: it is waited for by its
        # own words, never by a connection made to see whether it is up)
        cls.olog = open(j('ocsp.log'), 'w')
        cls.procs.append(subprocess.Popen(
            ['openssl', 'ocsp', '-port', str(cls.ocsp_port), '-ignore_err', '-timeout', '5',
             '-index', j('i', 'index.txt'), '-CA', j('ca.pem'), '-rsigner', j('ocspsign.pem'),
             '-rkey', j('ocspsign.key'), '-nmin', '5'], stdout=cls.olog, stderr=cls.olog))
        for _ in range(100):
            with open(j('ocsp.log')) as fh:
                if 'waiting for OCSP client' in fh.read():
                    break
            time.sleep(0.1)
        www = j('www')

        class H(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *a, **k):
                http.server.SimpleHTTPRequestHandler.__init__(self, *a, directory=www, **k)

            def log_message(self, *a):
                pass
        cls.httpd = http.server.ThreadingHTTPServer(('127.0.0.1', cls.http_port), H)
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        for p in (cls.http_port,):
            for _ in range(60):
                try:
                    socket.create_connection(('127.0.0.1', p), timeout=1).close()
                    break
                except OSError:
                    time.sleep(0.1)
        # a stapled answer for the good one, made by asking the responder
        sh('openssl', 'ocsp', '-issuer', j('ca.pem'), '-cert', j('good.pem'), '-url',
           'http://127.0.0.1:%d/' % cls.ocsp_port, '-noverify', '-respout', j('good.ocsp'))
        sh('openssl', 'genpkey', '-genparam', '-algorithm', 'DH', '-pkeyopt', 'group:ffdhe2048',
           '-out', j('ff.pem'))
        with open(j('chain.pem'), 'w') as fh:
            fh.write(rd(j('ca.pem')) + rd(j('root.pem')))
        cls.good = cls.serve('good', ['-status_file', j('good.ocsp'), '-cert_chain',
                                      j('chain.pem'), '-dhparam', j('ff.pem'), '-cipher',
                                      'ECDHE+AESGCM:DHE+AESGCM'])
        cls.bad = cls.serve('bad', ['-cert_chain', j('ca.pem')])
        cls.was_ok = P._url_ok
        P._url_ok = lambda url: True                   # the responder is on loopback here

    @classmethod
    def serve(cls, name, more):
        port = free_port()
        p = subprocess.Popen(['openssl', 's_server', '-accept', '127.0.0.1:%d' % port, '-cert',
                              cls.j(name + '.pem'), '-key', cls.j(name + '.key'), '-www'] + more,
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
        P._url_ok = cls.was_ok
        cls.httpd.shutdown()
        cls.olog.close()
        for p in cls.procs:
            p.kill()
            p.wait(10)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_good_server(self):
        r = T.scan('127.0.0.1', self.good, 'good.example.test', budget=70)
        # DH: the published prime, named; a new value on each connection
        dh = r['dh']['dhe']
        self.assertEqual(dh['known'], 'ffdhe2048 (RFC 7919)')
        self.assertTrue(dh['safe'])
        self.assertFalse(dh['reuse'])
        self.assertIs(r['dh']['ecdhe_reuse'], False)
        self.assertIn('rsa_pss_rsae_sha256', [x['name'] for x in r['sigalgs']])
        self.assertTrue(all(x['ok'] for x in r['intolerance']), r['intolerance'])
        self.assertEqual(len(r['intolerance']), 3)
        self.assertEqual(r['ccs']['state'], 'no', r['ccs'])
        self.assertIn(r['heartbleed']['state'], ('no', 'untested'))
        self.assertTrue(r['features']['resumption']['ticket'])
        self.assertTrue(r['features']['resumption']['id'])
        # the chain: server, intermediate, root - in order, the root sent for nothing
        ch = r['chain']
        self.assertEqual([c['subject'] for c in ch['certs']],
                         ['good.example.test', 'Probe Intermediate', 'Probe Root'])
        self.assertTrue(all(c['link'] in (True, None) for c in ch['certs']))
        self.assertIn('the root is sent along (not needed)', ch['issues'])
        # revocation: stapled good, OCSP good, CRL good
        rv = r['revocation']
        self.assertEqual(rv['stapled']['status'], 'good', rv)
        self.assertEqual(rv['ocsp']['status'], 'good', rv)
        self.assertEqual(rv['crl']['status'], 'good', rv)
        self.assertEqual(rv['crl']['entries'], 1)
        self.assertEqual(rv['state'], 'good')
        v = {x['name']: x for x in r['vulns']}
        self.assertEqual(v['Revoked certificate']['state'], 'no')
        self.assertEqual(v['CCS injection (CVE-2014-0224)']['state'], 'no')

    def test_revoked(self):
        ders = [ssl.PEM_cert_to_DER_cert(rd(self.j(n + '.pem'))) for n in ('bad', 'ca')]
        rv = P.revocation_probe(ders)
        self.assertEqual(rv['ocsp']['status'], 'revoked', rv)
        self.assertEqual(rv['crl']['status'], 'revoked', rv)
        self.assertEqual(rv['crl']['reason'], 'keyCompromise')
        self.assertEqual(rv['state'], 'revoked')
        r = T.scan('127.0.0.1', self.bad, 'bad.example.test', budget=60)
        self.assertEqual(r['revocation']['state'], 'revoked')
        self.assertEqual(r['rating']['grade'], 'T')
        self.assertIn('the certificate is revoked', [c['why'] for c in r['rating']['caps']])
        self.assertIsNone(r['revocation']['stapled'])

    def test_chain_root_twice(self):
        # a server that sends its root twice (1.0.162): said once, not "out of order"
        ders = [ssl.PEM_cert_to_DER_cert(rd(self.j(n + '.pem')))
                for n in ('good', 'ca', 'root', 'root')]
        ch = P.chain_probe(ders, True, '')
        self.assertEqual([c['notes'] for c in ch['certs']][2:],
                         [['the root itself - sent for nothing'], ['sent twice']])
        self.assertIn('a certificate is sent twice', ch['issues'])
        self.assertNotIn('the certificates are not in order (each must be followed by its '
                         'issuer)', ch['issues'])

    def test_known_primes_and_judge(self):
        k = P.known_primes()
        self.assertEqual(len(k), 13)
        for p in k:
            self.assertTrue(P.probably_prime((p - 1) // 2, 2))
        p1024 = next(p for p, n in k.items() if 'group 2' in n)
        self.assertEqual(P.dh_judge(p1024, 2)['tone'], 'bad')
        self.assertFalse(P.dh_judge(p1024 + 2, 2)['safe'])
        self.assertEqual(P.sct_count(b'\x00\x08\x00\x02ab\x00\x02cd'), 2)


if __name__ == '__main__':
    unittest.main(verbosity=2)
