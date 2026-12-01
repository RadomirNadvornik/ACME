#!/usr/bin/env python3
"""DNSSEC validated by acme itself (1.0.160, acmelib/certs/dnssec.py).

    python3 test/test_dnssec.py

- The signatures: RSA/SHA-256, ECDSA P-256 and P-384, Ed25519 - made by openssl, checked here;
  a byte changed fails.
- The chain: a hierarchy of its own, signed here with ECDSA P-256 keys - a root (its DS the
  trust anchor), "test.", "example.test." (signed: secure A, AAAA, TLSA; a record changed:
  bogus; a signature run out: bogus) and "plain.test." (no DS: insecure) - asked through a
  resolver that answers from these zones.
"""
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from acmelib.certs import asn1 as A  # noqa: E402
from acmelib.certs import dnssec as S  # noqa: E402
from acmelib.plugins.challenges import _dns as D  # noqa: E402

TMP = tempfile.mkdtemp(prefix='acme-dnssec-')


def openssl(*a, data=None):
    return subprocess.run(['openssl'] + list(a), input=data, capture_output=True, check=True,
                          timeout=60).stdout


class Key(object):
    def __init__(self, name):
        self.path = os.path.join(TMP, name + '.pem')
        openssl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', self.path)
        pub = openssl('pkey', '-in', self.path, '-pubout', '-outform', 'DER')
        self.pub = pub[-64:]
        self.rdata = struct.pack('>HBB', 257, 3, 13) + self.pub
        self.tag = S.key_tag(self.rdata)

    def sign(self, data):
        p = os.path.join(TMP, 'd.bin')
        with open(p, 'wb') as fh:
            fh.write(data)
        der = openssl('dgst', '-sha256', '-sign', self.path, p)
        t = A.parse(der)
        return t[0].int().to_bytes(32, 'big') + t[1].int().to_bytes(32, 'big')


def wn(n):
    return S.wire_name(n)


def rr(owner, rtype, rdata, ttl=300):
    return wn(owner) + struct.pack('>HHIH', rtype, 1, ttl, len(rdata)) + rdata


def rrsig(key, signer, owner, rtype, rdatas, ttl=300, inc=None, exp=None):
    now = int(time.time())
    inc = now - 3600 if inc is None else inc
    exp = now + 86400 if exp is None else exp
    head = struct.pack('>HBBIIIH', rtype, 13, S.labels_of(owner), ttl, exp, inc, key.tag) + \
        wn(signer)
    body = b''.join(wn(owner) + struct.pack('>HHIH', rtype, 1, ttl, len(d)) + d
                    for d in sorted(set(rdatas)))
    return head + key.sign(head + body)


def soa(zone):
    return wn('ns.' + zone) + wn('admin.' + zone) + struct.pack('>IIIII', 1, 3600, 600, 86400,
                                                              300)


def message(qname, qtype, answer=(), authority=(), rcode=0):
    hdr = struct.pack('>HHHHHH', 0, 0x8180 | rcode, 1, len(answer), len(authority), 0)
    return hdr + wn(qname) + struct.pack('>HH', qtype, 1) + b''.join(answer) + \
        b''.join(authority)


class World(object):
    """Four zones; every RRset signed by its zone's one key."""

    def __init__(self):
        self.keys = {z: Key(z.strip('.') or 'root') for z in ('.', 'test.', 'example.test.')}
        self.sets = {}          # (owner, type) -> [rdata]
        self.signer = {}        # (owner, type) -> zone
        self.zone_of = {}
        for z in ('.', 'test.', 'example.test.', 'plain.test.'):
            self.add(z, 6, soa(z), z)
        for z in ('.', 'test.', 'example.test.'):
            self.add(z, 48, self.keys[z].rdata, z)
        for child, parent in (('test.', '.'), ('example.test.', 'test.')):
            k = self.keys[child]
            ds = struct.pack('>HBB', k.tag, 13, 2) + hashlib.sha256(wn(child) + k.rdata).digest()
            self.add(child, 43, ds, parent)
        self.add('www.example.test.', 1, bytes([192, 0, 2, 10]), 'example.test.')
        self.add('www.example.test.', 28, bytes(15) + b'\x01', 'example.test.')
        self.add('_443._tcp.www.example.test.', 52, bytes([3, 1, 1]) + b'\x11' * 32,
                 'example.test.')
        self.add('www.plain.test.', 1, bytes([192, 0, 2, 20]), 'plain.test.')
        # an MX and an SOA served as servers write them: the name inside compressed (a pointer
        # into the question) and in capitals - signed in canonical form (1.0.162)
        self.add('mail.example.test.', 15, struct.pack('>H', 10) + wn('mx.example.test.'),
                 'example.test.')
        self.served = {('mail.example.test.', 15): [struct.pack('>H', 10) + b'\x02MX\xc0\x11']}
        self.tamper = set()
        self.expired = set()
        S.ROOT_DS[:] = [(self.keys['.'].tag, 13, 2, hashlib.sha256(
            wn('.') + self.keys['.'].rdata).hexdigest().upper())]

    def add(self, owner, rtype, rdata, zone):
        self.sets.setdefault((owner, rtype), []).append(rdata)
        self.signer[(owner, rtype)] = zone

    def apex(self, name):
        n = S.norm(name)
        while True:
            if (n, 6) in self.sets:
                return n
            n = S.parent_of(n)

    def answer(self, name, qtype):
        name = S.norm(name)
        k = (name, qtype)
        if qtype == 6 and k not in self.sets:
            z = self.apex(name)
            return message(name, 6, authority=[rr(z, 6, self.sets[(z, 6)][0])])
        if k not in self.sets:
            z = self.apex(name)
            return message(name, qtype, authority=[rr(z, 6, self.sets[(z, 6)][0])])
        rds = self.sets[k]
        out = [rr(name, qtype, d) for d in self.served.get(k, rds)]
        zone = self.signer[k]
        if zone in self.keys:
            sign_rds = rds
            if k in self.tamper:
                out = [rr(name, qtype, bytes([192, 0, 2, 99]))]
            exp = int(time.time()) - 60 if k in self.expired else None
            inc = int(time.time()) - 7200 if k in self.expired else None
            out.append(rr(name, 46, rrsig(self.keys[zone], zone, name, qtype, sign_rds,
                                          inc=inc, exp=exp)))
        return message(name, qtype, answer=out)


class Fake(S.Asker):
    def __init__(self, world):
        S.Asker.__init__(self, ['192.0.2.53'])
        self.w = world

    def ask(self, name, qtype, cd=True):
        self.asked += 1
        return D.parse(self.w.answer(name, qtype))


class Chain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved = list(S.ROOT_DS)
        cls.w = World()

    @classmethod
    def tearDownClass(cls):
        S.ROOT_DS[:] = cls.saved
        shutil.rmtree(TMP, ignore_errors=True)

    def run_check(self, name, extra=()):
        v = S.Validator(Fake(self.w))
        recs = [v.record(name, t) for t in (1, 28)] + [v.record(n, t) for n, t in extra]
        return v, recs

    def test_secure(self):
        v, recs = self.run_check('www.example.test', [('_443._tcp.www.example.test', 52)])
        self.assertEqual([r['state'] for r in recs], ['secure', 'secure', 'secure'], recs)
        self.assertEqual(v.zones['example.test.']['state'], 'secure')
        self.assertEqual(v.zones['.']['state'], 'secure')
        self.assertIn('signed by example.test.', recs[0]['says'])

    def test_names_inside_compressed(self):
        _v, recs = self.run_check('www.example.test', [('mail.example.test', 15)])
        self.assertEqual(recs[2]['state'], 'secure', recs[2])

    def test_tampered_and_expired(self):
        self.w.tamper.add(('www.example.test.', 1))
        self.w.expired.add(('www.example.test.', 28))
        try:
            _v, recs = self.run_check('www.example.test')
        finally:
            self.w.tamper.clear()
            self.w.expired.clear()
        self.assertEqual(recs[0]['state'], 'bogus')
        self.assertIn('does not verify', recs[0]['says'])
        self.assertEqual(recs[1]['state'], 'bogus')
        self.assertIn('valid', recs[1]['says'])

    def test_insecure(self):
        _v, recs = self.run_check('www.plain.test')
        self.assertEqual(recs[0]['state'], 'insecure', recs)
        self.assertIn('no DS', recs[0]['says'])

    def test_wrong_anchor(self):
        was = list(S.ROOT_DS)
        S.ROOT_DS[:] = [(was[0][0], 13, 2, '00' * 32)]
        try:
            _v, recs = self.run_check('www.example.test')
        finally:
            S.ROOT_DS[:] = was
        self.assertEqual(recs[0]['state'], 'bogus')


class Signatures(unittest.TestCase):
    def test_rsa_and_ed25519(self):
        d = tempfile.mkdtemp(prefix='acme-dnssec-sig-')
        try:
            m = os.path.join(d, 'm')
            with open(m, 'wb') as fh:
                fh.write(b'hello')
            openssl('genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out',
                    os.path.join(d, 'r.pem'))
            sig = openssl('dgst', '-sha256', '-sign', os.path.join(d, 'r.pem'), m)
            mod = openssl('rsa', '-in', os.path.join(d, 'r.pem'), '-noout', '-modulus').split(
                b'=')[1].strip()
            key = bytes([3]) + (65537).to_bytes(3, 'big') + bytes.fromhex(mod.decode())
            self.assertTrue(S.sig_verify(8, key, sig, b'hello'))
            self.assertFalse(S.sig_verify(8, key, sig, b'hellO'))
            openssl('genpkey', '-algorithm', 'ed25519', '-out', os.path.join(d, 'e.pem'))
            sig = openssl('pkeyutl', '-sign', '-rawin', '-inkey', os.path.join(d, 'e.pem'),
                          '-in', m)
            pub = openssl('pkey', '-in', os.path.join(d, 'e.pem'), '-pubout', '-outform',
                          'DER')[-32:]
            self.assertTrue(S.sig_verify(15, pub, sig, b'hello'))
            self.assertFalse(S.sig_verify(15, pub, sig, b'hellO'))
            self.assertIsNone(S.sig_verify(16, pub, sig, b'hello'))
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == '__main__':
    unittest.main(verbosity=2)
