# -*- coding: utf-8 -*-
"""
DNSSEC, validated here (1.0.160) - for the TLS test of a server (tlsscan.py): whether the
answers about a name are signed, and every signature checked by acme itself from the root's
key down - not taken from a resolver's word (its AD bit is said beside, for what it is worth).

    check(name, extra=[(name, type)...], store=None) -> {
        state: secure | insecure | bogus | unknown, says,
        chain: [{zone, state, ds: [...], keys: [...], sig: {...}, says}],
        records: [{name, type, state, says, ttl, expires, signer}],
        resolver: {servers, ad}, took_ms}

The resolver of Settings → DNS (the "public" function) is asked with DO and CD - the records
with their signatures, whatever it thinks of them. The root's trust anchors are the two KSKs of
IANA (20326 and 38696). Algorithms: RSA/SHA-1, RSA/SHA-256, RSA/SHA-512, ECDSA P-256/SHA-256,
ECDSA P-384/SHA-384, Ed25519 - verified in plain Python (no library, no openssl). A zone that is
not signed is "insecure" (no DS in its parent - said from the answer, its denial not proved by
NSEC/NSEC3); a signature that fails, has run out or is not yet valid is "bogus".
"""
from __future__ import annotations

import hashlib
import struct
import time

from acmelib.plugins.challenges import _dns as D

# IANA's root trust anchors (root-anchors.xml): (key tag, algorithm, digest type, digest)
ROOT_DS = [(20326, 8, 2, 'E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D'),
           (38696, 8, 2, '683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16')]
ALGS = {1: 'RSA/MD5', 3: 'DSA/SHA-1', 5: 'RSA/SHA-1', 6: 'DSA-NSEC3-SHA1',
        7: 'RSA/SHA-1-NSEC3', 8: 'RSA/SHA-256', 10: 'RSA/SHA-512', 12: 'GOST R 34.10-2001',
        13: 'ECDSA P-256/SHA-256', 14: 'ECDSA P-384/SHA-384', 15: 'Ed25519', 16: 'Ed448'}
DIGESTS = {1: 'SHA-1', 2: 'SHA-256', 3: 'GOST', 4: 'SHA-384'}
T_A, T_CNAME, T_DS, T_RRSIG, T_DNSKEY, T_AAAA, T_TLSA, T_CAA = 1, 5, 43, 46, 48, 28, 52, 257
TYPE_WORDS = {1: 'A', 5: 'CNAME', 28: 'AAAA', 43: 'DS', 48: 'DNSKEY', 52: 'TLSA', 257: 'CAA'}
TIMEOUT = 3.0


# ---------------------------------------------------------------------------
# The signatures: RSA, ECDSA, Ed25519 in plain Python
# ---------------------------------------------------------------------------
_DI = {'sha1': bytes.fromhex('3021300906052b0e03021a05000414'),
       'sha256': bytes.fromhex('3031300d060960864801650304020105000420'),
       'sha512': bytes.fromhex('3051300d060960864801650304020305000440')}


def rsa_verify(key, sig, data, hname):
    if not key:
        return False
    if key[0] == 0:
        el = struct.unpack('>H', key[1:3])[0]
        e, n = key[3:3 + el], key[3 + el:]
    else:
        el = key[0]
        e, n = key[1:1 + el], key[1 + el:]
    e, nn = int.from_bytes(e, 'big'), int.from_bytes(n, 'big')
    k = len(n.lstrip(b'\x00')) if n else 0
    s = int.from_bytes(sig, 'big')
    if not nn or s >= nn:
        return False
    m = pow(s, e, nn).to_bytes(k, 'big')
    h = hashlib.new(hname, data).digest()
    t = _DI[hname] + h
    want = b'\x00\x01' + b'\xff' * (k - len(t) - 3) + b'\x00' + t
    return m == want


class _Curve(object):
    def __init__(self, p, n, a, b, gx, gy, hname):
        self.p, self.n, self.a, self.b = p, n, a, b
        self.g = (gx, gy)
        self.hname = hname

    def add(self, P, Q):
        if P is None:
            return Q
        if Q is None:
            return P
        p = self.p
        if P[0] == Q[0]:
            if (P[1] + Q[1]) % p == 0:
                return None
            lam = (3 * P[0] * P[0] + self.a) * pow(2 * P[1], -1, p) % p
        else:
            lam = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p) % p
        x = (lam * lam - P[0] - Q[0]) % p
        return (x, (lam * (P[0] - x) - P[1]) % p)

    def mul(self, k, P):
        R = None
        while k:
            if k & 1:
                R = self.add(R, P)
            P = self.add(P, P)
            k >>= 1
        return R

    def on(self, P):
        x, y = P
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0


P256 = _Curve(2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1,
              0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551, -3,
              0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
              0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
              0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5, 'sha256')
P384 = _Curve(2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1,
              0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
              -3,
              0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
              0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
              0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
              'sha384')


def ecdsa_verify(curve, key, sig, data):
    ln = (curve.n.bit_length() + 7) // 8
    if len(key) != 2 * ln or len(sig) != 2 * ln:
        return False
    Q = (int.from_bytes(key[:ln], 'big'), int.from_bytes(key[ln:], 'big'))
    if not curve.on(Q):
        return False
    r, s = int.from_bytes(sig[:ln], 'big'), int.from_bytes(sig[ln:], 'big')
    n = curve.n
    if not (0 < r < n and 0 < s < n):
        return False
    e = int.from_bytes(hashlib.new(curve.hname, data).digest(), 'big')
    w = pow(s, -1, n)
    X = curve.add(curve.mul(e * w % n, curve.g), curve.mul(r * w % n, Q))
    return X is not None and X[0] % n == r


# Ed25519 (RFC 8032, 5.1.7)
_EP = 2 ** 255 - 19
_ED = -121665 * pow(121666, -1, _EP) % _EP
_EQ = 2 ** 252 + 27742317777372353535851937790883648493
_EI = pow(2, (_EP - 1) // 4, _EP)


def _ed_xrec(y, sign):
    xx = (y * y - 1) * pow(_ED * y * y + 1, -1, _EP)
    x = pow(xx, (_EP + 3) // 8, _EP)
    if (x * x - xx) % _EP:
        x = x * _EI % _EP
    if (x * x - xx) % _EP:
        return None
    if x & 1 != sign:
        x = _EP - x
    return x


def _ed_dec(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, 'little')
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= _EP:
        return None
    x = _ed_xrec(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _EP)


def _ed_add(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % _EP
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % _EP
    C = 2 * P[3] * Q[3] * _ED % _EP
    Dd = 2 * P[2] * Q[2] % _EP
    E, F, G, H = B - A, Dd - C, Dd + C, B + A
    return (E * F % _EP, G * H % _EP, F * G % _EP, E * H % _EP)


def _ed_mul(k, P):
    R = (0, 1, 1, 0)
    while k:
        if k & 1:
            R = _ed_add(R, P)
        P = _ed_add(P, P)
        k >>= 1
    return R


def _ed_eq(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % _EP == 0 and (P[1] * Q[2] - Q[1] * P[2]) % _EP == 0


_EGY = 4 * pow(5, -1, _EP) % _EP
_EG = (_ed_xrec(_EGY, 0), _EGY, 1, _ed_xrec(_EGY, 0) * _EGY % _EP)


def ed25519_verify(key, sig, data):
    if len(sig) != 64:
        return False
    A = _ed_dec(key)
    R = _ed_dec(sig[:32])
    if A is None or R is None:
        return False
    S = int.from_bytes(sig[32:], 'little')
    if S >= _EQ:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + key + data).digest(), 'little') % _EQ
    return _ed_eq(_ed_mul(S, _EG), _ed_add(R, _ed_mul(h, A)))


def sig_verify(alg, key, sig, data):
    """True / False; None for an algorithm not checked here."""
    if alg in (5, 7):
        return rsa_verify(key, sig, data, 'sha1')
    if alg == 8:
        return rsa_verify(key, sig, data, 'sha256')
    if alg == 10:
        return rsa_verify(key, sig, data, 'sha512')
    if alg == 13:
        return ecdsa_verify(P256, key, sig, data)
    if alg == 14:
        return ecdsa_verify(P384, key, sig, data)
    if alg == 15:
        return ed25519_verify(key, sig, data)
    return None


def key_tag(rdata):
    ac = 0
    for i, b in enumerate(rdata):
        ac += b if i & 1 else b << 8
    ac += (ac >> 16) & 0xFFFF
    return ac & 0xFFFF


def key_bits(alg, key):
    if alg in (5, 7, 8, 10) and key:
        if key[0] == 0:
            el = struct.unpack('>H', key[1:3])[0]
            n = key[3 + el:]
        else:
            n = key[1 + key[0]:]
        return len(n.lstrip(b'\x00')) * 8
    return {13: 256, 14: 384, 15: 256, 16: 456}.get(alg, 0)


# ---------------------------------------------------------------------------
# Asking, and the canonical form of what was answered
# ---------------------------------------------------------------------------
def wire_name(name):
    return D.name_to_wire(norm(name), lower=True)


def norm(name):
    n = str(name or '').strip().lower().rstrip('.')
    return n + '.' if n else '.'


def labels_of(name):
    n = norm(name)
    return 0 if n == '.' else n.rstrip('.').count('.') + 1


def parent_of(name):
    n = norm(name)
    if n == '.':
        return None
    rest = n.split('.', 1)[1]
    return rest if rest else '.'


class Asker(object):
    def __init__(self, servers, port=53, tcp=False, timeout=TIMEOUT):
        self.servers = list(servers)
        self.port = port
        self.tcp = tcp
        self.timeout = timeout
        self.cache = {}
        self.asked = 0

    def ask(self, name, qtype, cd=True):
        k = (norm(name), qtype, cd)
        if k in self.cache:
            return self.cache[k]
        last = None
        for srv in self.servers:
            host, port = D.split_hostport(srv, self.port)
            q = D.make_query(norm(name), qtype, do=True)
            if cd:
                q.flags |= 0x0010
            try:
                self.asked += 1
                data = D.exchange(host, q.to_wire(), port=port, timeout=self.timeout,
                                  tcp=self.tcp)
                m = D.parse(data)
            except (D.DnsError, D.FormErr, OSError) as e:
                last = e
                continue
            if m.rcode in (D.NOERROR, D.NXDOMAIN):
                self.cache[k] = m
                return m
            last = D.DnsError('%s said %s' % (srv, D.RCODES.get(m.rcode, m.rcode)))
        raise D.DnsError('no DNS server answered for %s %s (%s)' % (
            norm(name), TYPE_WORDS.get(qtype, qtype), last or 'none asked'))


# The names inside a record's data (RFC 4034 6.2, RFC 6840 5.1): their layout by type - 'n' a
# name, a number the bytes before it, 'r' the rest as it is. These names may come compressed and
# in any case; the signature covers them whole and in lower case (1.0.162: MX and SOA were taken
# as they came - a compressed MX "did not verify" in every signed zone).
_RDATA_NAMES = {2: ['n'], 5: ['n'], 12: ['n'], 39: ['n'], 3: ['n'], 4: ['n'], 7: ['n'],
                8: ['n'], 9: ['n'], 6: ['n', 'n', 'r'], 14: ['n', 'n'], 15: [2, 'n'],
                17: ['n', 'n'], 18: [2, 'n'], 21: [2, 'n'], 26: [2, 'n', 'n'], 33: [6, 'n'],
                36: [2, 'n']}
_NAMES_IN_RDATA = set(_RDATA_NAMES)


def _rdata(m, rr):
    """The record's data in canonical form: each name inside it whole and in lower case, as the
    signature covers it."""
    lay = _RDATA_NAMES.get(rr.rtype)
    if not lay:
        return bytes(rr.raw)
    _n, at = D.read_name(m.wire, rr.offset)
    rdlen = struct.unpack('>H', m.wire[at + 8:at + 10])[0]
    p, end = at + 10, at + 10 + rdlen
    out = b''
    for part in lay:
        if part == 'n':
            name, p = D.read_name(m.wire, p)
            out += wire_name(name)
        elif part == 'r':
            out += m.wire[p:end]
            p = end
        else:
            out += m.wire[p:p + part]
            p += part
    return out


def rrset(m, name, rtype, sections=('answer',)):
    """(records, signatures) of one name and type in a message."""
    n = norm(name)
    recs, sigs = [], []
    for sec in sections:
        for rr in getattr(m, sec):
            if norm(rr.name) != n:
                continue
            if rr.rtype == rtype:
                recs.append(rr)
            elif rr.rtype == T_RRSIG and len(rr.raw) >= 18 and \
                    struct.unpack('>H', rr.raw[:2])[0] == rtype:
                sigs.append(rr)
    return recs, sigs


def parse_rrsig(m, rr):
    raw = bytes(rr.raw)
    covered, alg, labels, ottl, exp, inc, tag = struct.unpack('>HBBIIIH', raw[:18])
    # the signer's name is not compressed (RFC 4034 3.1.7)
    signer, at = D.read_name(raw, 18)
    return {'covered': covered, 'alg': alg, 'labels': labels, 'ottl': ottl, 'exp': exp,
            'inc': inc, 'tag': tag, 'signer': norm(signer), 'head': raw[:at],
            'sig': raw[at:]}


def signed_data(m, sig, name, recs):
    owner = norm(name)
    nl = labels_of(owner)
    if sig['labels'] < nl:                      # a wildcard expanded
        owner = '*.' + '.'.join(owner.rstrip('.').split('.')[nl - sig['labels']:]) + '.'
    ow = wire_name(owner)
    rds = sorted(set(_rdata(m, rr) for rr in recs))
    body = b''.join(ow + struct.pack('>HHIH', sig['covered'], 1, sig['ottl'], len(rd)) + rd
                    for rd in rds)
    head = sig['head'][:18] + wire_name(sig['signer'])
    return head + body


def _when(ts):
    return time.strftime('%Y-%m-%d %H:%M', time.gmtime(ts)) + ' UTC'


def verify_rrset(m, name, rtype, recs, sigs, keys, now):
    """(ok, says, the signature used) - checked with the zone's keys {tag: [(alg, key)]}."""
    if not recs:
        return False, 'no record to check', None
    if not sigs:
        return False, 'no signature (RRSIG) with it', None
    whys = []
    for srr in sigs:
        s = parse_rrsig(m, srr)
        if not s['inc'] <= now <= s['exp']:
            whys.append('the signature is valid %s - %s' % (_when(s['inc']), _when(s['exp'])))
            continue
        cands = [k for k in keys.get(s['tag'], []) if k[0] == s['alg']]
        if not cands:
            whys.append('no key %d (%s) of %s' % (s['tag'], ALGS.get(s['alg'], s['alg']),
                                                   s['signer']))
            continue
        data = signed_data(m, s, name, recs)
        for alg, key in cands:
            got = sig_verify(alg, key, s['sig'], data)
            if got is None:
                whys.append('the algorithm %s is not checked here' % ALGS.get(alg, alg))
            elif got:
                return True, 'signed by %s with key %d (%s), valid until %s' % (
                    s['signer'], s['tag'], ALGS.get(alg, alg), _when(s['exp'])), s
            else:
                whys.append('the signature by key %d does not verify' % s['tag'])
    return False, '; '.join(dict.fromkeys(whys)) or 'no signature verifies', None


# ---------------------------------------------------------------------------
# The chain of trust
# ---------------------------------------------------------------------------
class Validator(object):
    def __init__(self, asker, now=None):
        self.a = asker
        self.now = int(now or time.time())
        self.zones = {}         # zone -> {state, keys {tag: [(alg, key)]}, ...}

    def zone(self, z):
        """The keys of zone `z`, validated from the root - {state, keys, ds, keyinfo, says}."""
        z = norm(z)
        if z in self.zones:
            return self.zones[z]
        out = {'zone': z, 'state': 'unknown', 'keys': {}, 'ds': [], 'keyinfo': [], 'says': '',
               'sig': None}
        self.zones[z] = out
        try:
            mk = self.a.ask(z, T_DNSKEY)
        except D.DnsError as e:
            out['says'] = str(e)
            return out
        recs, sigs = rrset(mk, z, T_DNSKEY)
        dnskeys = []
        for rr in recs:
            raw = bytes(rr.raw)
            if len(raw) < 4:
                continue
            flags, proto, alg = struct.unpack('>HBB', raw[:4])
            dnskeys.append({'flags': flags, 'alg': alg, 'key': raw[4:], 'rdata': raw,
                            'tag': key_tag(raw)})
        out['keyinfo'] = [{'tag': k['tag'], 'alg': ALGS.get(k['alg'], k['alg']),
                           'role': 'KSK' if k['flags'] & 1 else 'ZSK',
                           'bits': key_bits(k['alg'], k['key'])} for k in dnskeys]
        # the DS: of IANA for the root, else from the parent, itself validated
        if z == '.':
            ds = [{'tag': t, 'alg': a, 'dt': d, 'digest': bytes.fromhex(h), 'ok': True}
                  for t, a, d, h in ROOT_DS]
            out['ds_says'] = 'the root\'s trust anchors of IANA'
        else:
            try:
                md = self.a.ask(z, T_DS)
            except D.DnsError as e:
                out['says'] = str(e)
                return out
            drecs, dsigs = rrset(md, z, T_DS)
            if not drecs:
                par = parent_of(z)
                pz = self.zone_of(par)
                out['state'] = 'insecure' if pz.get('state') in ('secure', 'insecure') else \
                    pz.get('state', 'unknown')
                out['says'] = ('%s is not signed - its parent has no DS for it' % z) \
                    if pz.get('state') == 'secure' else (pz.get('says') or 'its parent is not '
                                                          'signed')
                return out
            signer = parse_rrsig(md, dsigs[0])['signer'] if dsigs else parent_of(z)
            pz = self.zone(signer)
            if pz['state'] != 'secure':
                out['state'] = pz['state']
                out['says'] = 'the parent %s is %s' % (signer, pz['state'])
                return out
            ok, says, _s = verify_rrset(md, z, T_DS, drecs, dsigs, pz['keys'], self.now)
            ds = []
            for rr in drecs:
                raw = bytes(rr.raw)
                t, a, d = struct.unpack('>HBB', raw[:4])
                ds.append({'tag': t, 'alg': a, 'dt': d, 'digest': raw[4:], 'ok': ok})
            out['ds_says'] = says
            if not ok:
                out['state'] = 'bogus'
                out['says'] = 'its DS in %s: %s' % (signer, says)
                out['ds'] = _ds_public(ds, dnskeys, z)
                return out
        # a DNSKEY the DS points at, and the DNSKEY set signed by such a key
        anchors = {}
        for d in ds:
            for k in dnskeys:
                if k['tag'] != d['tag'] or k['alg'] != d['alg']:
                    continue
                h = {1: 'sha1', 2: 'sha256', 4: 'sha384'}.get(d['dt'])
                if h and hashlib.new(h, wire_name(z) + k['rdata']).digest() == d['digest']:
                    anchors.setdefault(k['tag'], []).append((k['alg'], k['key']))
        out['ds'] = _ds_public(ds, dnskeys, z)
        if not anchors:
            out['state'] = 'bogus'
            out['says'] = 'no DNSKEY of %s matches its DS' % z
            return out
        ok, says, s = verify_rrset(mk, z, T_DNSKEY, recs, sigs, anchors, self.now)
        if not ok:
            out['state'] = 'bogus'
            out['says'] = 'its DNSKEY set: %s' % says
            return out
        keys = {}
        for k in dnskeys:
            keys.setdefault(k['tag'], []).append((k['alg'], k['key']))
        out.update(state='secure', keys=keys, says=says,
                   sig={'expires': _when(s['exp']), 'tag': s['tag']} if s else None)
        return out

    def zone_of(self, name):
        """The zone that holds `name`: the owner of the SOA the answer about it carries (in its
        answer at a zone's apex, in its authority below it)."""
        n = norm(name)
        for _ in range(12):
            try:
                m = self.a.ask(n, 6)
            except D.DnsError as e:
                return {'zone': n, 'state': 'unknown', 'says': str(e), 'keys': {}}
            soa = [rr for rr in list(m.answer) + list(m.authority) if rr.rtype == 6]
            if soa:
                return self.zone(soa[0].name)
            if n == '.':
                break
            n = parent_of(n)
        return {'zone': '.', 'state': 'unknown', 'says': 'no zone found above %s' % name,
                'keys': {}}

    def record(self, name, rtype):
        """One RRset (a CNAME followed), validated: {name, type, state, says, ...}."""
        out = {'name': norm(name), 'type': TYPE_WORDS.get(rtype, str(rtype)), 'state': 'unknown',
               'says': '', 'values': []}
        try:
            m = self.a.ask(name, rtype)
        except D.DnsError as e:
            out['says'] = str(e)
            return out
        n = norm(name)
        hops = 0
        while hops < 8:
            recs, sigs = rrset(m, n, rtype)
            if recs:
                break
            crecs, csigs = rrset(m, n, T_CNAME)
            if not crecs:
                break
            r = self._check(m, n, T_CNAME, crecs, csigs)
            if r['state'] != 'secure':
                out.update(state=r['state'], says='the CNAME %s: %s' % (n, r['says']))
                return out
            n = norm(crecs[0].text or '')
            hops += 1
        recs, sigs = rrset(m, n, rtype)
        if not recs:
            if m.rcode == D.NXDOMAIN:
                out['says'] = 'there is no such name'
            else:
                out['says'] = 'there is no such record'
            out['state'] = 'none'
            z = self.zone_of(n)
            out['zone_state'] = z.get('state')
            return out
        out['values'] = [rr.text or '' for rr in recs][:20]
        out['ttl'] = min(rr.ttl for rr in recs)
        r = self._check(m, n, rtype, recs, sigs)
        out.update(r)
        out['name'] = n
        return out

    def _check(self, m, n, rtype, recs, sigs):
        if not sigs:
            z = self.zone_of(n)
            if z['state'] == 'insecure':
                return {'state': 'insecure', 'says': z['says'] or 'its zone is not signed'}
            if z['state'] == 'secure':
                return {'state': 'bogus', 'says': 'its zone %s is signed, yet the record comes '
                        'without a signature' % z['zone']}
            return {'state': z['state'], 'says': z['says'] or 'not known'}
        signer = parse_rrsig(m, sigs[0])['signer']
        z = self.zone(signer)
        if z['state'] != 'secure':
            return {'state': z['state'], 'says': 'its zone %s: %s' % (signer, z['says']),
                    'signer': signer}
        ok, says, s = verify_rrset(m, n, rtype, recs, sigs, z['keys'], self.now)
        return {'state': 'secure' if ok else 'bogus', 'says': says, 'signer': signer,
                'expires': _when(s['exp']) if s else ''}


def _ds_public(ds, dnskeys, z):
    out = []
    for d in ds:
        hit = any(k['tag'] == d['tag'] and k['alg'] == d['alg'] for k in dnskeys)
        out.append({'tag': d['tag'], 'alg': ALGS.get(d['alg'], d['alg']),
                    'digest_type': DIGESTS.get(d['dt'], d['dt']), 'key_there': hit,
                    'digest': d['digest'].hex()[:16] + '…'})
    return out


def _servers(store):
    from acmelib.certs import dnssets
    r = dnssets.resolver('public', store)
    servers = list(r) or list(dnssets.PUBLIC_SERVERS)
    return servers, getattr(r, 'protocol', 'udp'), getattr(r, 'default_port', 53), \
        getattr(r, 'name', '')


def check(name, extra=(), store=None, servers=None, now=None):
    """The name's A and AAAA, and `extra` (name, type) RRsets, validated from the root."""
    t0 = time.time()
    proto = 'udp'
    port = 53
    set_name = ''
    if servers is None:
        try:
            servers, proto, port, set_name = _servers(store)
        except Exception:                               # noqa: BLE001
            from acmelib.certs import dnssets
            servers = list(dnssets.PUBLIC_SERVERS)
    if proto == 'dot':
        # the signatures are asked over plain DNS of the same servers' public twins
        from acmelib.certs import dnssets
        servers, port = list(dnssets.PUBLIC_SERVERS), 53
    a = Asker(servers, port=port if isinstance(port, int) else 53, tcp=proto == 'tcp')
    v = Validator(a, now)
    out = {'name': norm(name), 'records': [], 'chain': [], 'state': 'unknown', 'says': '',
           'resolver': {'servers': servers[:4], 'set': set_name, 'ad': None}}
    # does the resolver give signatures at all (DO)? - a resolver that strips them leaves
    # everything "unsigned"; the public resolvers are asked instead then
    try:
        root = a.ask('.', T_DNSKEY)
        if not rrset(root, '.', T_DNSKEY)[1]:
            from acmelib.certs import dnssets
            a = Asker(list(dnssets.PUBLIC_SERVERS))
            v = Validator(a, now)
            out['resolver']['note'] = ('the resolvers of Settings → DNS give no signatures - '
                                       'the public ones were asked')
            out['resolver']['servers'] = list(dnssets.PUBLIC_SERVERS)
    except D.DnsError as e:
        out['says'] = str(e)
        out['took_ms'] = int(1000 * (time.time() - t0))
        return out
    wanted = [(name, T_A), (name, T_AAAA)] + [(n, t) for n, t in extra]
    for n, t in wanted:
        out['records'].append(v.record(n, t))
    # the resolver's own word: AD on an ordinary question (DO, no CD)
    try:
        m = a.ask(name, T_A, cd=False)
        out['resolver']['ad'] = bool(m.flags & 0x0020)
    except D.DnsError:
        pass
    for z, info in sorted(v.zones.items(), key=lambda kv: labels_of(kv[0])):
        out['chain'].append({'zone': z, 'state': info['state'], 'says': info.get('says') or '',
                             'ds': info.get('ds') or [], 'ds_says': info.get('ds_says') or '',
                             'keys': info.get('keyinfo') or [], 'sig': info.get('sig')})
    st = [r['state'] for r in out['records'] if r['state'] != 'none']
    if any(s == 'bogus' for s in st):
        out['state'] = 'bogus'
        out['says'] = next(r['says'] for r in out['records'] if r['state'] == 'bogus')
    elif st and all(s == 'secure' for s in st):
        out['state'] = 'secure'
        out['says'] = 'every answer is signed, and every signature checks out from the root'
    elif any(s == 'insecure' for s in st):
        out['state'] = 'insecure'
        out['says'] = next(r['says'] for r in out['records'] if r['state'] == 'insecure')
    else:
        out['says'] = next((r['says'] for r in out['records'] if r['says']), 'not known')
    out['asked'] = a.asked
    out['took_ms'] = int(1000 * (time.time() - t0))
    return out
