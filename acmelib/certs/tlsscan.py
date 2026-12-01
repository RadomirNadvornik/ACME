# -*- coding: utf-8 -*-
"""
A test of a TLS server (1.0.157) - Show a certificate → fetched from what a server serves →
"The server": everything that can be learnt by talking to it, as an SSL test does.

Python's ssl speaks only what this machine's OpenSSL allows (no SSLv3, no SSLv2, no list of a
server's ciphers), so the server is asked with ClientHellos written here, byte by byte, and its
answer read up to the end of its plaintext part (ServerHello, Certificate, CertificateStatus,
ServerKeyExchange, ServerHelloDone - or the TLS 1.3 ServerHello / HelloRetryRequest, after
which everything is encrypted). No handshake is finished, no key is made, nothing is sent but
hellos - a few hundred short connections, eight at a time, in at most SCAN_S seconds.

    scan(host, port, sni, store=None) -> {
      protocols [{name, offered}], ciphers {proto: {suites [...], server_order}},
      tls13 {suites, groups}, groups {tls12 [...], tls13 [...], pqc}, features {...},
      sims [{client, ok, proto, suite, group, why}], vulns [{name, state, tone, says}],
      http {...}, caa {...}, chain {...}, rating {grade, scores, caps, says}, took_ms}

What is not tested actively, and is said so: Heartbleed (only whether the heartbeat extension
is on), ROBOT, insecure client-initiated renegotiation, ticket and session reuse across
connections, 0-RTT data.
"""
from __future__ import annotations

import concurrent.futures as CF
import hashlib
import os
import re
import socket
import ssl
import struct
import sys
import threading
import time

SCAN_S = 80
TIMEOUT = 6.0
WORKERS = 8
HRR_RANDOM = bytes.fromhex('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c')

# ---------------------------------------------------------------------------
# The cipher suites asked for: code -> (IANA name, key exchange, authentication, bits)
# ---------------------------------------------------------------------------
_RAW = '''
1301 TLS_AES_128_GCM_SHA256 TLS13 - 128
1302 TLS_AES_256_GCM_SHA384 TLS13 - 256
1303 TLS_CHACHA20_POLY1305_SHA256 TLS13 - 256
1304 TLS_AES_128_CCM_SHA256 TLS13 - 128
1305 TLS_AES_128_CCM_8_SHA256 TLS13 - 128
c02b TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 ECDHE ECDSA 128
c02c TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 ECDHE ECDSA 256
cca9 TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 ECDHE ECDSA 256
c0ac TLS_ECDHE_ECDSA_WITH_AES_128_CCM ECDHE ECDSA 128
c0ad TLS_ECDHE_ECDSA_WITH_AES_256_CCM ECDHE ECDSA 256
c0ae TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8 ECDHE ECDSA 128
c0af TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8 ECDHE ECDSA 256
c023 TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 ECDHE ECDSA 128
c024 TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384 ECDHE ECDSA 256
c009 TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA ECDHE ECDSA 128
c00a TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA ECDHE ECDSA 256
c05c TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256 ECDHE ECDSA 128
c05d TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384 ECDHE ECDSA 256
c072 TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256 ECDHE ECDSA 128
c073 TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384 ECDHE ECDSA 256
c008 TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA ECDHE ECDSA 112
c007 TLS_ECDHE_ECDSA_WITH_RC4_128_SHA ECDHE ECDSA 128
c006 TLS_ECDHE_ECDSA_WITH_NULL_SHA ECDHE ECDSA 0
c02f TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 ECDHE RSA 128
c030 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 ECDHE RSA 256
cca8 TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 ECDHE RSA 256
c027 TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 ECDHE RSA 128
c028 TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 ECDHE RSA 256
c013 TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA ECDHE RSA 128
c014 TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA ECDHE RSA 256
c060 TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256 ECDHE RSA 128
c061 TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384 ECDHE RSA 256
c076 TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256 ECDHE RSA 128
c077 TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384 ECDHE RSA 256
c012 TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA ECDHE RSA 112
c011 TLS_ECDHE_RSA_WITH_RC4_128_SHA ECDHE RSA 128
c010 TLS_ECDHE_RSA_WITH_NULL_SHA ECDHE RSA 0
009e TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 DHE RSA 128
009f TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 DHE RSA 256
ccaa TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256 DHE RSA 256
c09e TLS_DHE_RSA_WITH_AES_128_CCM DHE RSA 128
c09f TLS_DHE_RSA_WITH_AES_256_CCM DHE RSA 256
0067 TLS_DHE_RSA_WITH_AES_128_CBC_SHA256 DHE RSA 128
006b TLS_DHE_RSA_WITH_AES_256_CBC_SHA256 DHE RSA 256
0033 TLS_DHE_RSA_WITH_AES_128_CBC_SHA DHE RSA 128
0039 TLS_DHE_RSA_WITH_AES_256_CBC_SHA DHE RSA 256
0045 TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA DHE RSA 128
0088 TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA DHE RSA 256
00be TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256 DHE RSA 128
00c4 TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256 DHE RSA 256
009a TLS_DHE_RSA_WITH_SEED_CBC_SHA DHE RSA 128
0016 TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA DHE RSA 112
0015 TLS_DHE_RSA_WITH_DES_CBC_SHA DHE RSA 56
0014 TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA DHE RSA 40
00a2 TLS_DHE_DSS_WITH_AES_128_GCM_SHA256 DHE DSS 128
00a3 TLS_DHE_DSS_WITH_AES_256_GCM_SHA384 DHE DSS 256
0040 TLS_DHE_DSS_WITH_AES_128_CBC_SHA256 DHE DSS 128
006a TLS_DHE_DSS_WITH_AES_256_CBC_SHA256 DHE DSS 256
0032 TLS_DHE_DSS_WITH_AES_128_CBC_SHA DHE DSS 128
0038 TLS_DHE_DSS_WITH_AES_256_CBC_SHA DHE DSS 256
0013 TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA DHE DSS 112
009c TLS_RSA_WITH_AES_128_GCM_SHA256 RSA RSA 128
009d TLS_RSA_WITH_AES_256_GCM_SHA384 RSA RSA 256
c09c TLS_RSA_WITH_AES_128_CCM RSA RSA 128
c09d TLS_RSA_WITH_AES_256_CCM RSA RSA 256
c0a0 TLS_RSA_WITH_AES_128_CCM_8 RSA RSA 128
c0a1 TLS_RSA_WITH_AES_256_CCM_8 RSA RSA 256
003c TLS_RSA_WITH_AES_128_CBC_SHA256 RSA RSA 128
003d TLS_RSA_WITH_AES_256_CBC_SHA256 RSA RSA 256
002f TLS_RSA_WITH_AES_128_CBC_SHA RSA RSA 128
0035 TLS_RSA_WITH_AES_256_CBC_SHA RSA RSA 256
0041 TLS_RSA_WITH_CAMELLIA_128_CBC_SHA RSA RSA 128
0084 TLS_RSA_WITH_CAMELLIA_256_CBC_SHA RSA RSA 256
00ba TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256 RSA RSA 128
00c0 TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256 RSA RSA 256
c050 TLS_RSA_WITH_ARIA_128_GCM_SHA256 RSA RSA 128
c051 TLS_RSA_WITH_ARIA_256_GCM_SHA384 RSA RSA 256
0096 TLS_RSA_WITH_SEED_CBC_SHA RSA RSA 128
0007 TLS_RSA_WITH_IDEA_CBC_SHA RSA RSA 128
000a TLS_RSA_WITH_3DES_EDE_CBC_SHA RSA RSA 112
0005 TLS_RSA_WITH_RC4_128_SHA RSA RSA 128
0004 TLS_RSA_WITH_RC4_128_MD5 RSA RSA 128
0009 TLS_RSA_WITH_DES_CBC_SHA RSA RSA 56
0003 TLS_RSA_EXPORT_WITH_RC4_40_MD5 RSA RSA 40
0006 TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5 RSA RSA 40
0008 TLS_RSA_EXPORT_WITH_DES40_CBC_SHA RSA RSA 40
0001 TLS_RSA_WITH_NULL_MD5 RSA RSA 0
0002 TLS_RSA_WITH_NULL_SHA RSA RSA 0
003b TLS_RSA_WITH_NULL_SHA256 RSA RSA 0
c031 TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256 ECDH RSA 128
c032 TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384 ECDH RSA 256
c00e TLS_ECDH_RSA_WITH_AES_128_CBC_SHA ECDH RSA 128
c00f TLS_ECDH_RSA_WITH_AES_256_CBC_SHA ECDH RSA 256
c02d TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256 ECDH ECDSA 128
c02e TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384 ECDH ECDSA 256
c004 TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA ECDH ECDSA 128
c005 TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA ECDH ECDSA 256
00a6 TLS_DH_anon_WITH_AES_128_GCM_SHA256 ADH - 128
0034 TLS_DH_anon_WITH_AES_128_CBC_SHA ADH - 128
003a TLS_DH_anon_WITH_AES_256_CBC_SHA ADH - 256
001b TLS_DH_anon_WITH_3DES_EDE_CBC_SHA ADH - 112
0018 TLS_DH_anon_WITH_RC4_128_MD5 ADH - 128
c018 TLS_ECDH_anon_WITH_AES_128_CBC_SHA AECDH - 128
c019 TLS_ECDH_anon_WITH_AES_256_CBC_SHA AECDH - 256
c017 TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA AECDH - 112
c016 TLS_ECDH_anon_WITH_RC4_128_SHA AECDH - 128
'''
SUITES = {}
for _l in _RAW.strip().splitlines():
    _c, _n, _k, _a, _b = _l.split()
    SUITES[int(_c, 16)] = {'name': _n, 'kx': _k, 'au': _a, 'bits': int(_b)}
del _l, _c, _n, _k, _a, _b
TLS13_SUITES = [c for c, s in SUITES.items() if s['kx'] == 'TLS13']
LEGACY_SUITES = [c for c, s in SUITES.items() if s['kx'] != 'TLS13']

GROUPS = {29: 'x25519', 23: 'secp256r1', 24: 'secp384r1', 25: 'secp521r1', 30: 'x448',
          256: 'ffdhe2048', 257: 'ffdhe3072', 258: 'ffdhe4096', 259: 'ffdhe6144',
          260: 'ffdhe8192', 0x11ec: 'X25519MLKEM768', 0x11eb: 'SecP256r1MLKEM768',
          0x11ed: 'SecP384r1MLKEM1024', 0x6399: 'X25519Kyber768Draft00',
          22: 'secp256k1', 26: 'brainpoolP256r1', 27: 'brainpoolP384r1', 28: 'brainpoolP512r1'}
PQC = (0x11ec, 0x11eb, 0x11ed, 0x6399)
# what a group is worth, in the RSA bits it compares with (as an SSL test says it)
GROUP_EQ = {29: 3072, 30: 7680, 23: 3072, 24: 7680, 25: 15360, 22: 3072, 26: 3072, 27: 7680,
            28: 15360, 256: 2048, 257: 3072, 258: 4096, 259: 6144, 260: 8192, 0x11ec: 3072,
            0x11eb: 3072, 0x11ed: 7680, 0x6399: 3072}
SIGALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807,
           0x0808, 0x0203, 0x0201, 0x0303, 0x0301, 0x0402, 0x0202]
VERSIONS = [(0x0304, 'TLS 1.3'), (0x0303, 'TLS 1.2'), (0x0302, 'TLS 1.1'), (0x0301, 'TLS 1.0'),
            (0x0300, 'SSL 3'), (0x0200, 'SSL 2')]
VNAME = dict(VERSIONS)
ALERTS = {0: 'close_notify', 10: 'unexpected_message', 20: 'bad_record_mac',
          40: 'handshake_failure', 42: 'bad_certificate', 43: 'unsupported_certificate',
          47: 'illegal_parameter', 50: 'decode_error', 51: 'decrypt_error',
          70: 'protocol_version', 71: 'insufficient_security', 80: 'internal_error',
          86: 'inappropriate_fallback', 90: 'user_canceled', 109: 'missing_extension',
          110: 'unsupported_extension', 112: 'unrecognized_name',
          120: 'no_application_protocol'}


# ---------------------------------------------------------------------------
# A ClientHello, and the server's plaintext answer
# ---------------------------------------------------------------------------
def _ext(t, data):
    return struct.pack('!HH', t, len(data)) + data


def _u16list(vals):
    b = b''.join(struct.pack('!H', v) for v in vals)
    return struct.pack('!H', len(b)) + b


def client_hello(version, suites, sni='', groups=None, tls13=False, alpn=None, ocsp=True,
                 ticket=True, reneg=True, ems=True, heartbeat=True, etm=True,
                 compression=False, key_share=None, scsv=(), sigalgs=None, legacy=None,
                 grease=False, pad_to=0, sct=False):
    """A ClientHello: `version` the highest offered (0x0304 for TLS 1.3, sent in
    supported_versions), `key_share` the groups a share is sent for (only x25519 - any 32 bytes
    are a point; another group asked for comes back in a HelloRetryRequest). 1.0.161:
    `sigalgs` the signature algorithms offered, `legacy` the client_version written (a version
    from the future, for the intolerance test), `grease` unknown values (RFC 8701) in the
    suites, groups and extensions, `pad_to` a padding extension to that length, `sct` the
    signed_certificate_timestamp extension."""
    groups = list(groups if groups is not None else [29, 23, 24, 25, 30, 256, 257])
    if grease:
        groups = [0x2a2a] + groups
    legacy = min(version, 0x0303) if legacy is None else legacy
    exts = b''
    if sni and version >= 0x0301 and not re.match(r'^[0-9.]+\Z|:', sni):
        name = sni.encode('idna') if not sni.isascii() else sni.encode()
        entry = b'\x00' + struct.pack('!H', len(name)) + name
        exts += _ext(0, struct.pack('!H', len(entry)) + entry)
    if version >= 0x0301:
        exts += _ext(10, _u16list(groups))
        exts += _ext(11, b'\x01\x00')
        if version >= 0x0303:
            exts += _ext(13, _u16list(sigalgs or SIGALGS))
        if sct:
            exts += _ext(18, b'')
        if grease:
            exts = _ext(0x0a0a, b'') + exts + _ext(0x3a3a, b'\x00')
        if ocsp:
            exts += _ext(5, b'\x01\x00\x00\x00\x00')
        if ticket and version <= 0x0303:
            exts += _ext(35, b'')
        if ems:
            exts += _ext(23, b'')
        if etm:
            exts += _ext(22, b'')
        if heartbeat:
            exts += _ext(15, b'\x01')
        if alpn:
            protos = b''.join(bytes([len(p)]) + p.encode() for p in alpn)
            exts += _ext(16, struct.pack('!H', len(protos)) + protos)
        if reneg:
            exts += _ext(0xff01, b'\x00')
        if tls13:
            vers = [0x0304] + [v for v in (0x0303, 0x0302, 0x0301) if v <= version]
            vb = b''.join(struct.pack('!H', v) for v in vers)
            exts += _ext(43, bytes([len(vb)]) + vb)
            shares = b''
            for g in (key_share if key_share is not None else ([29] if 29 in groups else [])):
                if g == 29:
                    shares += struct.pack('!HH', 29, 32) + os.urandom(32)
            exts += _ext(51, struct.pack('!H', len(shares)) + shares)
            exts += _ext(45, b'\x01\x01')
    sids = b'\x20' + os.urandom(32) if tls13 else b'\x00'
    cs = ([0x1a1a] if grease else []) + list(suites) + list(scsv)
    body = struct.pack('!H', legacy) + os.urandom(32) + sids + _u16list(cs) + \
        (b'\x02\x01\x00' if compression else b'\x01\x00')
    if pad_to and version >= 0x0301:
        have = len(body) + 2 + len(exts) + 4 + 4
        exts += _ext(21, bytes(max(0, pad_to - have)))
    if exts:
        body += struct.pack('!H', len(exts)) + exts
    hs = b'\x01' + struct.pack('!I', len(body))[1:] + body
    rec_v = 0x0300 if version == 0x0300 else 0x0301
    return struct.pack('!BHH', 22, rec_v, len(hs)) + hs


def sslv2_hello():
    """An SSLv2 CLIENT-HELLO with its ciphers (and the SSLv3/TLS ones as SSLv2 kinds)."""
    ciphers = bytes.fromhex('0700c0 060040 050080 040080 030080 020080 010080'.replace(' ', ''))
    challenge = os.urandom(16)
    body = b'\x01' + struct.pack('!H', 0x0002) + struct.pack('!HHH', len(ciphers), 0, 16) + \
        ciphers + challenge
    return struct.pack('!H', 0x8000 | len(body)) + body


class Answer(object):
    def __init__(self):
        self.ok = False
        self.alert = None
        self.version = 0
        self.suite = 0
        self.hrr = False
        self.group = 0
        self.exts = {}
        self.compression = 0
        self.ocsp = False
        self.dh_bits = 0
        self.certs = []
        self.error = ''
        self.sslv2 = False
        self.dh_p = 0
        self.dh_g = 0
        self.dh_ys = b''
        self.ec_pub = b''
        self.ske_sigalg = 0
        self.ocsp_der = b''
        self.share = b''

    def words(self):
        if self.ok:
            return '%s %s' % (VNAME.get(self.version, hex(self.version)),
                              SUITES.get(self.suite, {}).get('name', '0x%04x' % self.suite))
        if self.alert is not None:
            return 'alert: %s' % ALERTS.get(self.alert, self.alert)
        return self.error or 'no answer'


def _recv_exact(s, n, end):
    out = b''
    while len(out) < n:
        left = end - time.monotonic()
        if left <= 0:
            raise socket.timeout('timed out')
        s.settimeout(left)
        got = s.recv(n - len(out))
        if not got:
            raise ConnectionError('the server closed the connection')
        out += got
    return out


def _parse_sh(a, body):
    p = 0
    a.version = struct.unpack('!H', body[p:p + 2])[0]
    p += 2
    rnd = body[p:p + 32]
    p += 32
    a.hrr = rnd == HRR_RANDOM
    sl = body[p]
    p += 1 + sl
    a.suite = struct.unpack('!H', body[p:p + 2])[0]
    p += 2
    a.compression = body[p]
    p += 1
    if p + 2 <= len(body):
        el = struct.unpack('!H', body[p:p + 2])[0]
        p += 2
        end = p + el
        while p + 4 <= end:
            t, ln = struct.unpack('!HH', body[p:p + 4])
            a.exts[t] = body[p + 4:p + 4 + ln]
            p += 4 + ln
    if 43 in a.exts and len(a.exts[43]) == 2:
        a.version = struct.unpack('!H', a.exts[43])[0]
    if 51 in a.exts and len(a.exts[51]) >= 2:
        a.group = struct.unpack('!H', a.exts[51][:2])[0]
        a.share = a.exts[51][4:]


def _parse_ske(a, body):
    if not body:
        return
    kx = SUITES.get(a.suite, {}).get('kx')
    end = 0
    if kx in ('ECDHE', 'AECDH') and body[0] == 3 and len(body) >= 3:
        a.group = struct.unpack('!H', body[1:3])[0]
        if len(body) >= 4:
            a.ec_pub = body[4:4 + body[3]]
            end = 4 + body[3]
    elif kx in ('DHE', 'ADH') and len(body) >= 2:
        pl = struct.unpack('!H', body[0:2])[0]
        p = body[2:2 + pl].lstrip(b'\x00')
        a.dh_bits = len(p) * 8 - (8 - p[0].bit_length() if p else 0)
        a.dh_p = int.from_bytes(p, 'big') if p else 0
        at = 2 + pl
        vals = []
        for _i in range(2):
            ln = struct.unpack('!H', body[at:at + 2])[0]
            vals.append(body[at + 2:at + 2 + ln])
            at += 2 + ln
        a.dh_g = int.from_bytes(vals[0], 'big') if vals[0] else 0
        a.dh_ys = vals[1]
        end = at
    if end and a.version == 0x0303 and kx in ('ECDHE', 'DHE') and len(body) >= end + 2:
        a.ske_sigalg = struct.unpack('!H', body[end:end + 2])[0]


def hello(host, port, data, timeout=TIMEOUT, want_certs=False, v2=False, then=None):
    """One connection: the hello sent, the answer read as far as it is in plaintext. `then`
    (1.0.161): called with (socket, answer, deadline) at the ServerHelloDone - the probes that
    go on from there (heartbeat, early ChangeCipherSpec)."""
    a = Answer()
    end = time.monotonic() + timeout
    try:
        s = socket.create_connection((host, port), timeout=timeout)
    except OSError as e:
        a.error = 'no connection: %s' % (getattr(e, 'strerror', None) or e)
        return a
    try:
        s.sendall(data)
        if v2:
            head = _recv_exact(s, 2, end)
            if head[0] & 0x80:
                ln = ((head[0] & 0x7f) << 8) | head[1]
                body = _recv_exact(s, ln, end)
                if body and body[0] == 4:
                    a.ok, a.sslv2, a.version = True, True, 0x0200
            return a
        hs = b''
        while True:
            head = _recv_exact(s, 5, end)
            ct, _rv, ln = struct.unpack('!BHH', head)
            if ln > 18432:
                a.error = 'a record too long'
                return a
            frag = _recv_exact(s, ln, end)
            if ct == 21:
                if len(frag) >= 2:
                    a.alert = frag[1]
                return a
            if ct != 22:
                if a.version:
                    a.ok = True
                return a
            hs += frag
            while len(hs) >= 4:
                mt = hs[0]
                ml = struct.unpack('!I', b'\x00' + hs[1:4])[0]
                if len(hs) < 4 + ml:
                    break
                body = hs[4:4 + ml]
                hs = hs[4 + ml:]
                if mt == 2:
                    _parse_sh(a, body)
                    if a.version == 0x0304 or a.hrr:
                        a.ok = True
                        return a
                elif mt == 11 and want_certs:
                    p = 3
                    while p + 3 <= len(body):
                        cl = struct.unpack('!I', b'\x00' + body[p:p + 3])[0]
                        a.certs.append(body[p + 3:p + 3 + cl])
                        p += 3 + cl
                elif mt == 22:
                    a.ocsp = True
                    if len(body) > 4 and body[0] == 1:
                        a.ocsp_der = body[4:4 + struct.unpack('!I', b'\x00' + body[1:4])[0]]
                elif mt == 12:
                    _parse_ske(a, body)
                elif mt == 14:
                    a.ok = True
                    if then is not None:
                        then(s, a, end)
                    return a
            if len(hs) > 1 << 20:
                return a
    except (socket.timeout, TimeoutError):
        if a.version:
            a.ok = True
        else:
            a.error = 'no answer in %d s' % timeout
    except (ConnectionError, OSError) as e:
        if a.version:
            a.ok = True
        else:
            a.error = 'the server closed the connection'
    except (struct.error, IndexError, ValueError):
        a.error = 'an answer that cannot be read'
    finally:
        try:
            s.close()
        except OSError:
            pass
    return a


# ---------------------------------------------------------------------------
# The clients simulated: (name, highest version, suites in their order, groups, reference)
# ---------------------------------------------------------------------------
def _h(s):
    return [int(x, 16) for x in s.split()]


CLIENTS = [
    ('Android 4.4.2', 0x0303, _h('c02b c02f 009e c00a c009 c013 c014 0033 0039 009c 002f 0035 000a c011 0005 0004'), [23, 24, 25]),
    ('Android 7.0', 0x0303, _h('cca9 cca8 c02b c02f c02c c030 c009 c013 c00a c014 009c 009d 002f 0035'), [29, 23, 24]),
    ('Android 9.0', 0x0304, _h('1301 1302 1303 c02b c02c cca9 c02f c030 cca8 c009 c00a c013 c014 009c 009d 002f 0035'), [29, 23, 24]),
    ('Android 14', 0x0304, _h('1301 1302 1303 c02b c02c cca9 c02f c030 cca8 c009 c00a c013 c014 009c 009d 002f 0035'), [29, 23, 24]),
    ('Chrome 49 / XP SP3', 0x0303, _h('c02b c02f 009e c00a c009 c013 c014 0039 0033 009c 0035 002f 000a'), [23, 24]),
    ('Chrome 131 / Win 11', 0x0304, _h('1301 1302 1303 c02b c02f c02c c030 cca9 cca8 c013 c014 009c 009d 002f 0035'), [29, 23, 24]),
    ('Edge 131 / Win 11', 0x0304, _h('1301 1302 1303 c02b c02f c02c c030 cca9 cca8 c013 c014 009c 009d 002f 0035'), [29, 23, 24]),
    ('Firefox 135 / Win 11', 0x0304, _h('1301 1303 1302 c02b c02f cca9 cca8 c02c c030 c00a c009 c013 c014 009c 009d 002f 0035'), [29, 23, 24, 25, 256, 257]),
    ('IE 11 / Win 7', 0x0303, _h('c028 c027 c014 c013 009f 009e 0039 0033 009d 009c 003d 003c 0035 002f c02c c02b c024 c023 c00a c009 006a 0040 0038 0032 000a 0013'), [23, 24]),
    ('IE 11 / Win 10', 0x0303, _h('c030 c02f c028 c027 c014 c013 009f 009e 009d 009c 003d 003c 0035 002f c02c c02b c024 c023 c00a c009 000a'), [23, 24]),
    ('Safari 9 / iOS 9', 0x0303, _h('c02c c02b c024 c023 c00a c009 c030 c02f c028 c027 c014 c013 009d 009c 003d 003c 0035 002f c008 c012 000a'), [23, 24, 25]),
    ('Safari 17 / macOS 14', 0x0304, _h('1301 1302 1303 c02c c02b cca9 c030 c02f cca8 c00a c009 c014 c013 009d 009c 0035 002f c008 c012 000a'), [29, 23, 24, 25]),
    ('Java 8u161', 0x0303, _h('c02c c02b c030 009d c02e c032 009f 00a3 c02f 009c c02d c031 009e 00a2 c024 c028 003d c026 c02a 006b 006a c00a c014 0035 c005 c00f 0039 0038 c023 c027 003c c025 c029 0067 0040 c009 c013 002f c004 c00e 0033 0032'), [23, 24, 25]),
    ('Java 11', 0x0304, _h('1301 1302 c02c c02b c030 009d c02e c032 009f 00a3 c02f 009c c02d c031 009e 00a2 c024 c028 003d 006b 006a c00a c014 0035 0039 0038 c023 c027 003c 0067 0040 c009 c013 002f 0033 0032'), [29, 23, 24, 25, 30]),
    ('Java 21', 0x0304, _h('1302 1301 1303 c02c c02b cca9 c030 cca8 c02f 009f ccaa 00a3 009e 00a2 c024 c028 c023 c027 006b 006a 0067 0040 c00a c014 c009 c013 0039 0038 0033 0032 009d 009c 003d 003c 0035 002f'), [29, 30, 23, 24, 25, 256, 257]),
    ('OpenSSL 1.0.2', 0x0303, _h('c030 c02c c028 c024 c014 c00a 009f 006b 0039 009d 003d 0035 c02f c02b c027 c023 c013 c009 009e 0067 0033 009c 003c 002f c012 c008 0016 000a'), [23, 24, 25]),
    ('OpenSSL 1.1.1', 0x0304, _h('1302 1303 1301 c02c c030 009f cca9 cca8 ccaa c02b c02f 009e c024 c028 006b c023 c027 0067 c00a c014 0039 c009 c013 0033 009d 009c 003d 003c 0035 002f'), [29, 23, 30, 25, 24]),
    ('OpenSSL 3.x / curl', 0x0304, _h('1302 1303 1301 c02c c030 009f cca9 cca8 ccaa c02b c02f 009e c024 c028 006b c023 c027 0067 c00a c014 0039 c009 c013 0033 009d 009c 003d 003c 0035 002f'), [29, 23, 30, 25, 24, 256, 257]),
    ('Windows Schannel / Win 11', 0x0304, _h('1302 1301 c02c c02b c030 c02f c024 c023 c028 c027 c00a c009 c014 c013 009d 009c 003d 003c 0035 002f'), [29, 23, 24]),
]


# ---------------------------------------------------------------------------
# The scan
# ---------------------------------------------------------------------------
class _Clock(object):
    def __init__(self, s):
        self.end = time.monotonic() + s

    def left(self):
        return self.end - time.monotonic()


def _proto_hello(v, suites, sni, **kw):
    return client_hello(v, suites, sni, tls13=(v == 0x0304), **kw)


def scan(host, port, sni='', store=None, budget=SCAN_S):
    t0 = time.time()
    clk = _Clock(budget)
    pool = CF.ThreadPoolExecutor(max_workers=WORKERS)
    lock = threading.Lock()
    count = {'n': 0}

    def ask(data, **kw):
        if clk.left() <= 0:
            a = Answer()
            a.error = 'out of time'
            return a
        with lock:
            count['n'] += 1
        return hello(host, port, data, min(TIMEOUT, max(1.0, clk.left())), **kw)

    out = {'host': host, 'port': port, 'sni': sni, 'partial': False, 'notes': []}
    # 1. which versions it speaks
    tests = {}
    for v, name in VERSIONS:
        if v == 0x0200:
            tests[v] = pool.submit(ask, sslv2_hello(), v2=True)
        elif v == 0x0304:
            tests[v] = pool.submit(ask, _proto_hello(v, TLS13_SUITES, sni,
                                                     groups=[29, 23, 24, 25, 30, 256, 257,
                                                             0x11ec]))
        else:
            tests[v] = pool.submit(ask, _proto_hello(v, LEGACY_SUITES, sni,
                                                     ocsp=v > 0x0300, ticket=v > 0x0300,
                                                     heartbeat=v > 0x0300),
                                   want_certs=(v == 0x0303))
    got = {v: f.result() for v, f in tests.items()}
    offered = {}
    for v, name in VERSIONS:
        a = got[v]
        if v == 0x0200:
            offered[v] = a.ok and a.sslv2
        elif v == 0x0304:
            offered[v] = a.ok and a.version == 0x0304
        else:
            offered[v] = a.ok and a.version == v
    out['protocols'] = [{'name': n, 'code': v, 'offered': bool(offered[v]),
                         'said': '' if offered[v] else got[v].words()} for v, n in VERSIONS]
    if not any(offered.values()):
        out['error'] = 'the server speaks none of SSL 2 to TLS 1.3 here: %s' % got[0x0303].words()
        out['took_ms'] = int(1000 * (time.time() - t0))
        pool.shutdown(wait=False)
        return out
    # 2. the suites of each version, in the server's order (or the client's, when it has none)
    def enum(v):
        left = list(LEGACY_SUITES)
        found = []
        groups_seen = {}
        dh = {}
        while left and clk.left() > 0 and len(found) < 60:
            a = ask(_proto_hello(v, left, sni, heartbeat=False, ocsp=False, ticket=False))
            if not (a.ok and a.version == v and a.suite in left):
                break
            found.append(a.suite)
            if a.group:
                groups_seen[a.suite] = a.group
            if a.dh_bits:
                dh[a.suite] = a.dh_bits
            left.remove(a.suite)
        pref = None
        if len(found) >= 2:
            a1 = ask(_proto_hello(v, [found[-1], found[0]], sni, heartbeat=False))
            pref = a1.ok and a1.suite == found[0]
        return {'found': found, 'groups': groups_seen, 'dh': dh, 'server_order': pref}

    def one13(c):
        a = ask(_proto_hello(0x0304, [c], sni))
        return c if (a.ok and a.version == 0x0304 and a.suite == c) else None

    def group13(g):
        a = ask(_proto_hello(0x0304, TLS13_SUITES, sni, groups=[g],
                             key_share=[g] if g == 29 else []))
        return g if (a.ok and a.version == 0x0304 and a.group == g) else None

    def group12(g):
        ec = [c for c in LEGACY_SUITES if SUITES[c]['kx'] in ('ECDHE',)]
        a = ask(_proto_hello(0x0303, ec, sni, groups=[g]))
        return g if (a.ok and a.group == g) else None

    jobs = {}
    for v in (0x0303, 0x0302, 0x0301, 0x0300):
        if offered[v]:
            jobs[('enum', v)] = pool.submit(enum, v)
    if offered[0x0304]:
        for c in TLS13_SUITES:
            jobs[('s13', c)] = pool.submit(one13, c)
        for g in GROUPS:
            jobs[('g13', g)] = pool.submit(group13, g)
        jobs[('pref13',)] = pool.submit(ask, _proto_hello(0x0304, [0x1303, 0x1302, 0x1301], sni))
        jobs[('pref13b',)] = pool.submit(ask, _proto_hello(0x0304, [0x1301, 0x1302, 0x1303],
                                                           sni))
    if offered[0x0303]:
        for g in GROUPS:
            if g < 256 or g > 260:
                if g not in PQC:
                    jobs[('g12', g)] = pool.submit(group12, g)
    # features: one TLS 1.2 (or the best below 1.3) hello with everything, compression too
    best12 = next((v for v in (0x0303, 0x0302, 0x0301, 0x0300) if offered[v]), None)
    if best12:
        jobs[('feat',)] = pool.submit(ask, _proto_hello(best12, LEGACY_SUITES, sni,
                                                        alpn=['h2', 'http/1.1'], sct=True),
                                      want_certs=True)
        jobs[('comp',)] = pool.submit(ask, _proto_hello(best12, LEGACY_SUITES, sni,
                                                        compression=True))
    # the downgrade guard: a version below the best with TLS_FALLBACK_SCSV
    vs = [v for v, _n in VERSIONS if offered.get(v) and v >= 0x0301]
    if len(vs) >= 2:
        low = vs[1]
        jobs[('scsv',)] = pool.submit(ask, _proto_hello(low, LEGACY_SUITES, sni,
                                                        scsv=[0x5600]))
    # SNI asked for a name that is not there
    jobs[('badsni',)] = pool.submit(ask, _proto_hello(best12 or 0x0304,
                                                      TLS13_SUITES if not best12 else
                                                      LEGACY_SUITES,
                                                      'no-such-name.invalid'))
    # the deeper probes (1.0.161, tlsprobe.py)
    from acmelib.certs import tlsprobe as P
    me = sys.modules[__name__]
    jobs[('dh',)] = pool.submit(P.dh_probe, ask, me, sni, offered)
    jobs[('sig',)] = pool.submit(P.sigalgs_probe, ask, me, sni, offered)
    jobs[('intol',)] = pool.submit(P.intolerance_probe, ask, me, sni, offered)
    jobs[('hb',)] = pool.submit(P.heartbleed_probe, host, port, me, sni, offered)
    jobs[('ccs',)] = pool.submit(P.ccs_probe, host, port, me, sni, offered)
    jobs[('res',)] = pool.submit(P.resumption_probe, host, port, sni, offered)
    # the clients
    for name, mv, suites, groups in CLIENTS:
        jobs[('sim', name)] = pool.submit(
            ask, client_hello(mv, suites, sni, groups=groups, tls13=mv == 0x0304,
                              alpn=['h2', 'http/1.1']))
    res = {}
    for k, f in jobs.items():
        try:
            res[k] = f.result(timeout=max(1.0, clk.left() + TIMEOUT))
        except Exception as e:                          # noqa: BLE001
            res[k] = None
            out['partial'] = True
            out['notes'].append('%s: %s' % (k[0], e))
    pool.shutdown(wait=False)
    if clk.left() <= 0:
        out['partial'] = True
    # suites
    suites = {}
    for v in (0x0304, 0x0303, 0x0302, 0x0301, 0x0300):
        if not offered.get(v):
            continue
        if v == 0x0304:
            found = [c for c in TLS13_SUITES if res.get(('s13', c))]
            a1, a2 = res.get(('pref13',)), res.get(('pref13b',))
            pref = None
            if a1 and a2 and a1.ok and a2.ok:
                pref = a1.suite == a2.suite
            gs = [g for g in GROUPS if res.get(('g13', g))]
            eq = min([GROUP_EQ.get(g, 3072) for g in gs] or [3072])
            suites[VNAME[v]] = {'server_order': pref, 'suites': [
                _suite_row(c, gs[0] if gs else 0, 0) for c in found], 'groups': gs}
        else:
            e = res.get(('enum', v)) or {'found': [], 'groups': {}, 'dh': {}, 'server_order': None}
            suites[VNAME[v]] = {'server_order': e['server_order'], 'suites': [
                _suite_row(c, e['groups'].get(c, 0), e['dh'].get(c, 0)) for c in e['found']]}
    out['suites'] = suites
    g13 = [g for g in GROUPS if res.get(('g13', g))]
    g12 = [g for g in GROUPS if res.get(('g12', g))]
    out['groups'] = {'tls13': [GROUPS[g] for g in g13], 'tls12': [GROUPS[g] for g in g12],
                     'pqc': [GROUPS[g] for g in g13 if g in PQC]}
    # features
    fa = res.get(('feat',))
    feat = {}
    if fa and fa.ok:
        feat = {'secure_renegotiation': 0xff01 in fa.exts,
                'extended_master_secret': 23 in fa.exts,
                'session_tickets': 35 in fa.exts,
                'ocsp_stapling': bool(fa.ocsp or 5 in fa.exts),
                'heartbeat': 15 in fa.exts, 'encrypt_then_mac': 22 in fa.exts,
                'alpn': _alpn_of(fa.exts.get(16)),
                'sct_tls': P.sct_count(fa.exts.get(18))}
    ca = res.get(('comp',))
    feat['compression'] = bool(ca and ca.ok and ca.compression == 1)
    sa = res.get(('scsv',))
    feat['fallback_scsv'] = (None if sa is None else
                             bool(sa.alert == 86) if not (sa.ok and sa.version) else False)
    ba = res.get(('badsni',))
    feat['unknown_sni'] = ('refused (%s)' % ALERTS.get(ba.alert, ba.alert)) if ba and \
        ba.alert is not None else ('answered' if ba and ba.ok else (ba.words() if ba else '-'))
    out['features'] = feat
    out['dh'] = res.get(('dh',))
    out['sigalgs'] = res.get(('sig',))
    out['intolerance'] = res.get(('intol',))
    out['heartbleed'] = res.get(('hb',))
    out['ccs'] = res.get(('ccs',))
    feat['resumption'] = res.get(('res',))
    # the clients
    sims = []
    for name, mv, _s, _g in CLIENTS:
        a = res.get(('sim', name))
        if a is None:
            sims.append({'client': name, 'ok': False, 'why': 'not asked (out of time)'})
            continue
        okv = a.ok and (a.version in VNAME) and a.suite in SUITES and not (a.hrr and False)
        sims.append({'client': name, 'ok': bool(okv),
                     'proto': VNAME.get(a.version, '') if okv else '',
                     'suite': SUITES.get(a.suite, {}).get('name', '') if okv else '',
                     'group': GROUPS.get(a.group, '') if okv and a.group else '',
                     'fs': bool(okv and SUITES.get(a.suite, {}).get('kx') in ('ECDHE', 'DHE',
                                                                              'TLS13')),
                     'hrr': bool(a.hrr), 'why': '' if okv else a.words()})
    out['sims'] = sims
    # the chain and the trust (Python's ssl: the whole chain, and whether it verifies)
    out['chain'] = _chain(host, port, sni)
    out['http'] = _http(host, port, sni) if port in (443, 8443, 4443, 9443) or \
        'http/1.1' in (feat.get('alpn') or []) or 'h2' in (feat.get('alpn') or []) else None
    out['caa'] = _caa(sni or host, store)
    ders = (out['chain'] or {}).pop('_ders', [])
    if ders:
        out['chain'].update(P.chain_probe(ders, out['chain'].get('trusted'),
                                          out['chain'].get('why') or ''))
    out['revocation'] = P.revocation_probe(ders, fa.ocsp_der if fa is not None and fa.ok
                                           else b'') if ders else None
    out['tlsa'] = _tlsa(sni or host, port, ders, store)
    out['dnssec'] = _dnssec(sni or host, out, store)
    out['vulns'] = _vulns(out, offered)
    out['rating'] = _rating(out, offered)
    out['connections'] = count['n']
    out['took_ms'] = int(1000 * (time.time() - t0))
    return out


def _suite_row(c, group, dh_bits):
    s = SUITES.get(c, {'name': '0x%04x' % c, 'kx': '?', 'au': '?', 'bits': 0})
    kx = s['kx']
    fs = kx in ('ECDHE', 'DHE', 'TLS13')
    weak = []
    n = s['name']
    if s['bits'] < 112:
        weak.append('weak cipher')
    if 'RC4' in n:
        weak.append('RC4')
    if '3DES' in n or 'IDEA' in n:
        weak.append('64-bit block (SWEET32)')
    if 'EXPORT' in n:
        weak.append('export')
    if 'NULL' in n:
        weak.append('no encryption')
    if kx in ('ADH', 'AECDH'):
        weak.append('anonymous')
    if not fs and kx not in ('ADH', 'AECDH'):
        weak.append('no forward secrecy')
    if dh_bits and dh_bits < 2048:
        weak.append('DH %d bits' % dh_bits)
    eq = GROUP_EQ.get(group) if group else (dh_bits or None)
    return {'code': '0x%04x' % c, 'name': n, 'kx': kx, 'au': s['au'], 'bits': s['bits'],
            'fs': fs, 'group': GROUPS.get(group, '') if group else '',
            'dh_bits': dh_bits or 0, 'eq_rsa': eq or 0,
            'cbc': '_CBC_' in n, 'aead': any(x in n for x in ('GCM', 'CHACHA', 'CCM')),
            'weak': weak, 'tone': 'bad' if any(w in weak for w in (
                'RC4', 'export', 'no encryption', 'anonymous', 'weak cipher')) or
            (dh_bits and dh_bits < 1024) else ('warn' if weak else 'good')}


def _alpn_of(raw):
    if not raw or len(raw) < 3:
        return []
    out, p = [], 2
    while p < len(raw):
        ln = raw[p]
        out.append(raw[p + 1:p + 1 + ln].decode('ascii', 'replace'))
        p += 1 + ln
    return out


def _chain(host, port, sni):
    from acmelib.plugins.checks import _tls as T
    out = {'pem': '', 'trusted': None, 'why': '', 'tls': '', 'cipher': '', 'sent': 0}
    try:
        sock = T.connect(host, port, TIMEOUT)
        try:
            got = T.tls(sock, sni, False, TIMEOUT)
        finally:
            try:
                sock.close()
            except OSError:
                pass
        import base64
        out['pem'] = ''.join('-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n' % (
            '\n'.join(base64.b64encode(d).decode()[i:i + 64]
                      for i in range(0, len(base64.b64encode(d)), 64))) for d in got['chain'])
        out.update(tls=got.get('tls') or '', cipher=got.get('cipher') or '',
                   sent=len(got['chain']), alpn=got.get('alpn') or '')
        out['_ders'] = list(got['chain'])
    except Exception as e:                              # noqa: BLE001
        out['why'] = str(e)[:300]
        return out
    name = T.server_name(sni)
    # the chain judged always; the name too when one is asked for
    try:
        ctx = ssl.create_default_context()
        if not name:
            ctx.check_hostname = False
        with socket.create_connection((host, port), timeout=TIMEOUT) as s2:
            with ctx.wrap_socket(s2, server_hostname=name or None):
                out['trusted'] = True
                out['name_checked'] = bool(name)
    except ssl.SSLCertVerificationError as e:
        out['trusted'] = False
        out['why'] = str(getattr(e, 'verify_message', '') or e)[:300]
        out['mismatch'] = 'mismatch' in out['why'].lower() or 'not valid for' in out['why']
    except (ssl.SSLError, OSError) as e:
        out['why'] = str(e)[:300]
    return out


SEC_HEADERS = ('strict-transport-security', 'content-security-policy', 'x-frame-options',
               'x-content-type-options', 'referrer-policy', 'permissions-policy',
               'cross-origin-opener-policy', 'cross-origin-resource-policy', 'expect-ct',
               'public-key-pins')


def _http(host, port, sni):
    """GET / over TLS (nothing verified - the certificate is judged elsewhere): the status, the
    server, the security headers, a redirect, HTTP/2."""
    out = {'status': 0, 'reason': '', 'server': '', 'headers': {}, 'location': '', 'h2': False,
           'hsts': None, 'error': ''}
    name = sni or host
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(['h2', 'http/1.1'])
        with socket.create_connection((host, port), timeout=TIMEOUT) as s0:
            with ctx.wrap_socket(s0, server_hostname=name if not re.match(r'^[0-9.]+\Z|:', name)
                                 else None) as s:
                out['h2'] = s.selected_alpn_protocol() == 'h2'
        ctx2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx2.check_hostname = False
        ctx2.verify_mode = ssl.CERT_NONE
        ctx2.set_alpn_protocols(['http/1.1'])
        with socket.create_connection((host, port), timeout=TIMEOUT) as s0:
            with ctx2.wrap_socket(s0, server_hostname=name if not re.match(
                    r'^[0-9.]+\Z|:', name) else None) as s:
                hostline = name if port == 443 else '%s:%d' % (name, port)
                s.sendall(('GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: acme-tlstest/1\r\n'
                           'Accept: */*\r\nConnection: close\r\n\r\n' % hostline).encode())
                s.settimeout(TIMEOUT)
                raw = b''
                while b'\r\n\r\n' not in raw and len(raw) < 65536:
                    got = s.recv(8192)
                    if not got:
                        break
                    raw += got
        head = raw.split(b'\r\n\r\n', 1)[0].decode('iso-8859-1', 'replace').split('\r\n')
        m = re.match(r'HTTP/\d(?:\.\d)?\s+(\d{3})\s*(.*)', head[0] if head else '')
        if m:
            out['status'], out['reason'] = int(m.group(1)), m.group(2)
        for ln in head[1:]:
            if ':' in ln:
                k, v = ln.split(':', 1)
                k = k.strip().lower()
                if k in SEC_HEADERS or k in ('server', 'location', 'x-powered-by', 'alt-svc'):
                    out['headers'][k] = v.strip()[:500]
        out['server'] = out['headers'].get('server', '')
        out['location'] = out['headers'].get('location', '')
        h = out['headers'].get('strict-transport-security')
        if h:
            ma = re.search(r'max-age\s*=\s*"?(\d+)', h, re.I)
            out['hsts'] = {'max_age': int(ma.group(1)) if ma else 0,
                           'subdomains': 'includesubdomains' in h.lower(),
                           'preload': 'preload' in h.lower(), 'raw': h}
    except Exception as e:                              # noqa: BLE001
        out['error'] = str(e)[:300]
    return out


def _caa(name, store):
    """The CAA records of the name or the closest of its parents (RFC 8659)."""
    out = {'name': '', 'records': [], 'error': ''}
    n = str(name or '').strip('.').lower()
    if not n or re.match(r'^[0-9.]+\Z|:', n):
        out['error'] = 'an IP address has no CAA'
        return out
    try:
        from acmelib.certs import dnssets
        r = dnssets.resolver('public', store)
    except Exception as e:                              # noqa: BLE001
        out['error'] = str(e)[:200]
        return out
    labels = n.split('.')
    for i in range(len(labels) - 1):
        q = '.'.join(labels[i:])
        try:
            m = r.ask_any(q, 'CAA', timeout=3)
        except Exception as e:                          # noqa: BLE001
            out['error'] = str(e)[:200]
            return out
        recs = [x.text for x in m.answer if getattr(x, 'rtype', 0) == 257]
        if recs:
            out['name'], out['records'] = q, recs
            return out
    return out


TLSA_USAGE = {0: 'PKIX-TA (a CA of the chain, trusted as well)',
              1: 'PKIX-EE (the server\'s certificate, trusted as well)',
              2: 'DANE-TA (a CA of the chain, as the anchor)',
              3: 'DANE-EE (the server\'s certificate itself)'}
TLSA_SEL = {0: 'the whole certificate', 1: 'its public key (SPKI)'}
TLSA_MATCH = {0: 'exactly', 1: 'SHA-256', 2: 'SHA-512'}


def _spki_der(der):
    from acmelib.certs import asn1 as A
    tbs = A.parse(der)[0]
    i = 1 if tbs[0].is_ctx(0) else 0
    return tbs[i + 5].raw


def _tlsa(name, port, ders, store):
    """DANE (RFC 6698/7671): the TLSA records of _port._tcp.name, each matched against the
    chain served; whether the answer came DNSSEC-validated (the resolver's AD bit)."""
    out = {'name': '', 'records': [], 'dnssec': None, 'error': '', 'matches': None}
    n = str(name or '').strip('.').lower()
    if not n or re.match(r'^[0-9.]+\Z|:', n):
        out['error'] = 'an IP address has no TLSA'
        return out
    q = '_%d._tcp.%s' % (port, n)
    out['name'] = q
    try:
        from acmelib.certs import dnssets
        m = dnssets.resolver('public', store).ask_any(q, 52, timeout=3)
    except Exception as e:                              # noqa: BLE001
        out['error'] = str(e)[:200]
        return out
    out['dnssec'] = bool(getattr(m, 'flags', 0) & 0x0020)
    leaf = ders[0] if ders else None
    cas = ders[1:] if ders else []
    for rr in m.answer:
        if getattr(rr, 'rtype', 0) != 52 or not rr.raw or len(rr.raw) < 4:
            continue
        u, sel, mt, data = rr.raw[0], rr.raw[1], rr.raw[2], rr.raw[3:]
        cands = [leaf] if u in (1, 3) else cas
        hit = False
        for d in [c for c in cands if c]:
            try:
                blob = d if sel == 0 else _spki_der(d)
            except Exception:                           # noqa: BLE001
                continue
            v = blob if mt == 0 else hashlib.sha256(blob).digest() if mt == 1 else \
                hashlib.sha512(blob).digest() if mt == 2 else None
            if v is not None and v == data:
                hit = True
                break
        out['records'].append({'text': '%d %d %d %s' % (u, sel, mt, data.hex()),
                               'usage': TLSA_USAGE.get(u, str(u)),
                               'selector': TLSA_SEL.get(sel, str(sel)),
                               'matching': TLSA_MATCH.get(mt, str(mt)), 'match': hit})
    if out['records']:
        out['matches'] = any(r['match'] for r in out['records'])
    return out


def _dnssec(name, o, store):
    """DNSSEC validated here from the root (dnssec.py): the name's A/AAAA, its TLSA and CAA -
    and the TLSA's "DNSSEC-validated" from this, not from a resolver's AD bit."""
    n = str(name or '').strip('.').lower()
    if not n or re.match(r'^[0-9.]+\Z|:', n):
        return {'state': 'unknown', 'says': 'an IP address has no DNSSEC', 'records': [],
                'chain': []}
    extra = []
    tl = o.get('tlsa') or {}
    if tl.get('name'):
        extra.append((tl['name'], 52))
    caa = o.get('caa') or {}
    if caa.get('name'):
        extra.append((caa['name'], 257))
    try:
        from acmelib.certs import dnssec
        got = dnssec.check(n, extra, store)
    except Exception as e:                              # noqa: BLE001
        return {'state': 'unknown', 'says': str(e)[:300], 'records': [], 'chain': []}
    for r in got.get('records') or []:
        if r.get('type') == 'TLSA' and tl.get('records'):
            tl['dnssec'] = r['state'] == 'secure'
            tl['dnssec_state'] = r['state']
            tl['dnssec_says'] = r.get('says') or ''
    return got


def _vulns(o, offered):
    """What the answers show of the known weaknesses - each with how sure that is."""
    allsuites = [s for p in o.get('suites', {}).values() for s in p.get('suites', [])]
    names = [s['name'] for s in allsuites]
    f = o.get('features') or {}
    v = []

    def add(name, bad, says_bad, says_good, tone_bad='bad', tested=True):
        v.append({'name': name, 'state': ('yes' if bad else 'no') if tested else 'untested',
                  'tone': (tone_bad if bad else 'good') if tested else 'dim',
                  'says': says_bad if bad else says_good})
    add('SSL 2 (DROWN)', offered.get(0x0200), 'SSL 2 is spoken - broken; switch it off',
        'SSL 2 is not spoken')
    add('SSL 3 (POODLE)', offered.get(0x0300), 'SSL 3 is spoken - broken; switch it off',
        'SSL 3 is not spoken')
    beast = offered.get(0x0301) and any(s['cbc'] for s in o.get('suites', {}).get(
        'TLS 1.0', {}).get('suites', []))
    add('BEAST', beast, 'TLS 1.0 with CBC ciphers - mitigated by today\'s clients',
        'no CBC cipher in TLS 1.0', 'warn')
    add('CRIME (TLS compression)', f.get('compression'), 'TLS compression is on',
        'no TLS compression')
    hb = o.get('heartbleed') or {}
    add('Heartbleed', hb.get('state') == 'yes', hb.get('says') or '',
        hb.get('says') or ('the heartbeat extension is on' if f.get('heartbeat') else
                           'the heartbeat extension is off'),
        tested=hb.get('state') in ('yes', 'no'))
    cc = o.get('ccs') or {}
    add('CCS injection (CVE-2014-0224)', cc.get('state') == 'yes', cc.get('says') or '',
        cc.get('says') or '', tested=cc.get('state') in ('yes', 'no'))
    add('FREAK / export ciphers', any('EXPORT' in n for n in names), 'export ciphers offered',
        'no export cipher')
    weakdh = [s for s in allsuites if s['dh_bits'] and s['dh_bits'] < 2048]
    add('Logjam / weak DH', bool(weakdh), 'Diffie-Hellman of %s bits' % (
        min(s['dh_bits'] for s in weakdh) if weakdh else 0), 'no DH under 2048 bits',
        'bad' if weakdh and min(s['dh_bits'] for s in weakdh) < 1024 else 'warn')
    dh = (o.get('dh') or {}).get('dhe') or {}
    if dh:
        add('DH prime', dh.get('tone') != 'good', dh.get('says') or '', dh.get('says') or '',
            dh.get('tone') if dh.get('tone') != 'good' else 'warn')
        add('DH public value reused', dh.get('reuse'), 'the same on two connections - '
            'its secret is kept, forward secrecy weaker', 'new on each connection', 'warn')
    if (o.get('dh') or {}).get('ecdhe_reuse') is not None:
        add('ECDHE public key reused', o['dh']['ecdhe_reuse'], 'the same on two connections',
            'new on each connection', 'warn')
    bad_in = [r for r in o.get('intolerance') or [] if not r.get('ok')]
    if o.get('intolerance'):
        add('Intolerance', bool(bad_in), 'refuses ' + ', '.join(r['name'] for r in bad_in),
            'answers a version from the future, unknown values and long hellos', 'warn')
    add('SWEET32 (64-bit blocks)', any('3DES' in n or 'IDEA' in n for n in names),
        '3DES or IDEA offered', 'no 64-bit block cipher', 'warn')
    add('RC4', any('RC4' in n for n in names), 'RC4 offered', 'no RC4')
    add('NULL or anonymous ciphers', any(('NULL' in n or '_anon_' in n) for n in names),
        'ciphers without encryption or without authentication', 'none offered')
    add('Secure renegotiation', f.get('secure_renegotiation') is False,
        'not supported (RFC 5746)', 'supported', 'bad', tested=bool(f))
    add('Downgrade protection (TLS_FALLBACK_SCSV)', f.get('fallback_scsv') is False,
        'a fallback to an older version is accepted', 'refused as it should be', 'warn',
        tested=f.get('fallback_scsv') is not None)
    nofs = [s for s in allsuites if not s['fs']]
    add('Forward secrecy', bool(nofs) and not any(s['fs'] for s in allsuites),
        'no forward secrecy at all', 'with every modern client' if not nofs else
        'yes - and %d suites without it are offered too' % len(nofs), 'bad')
    rv = o.get('revocation') or {}
    if rv:
        add('Revoked certificate', rv.get('state') == 'revoked', 'the certificate is revoked',
            rv.get('says') or '', tested=rv.get('state') in ('good', 'revoked'))
    v.append({'name': 'ROBOT, insecure client renegotiation, 0-RTT', 'state': 'untested',
              'tone': 'dim', 'says': 'not tested here - they need more than hellos'})
    return v


def _rating(o, offered):
    """A grade, as SSL tests give one: four scores, then what caps it."""
    proto_pts = {0x0304: 100, 0x0303: 100, 0x0302: 95, 0x0301: 90, 0x0300: 80, 0x0200: 0}
    on = [v for v, ok in offered.items() if ok]
    if not on:
        return {'grade': '-', 'scores': {}, 'caps': [], 'says': []}
    p = (max(proto_pts[v] for v in on) + min(proto_pts[v] for v in on)) / 2.0
    allsuites = [s for pp in o.get('suites', {}).values() for s in pp.get('suites', [])]

    def kx_pts(s):
        if s['kx'] in ('ADH', 'AECDH'):
            return 0
        e = s['eq_rsa'] or (2048 if s['kx'] == 'RSA' else 3072)
        return 100 if e >= 4096 else 90 if e >= 2048 else 80 if e >= 1024 else 40 if e >= 512 \
            else 20
    k = min([kx_pts(s) for s in allsuites] or [90])

    def c_pts(b):
        return 100 if b >= 256 else 80 if b >= 128 else 20 if b > 0 else 0
    bits = [s['bits'] for s in allsuites] or [128]
    c = (c_pts(max(bits)) + c_pts(min(bits))) / 2.0
    ch = o.get('chain') or {}
    cert = 100 if ch.get('trusted') else (0 if ch.get('trusted') is False else 100)
    score = 0.3 * p + 0.3 * k + 0.4 * c
    grade = 'A' if score >= 80 else 'B' if score >= 65 else 'C' if score >= 50 else \
        'D' if score >= 35 else 'E' if score >= 20 else 'F'
    caps = []
    order = ['A+', 'A', 'A-', 'B', 'C', 'D', 'E', 'F', 'T', 'M']

    def cap(g, why):
        nonlocal grade
        caps.append({'grade': g, 'why': why})
        if order.index(g) > order.index(grade if grade in order else 'A'):
            grade = g
    names = [s['name'] for s in allsuites]
    f = o.get('features') or {}
    if offered.get(0x0200):
        cap('F', 'SSL 2 is spoken')
    if offered.get(0x0300):
        cap('C', 'SSL 3 is spoken')
    if any('EXPORT' in n for n in names) or any(('NULL' in n or '_anon_' in n) for n in names):
        cap('F', 'export, NULL or anonymous ciphers')
    if any(s['dh_bits'] and s['dh_bits'] < 1024 for s in allsuites):
        cap('F', 'Diffie-Hellman under 1024 bits')
    if f.get('compression'):
        cap('C', 'TLS compression (CRIME)')
    if not offered.get(0x0303) and not offered.get(0x0304):
        cap('C', 'no TLS 1.2')
    if offered.get(0x0301) or offered.get(0x0302):
        cap('B', 'TLS 1.0 or 1.1 is spoken')
    if any('RC4' in n for n in names):
        cap('B', 'RC4 is offered')
    if any('3DES' in n for n in names) and (offered.get(0x0302) or offered.get(0x0303)):
        cap('C', '3DES with TLS 1.1 or newer (SWEET32)')
    if any(s['dh_bits'] and s['dh_bits'] < 2048 for s in allsuites):
        cap('B', 'Diffie-Hellman under 2048 bits')
    if allsuites and not any(s['fs'] for s in allsuites):
        cap('B', 'no forward secrecy')
    if f and f.get('secure_renegotiation') is False:
        cap('C', 'no secure renegotiation')
    if (o.get('heartbleed') or {}).get('state') == 'yes':
        cap('F', 'Heartbleed')
    if (o.get('ccs') or {}).get('state') == 'yes':
        cap('F', 'CCS injection (CVE-2014-0224)')
    if (o.get('revocation') or {}).get('state') == 'revoked':
        caps.append({'grade': 'T', 'why': 'the certificate is revoked'})
        grade = 'T'
    elif ch.get('trusted') is False:
        g = 'M' if ch.get('mismatch') else 'T'
        caps.append({'grade': g, 'why': ('the certificate is not for the name asked: %s'
                                         if g == 'M' else 'the certificate is not trusted: %s')
                     % (ch.get('why') or '')})
        grade = g
    hsts = ((o.get('http') or {}).get('hsts') or {})
    if grade == 'A':
        if f.get('fallback_scsv') is False:
            cap('A-', 'no downgrade protection (TLS_FALLBACK_SCSV)')
        elif hsts.get('max_age', 0) >= 180 * 86400 and not caps:
            grade = 'A+'
    return {'grade': grade, 'score': round(score),
            'scores': {'certificate': cert, 'protocols': round(p), 'key_exchange': k,
                       'ciphers': round(c)},
            'caps': caps}
