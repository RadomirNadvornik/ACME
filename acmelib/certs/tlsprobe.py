"""The deeper probes of the TLS test (1.0.161) - run by tlsscan.scan after the hellos.

- The Diffie-Hellman parameters: the prime named when it is a published one (RFC 7919 ffdhe,
  RFC 3526 / RFC 2409 MODP - computed here from their formulas, not copied), whether it is a
  safe prime, the generator, and whether the server's public value comes back the same on two
  connections (DHE and ECDHE - and TLS 1.3's key share).
- The signature algorithms TLS 1.2 signs its key exchange with: one offered at a time, the
  ServerKeyExchange read.
- Intolerance: a client_version from the future, unknown (GREASE) values, a hello over 512
  bytes - each must be answered as a plain one is.
- Heartbleed (CVE-2014-0160): one heartbeat asking 16 bytes more than it carries, sent after the
  ServerHelloDone - an answer is the bug (its bytes are thrown away, never kept or shown).
- CCS injection (CVE-2014-0224): a ChangeCipherSpec sent early - unexpected_message is right.
- Session resumption by ID and by ticket (Python's ssl, TLS 1.2).
- The chain sent: its order, the certificates not on the path, the root sent along, each
  certificate's key, signature and dates.
- Revocation: the stapled OCSP answer read; the OCSP responder of the certificate asked; its
  CRL fetched and the serial looked for.
"""
import os
import random
import re
import shutil
import socket
import ssl
import struct
import tempfile
import time
import urllib.request

PROBE_T = 6.0
CRL_MOST = 30 * 1024 * 1024
OCSP_MOST = 256 * 1024


# ---------------------------------------------------------------------------
# The published primes
# ---------------------------------------------------------------------------
def _e_bits(bits):
    """floor(e * 2^bits), by the series of 1/k!."""
    one = 1 << (bits + 64)
    s, t, k = 0, one, 0
    while t:
        s += t
        k += 1
        t //= k
    return s >> 64


def _pi_bits(bits):
    """floor(pi * 2^bits), by Machin's formula."""
    one = 1 << (bits + 64)

    def atan_inv(x):
        s = t = one // x
        x2, n, sign = x * x, 1, -1
        while t:
            t //= x2
            n += 2
            s += sign * (t // n)
            sign = -sign
        return s
    return (16 * atan_inv(5) - 4 * atan_inv(239)) >> 64


_FFDHE = {2048: 560316, 3072: 2625351, 4096: 5736041, 6144: 15705020, 8192: 10965728}
_MODP = {768: (149686, 'RFC 2409 Oakley group 1'), 1024: (129093, 'RFC 2409 Oakley group 2'),
         1536: (741804, 'RFC 3526 MODP group 5'), 2048: (124476, 'RFC 3526 MODP group 14'),
         3072: (1690314, 'RFC 3526 MODP group 15'), 4096: (240904, 'RFC 3526 MODP group 16'),
         6144: (929484, 'RFC 3526 MODP group 17'), 8192: (4743158, 'RFC 3526 MODP group 18')}
_KNOWN = {}


def known_primes():
    if not _KNOWN:
        for b, x in _FFDHE.items():
            p = 2 ** b - 2 ** (b - 64) + (_e_bits(b - 130) + x) * 2 ** 64 - 1
            _KNOWN[p] = 'ffdhe%d (RFC 7919)' % b
        for b, (x, name) in _MODP.items():
            p = 2 ** b - 2 ** (b - 64) - 1 + 2 ** 64 * (_pi_bits(b - 130) + x)
            _KNOWN[p] = '%s (%d bits)' % (name, b)
    return _KNOWN


def probably_prime(n, rounds=4):
    if n < 4:
        return n in (2, 3)
    for sp in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % sp == 0:
            return n == sp
    if n % 2 == 0:
        return False
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    rnd = random.SystemRandom()
    for _ in range(rounds):
        a = rnd.randrange(2, n - 2)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _r in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def dh_judge(p, g):
    """What a DH prime is: {bits, known, safe, g, tone, says}."""
    bits = p.bit_length()
    known = known_primes().get(p, '')
    safe = True if known else (probably_prime(p, 3) and probably_prime((p - 1) // 2, 3))
    says = []
    tone = 'good'
    if bits < 1024:
        tone, says = 'bad', ['under 1024 bits - broken (Logjam)']
    elif bits < 2048:
        tone = 'warn'
        says.append('under 2048 bits')
        if known:
            tone = 'bad'
            says.append('a published 1024-bit prime shared by many servers - the one a state '
                        'can afford to precompute (Logjam)')
    if not safe:
        tone = 'bad' if bits < 1024 else 'warn'
        says.append('not a safe prime - small subgroups')
    if g not in (2, 5) and known:
        says.append('an unusual generator')
    return {'bits': bits, 'known': known, 'safe': bool(safe), 'g': g if g < 1 << 32 else -1,
            'tone': tone, 'says': '; '.join(says) or ('a published prime' if known else
                                                       'a prime of its own, safe')}


# ---------------------------------------------------------------------------
# Probes
# ---------------------------------------------------------------------------
def dh_probe(ask, S, sni, offered):
    """The DH parameters (and the reuse of the public values) - from two DHE hellos, two ECDHE
    hellos and two TLS 1.3 hellos."""
    out = {'dhe': None, 'ecdhe_reuse': None, 'tls13_reuse': None}
    v12 = next((v for v in (0x0303, 0x0302, 0x0301) if offered.get(v)), None)
    if v12:
        dhe = [c for c in S.LEGACY_SUITES if S.SUITES[c]['kx'] == 'DHE']
        a1 = ask(S._proto_hello(v12, dhe, sni, heartbeat=False))
        if a1.ok and a1.dh_p:
            a2 = ask(S._proto_hello(v12, dhe, sni, heartbeat=False))
            out['dhe'] = dict(dh_judge(a1.dh_p, a1.dh_g),
                              reuse=bool(a2.ok and a2.dh_ys and a2.dh_ys == a1.dh_ys))
        ec = [c for c in S.LEGACY_SUITES if S.SUITES[c]['kx'] == 'ECDHE']
        b1 = ask(S._proto_hello(v12, ec, sni, heartbeat=False))
        if b1.ok and b1.ec_pub:
            b2 = ask(S._proto_hello(v12, ec, sni, heartbeat=False))
            out['ecdhe_reuse'] = bool(b2.ok and b2.ec_pub == b1.ec_pub)
    if offered.get(0x0304):
        c1 = ask(S._proto_hello(0x0304, S.TLS13_SUITES, sni, groups=[29], key_share=[29]))
        if c1.ok and c1.share and not c1.hrr:
            c2 = ask(S._proto_hello(0x0304, S.TLS13_SUITES, sni, groups=[29], key_share=[29]))
            out['tls13_reuse'] = bool(c2.ok and c2.share == c1.share)
    return out


SIG_NAMES = {0x0401: 'rsa_pkcs1_sha256', 0x0501: 'rsa_pkcs1_sha384',
             0x0601: 'rsa_pkcs1_sha512', 0x0201: 'rsa_pkcs1_sha1', 0x0101: 'rsa_pkcs1_md5',
             0x0403: 'ecdsa_secp256r1_sha256', 0x0503: 'ecdsa_secp384r1_sha384',
             0x0603: 'ecdsa_secp521r1_sha512', 0x0203: 'ecdsa_sha1',
             0x0804: 'rsa_pss_rsae_sha256', 0x0805: 'rsa_pss_rsae_sha384',
             0x0806: 'rsa_pss_rsae_sha512', 0x0809: 'rsa_pss_pss_sha256',
             0x080a: 'rsa_pss_pss_sha384', 0x080b: 'rsa_pss_pss_sha512',
             0x0807: 'ed25519', 0x0808: 'ed448', 0x0202: 'dsa_sha1', 0x0402: 'dsa_sha256'}
SIG_WEAK = (0x0101, 0x0201, 0x0203, 0x0202, 0x0402)


def sigalgs_probe(ask, S, sni, offered):
    """TLS 1.2: each signature algorithm offered alone; those the key exchange is signed with."""
    if not offered.get(0x0303):
        return None
    fs = [c for c in S.LEGACY_SUITES if S.SUITES[c]['kx'] in ('ECDHE', 'DHE')]
    rows = []
    for code, name in SIG_NAMES.items():
        a = ask(S._proto_hello(0x0303, fs, sni, heartbeat=False, sigalgs=[code]))
        ok = bool(a.ok and a.version == 0x0303 and a.ske_sigalg == code)
        if ok:
            rows.append({'code': '0x%04x' % code, 'name': name,
                         'tone': 'warn' if code in SIG_WEAK else 'good'})
    return rows


def intolerance_probe(ask, S, sni, offered):
    """The hellos a server must answer as it answers a plain one."""
    best12 = next((v for v in (0x0303, 0x0302, 0x0301) if offered.get(v)), None)
    rows = []
    if best12:
        a = ask(S.client_hello(0x0303, S.LEGACY_SUITES, sni, legacy=0x0305, heartbeat=False))
        rows.append({'name': 'a version from the future (client_version 3.6)',
                     'ok': bool(a.ok and a.version), 'said': a.words()})
    v = 0x0304 if offered.get(0x0304) else best12
    if v:
        kw = {'tls13': True} if v == 0x0304 else {}
        su = S.TLS13_SUITES + S.LEGACY_SUITES if v == 0x0304 else S.LEGACY_SUITES
        a = ask(S.client_hello(v, su, sni, grease=True, **kw))
        rows.append({'name': 'unknown values (GREASE, RFC 8701)', 'ok': bool(a.ok and a.version),
                     'said': a.words()})
        a = ask(S.client_hello(v, su, sni, pad_to=600, **kw))
        rows.append({'name': 'a hello over 512 bytes', 'ok': bool(a.ok and a.version),
                     'said': a.words()})
    return rows


def _read_record(s, end):
    from acmelib.certs import tlsscan as S
    head = S._recv_exact(s, 5, end)
    ct, _v, ln = struct.unpack('!BHH', head)
    return ct, S._recv_exact(s, min(ln, 1 << 15), end)


def heartbleed_probe(host, port, S, sni, offered):
    """One heartbeat with 16 bytes claimed and none sent, after the ServerHelloDone."""
    v = next((x for x in (0x0303, 0x0302, 0x0301) if offered.get(x)), None)
    if not v:
        return {'state': 'untested', 'says': 'only TLS 1.3 (or SSL) - no heartbeat to ask'}
    res = {}

    def then(s, a, end):
        if 15 not in a.exts:
            res['state'], res['says'] = 'no', 'the heartbeat extension is not on'
            return
        hb = b'\x01' + struct.pack('!H', 16)
        s.sendall(struct.pack('!BHH', 24, v, len(hb)) + hb)
        try:
            stop = min(end, time.monotonic() + 3)
            while True:
                ct, _frag = _read_record(s, stop)
                if ct == 24:
                    res['state'] = 'yes'
                    res['says'] = 'the server answered a heartbeat longer than it was sent - ' \
                                  'it gives away its memory (Heartbleed)'
                    return
                if ct == 21:
                    break
        except (OSError, ValueError, struct.error):
            pass
        res['state'], res['says'] = 'no', 'the bad heartbeat was not answered'
    a = S.hello(host, port, S._proto_hello(v, S.LEGACY_SUITES, sni), PROBE_T, then=then)
    if not res:
        return {'state': 'untested', 'says': 'the handshake did not get as far: %s' % a.words()}
    return res


def ccs_probe(host, port, S, sni, offered):
    """A ChangeCipherSpec before any key is agreed (CVE-2014-0224)."""
    v = next((x for x in (0x0303, 0x0302, 0x0301) if offered.get(x)), None)
    if not v:
        return {'state': 'untested', 'says': 'only TLS 1.3 (or SSL)'}
    res = {}

    def then(s, a, end):
        ccs = struct.pack('!BHHB', 20, v, 1, 1)
        try:
            s.sendall(ccs)
            s.sendall(ccs)
            stop = min(end, time.monotonic() + 3)
            ct, frag = _read_record(s, stop)
            if ct == 21 and len(frag) >= 2:
                if frag[1] == 10:
                    res['state'], res['says'] = 'no', 'refused (unexpected_message)'
                elif frag[1] in (20, 21):
                    res['state'], res['says'] = 'yes', 'taken - the server went on with keys ' \
                        'nobody agreed (%s)' % S.ALERTS.get(frag[1], frag[1])
                else:
                    res['state'], res['says'] = 'no', 'refused (%s)' % \
                        S.ALERTS.get(frag[1], frag[1])
            else:
                res['state'], res['says'] = 'unclear', 'an answer of another kind'
        except (OSError, ValueError, struct.error):
            res['state'], res['says'] = 'no', 'the connection was closed - refused'
    a = S.hello(host, port, S._proto_hello(v, S.LEGACY_SUITES, sni, heartbeat=False),
                PROBE_T, then=then)
    if not res:
        return {'state': 'untested', 'says': 'the handshake did not get as far: %s' % a.words()}
    return res


def resumption_probe(host, port, sni, offered):
    """Session resumption with TLS 1.2: by its ID (tickets off), and by a ticket."""
    if not offered.get(0x0303):
        return {'id': None, 'ticket': None, 'says': 'no TLS 1.2 - TLS 1.3 resumes by PSK, not '
                'tested'}
    name = sni if sni and not re.match(r'^[0-9.]+\Z|:', sni) else None
    out = {}
    for kind in ('id', 'ticket'):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            if kind == 'id':
                ctx.options |= ssl.OP_NO_TICKET
            with socket.create_connection((host, port), timeout=PROBE_T) as s0:
                s = ctx.wrap_socket(s0, server_hostname=name)
                try:
                    sess = s.session
                    try:
                        s.unwrap()                      # a clean close: the session kept
                    except (OSError, ssl.SSLError, ValueError):
                        pass
                finally:
                    s.close()
            if sess is None or (kind == 'id' and not sess.id) or \
                    (kind == 'ticket' and not sess.has_ticket):
                out[kind] = False
                continue
            with socket.create_connection((host, port), timeout=PROBE_T) as s0:
                with ctx.wrap_socket(s0, server_hostname=name, session=sess) as s:
                    out[kind] = bool(s.session_reused)
        except (OSError, ssl.SSLError, ValueError):
            out[kind] = None
    return out


# ---------------------------------------------------------------------------
# The chain
# ---------------------------------------------------------------------------
def chain_probe(ders, trusted, why):
    """Each certificate sent, in its place - and what is wrong with the order."""
    from acmelib.certs import pki
    rows, infos = [], []
    for d in ders:
        try:
            infos.append(pki.cert_info(d))
        except Exception:                               # noqa: BLE001
            infos.append(None)
    now = time.time()
    issues = []
    for i, f in enumerate(infos):
        if f is None:
            rows.append({'n': i, 'subject': '(cannot be read)', 'tone': 'bad'})
            continue
        na = _ts(f['not_after'])
        nb = _ts(f['not_before'])
        nxt = infos[i + 1] if i + 1 < len(infos) else None
        link = None
        if nxt is not None and nxt['sha256'] == f['sha256']:
            link = None
        elif nxt is not None:
            link = f['issuer_der'] == nxt['subject_der'] and (
                not f['aki'] or not nxt['ski'] or f['aki'] == nxt['ski'])
        tone = 'good'
        notes = []
        if na and na < now:
            tone, notes = 'bad', notes + ['expired']
        elif nb and nb > now:
            tone, notes = 'bad', notes + ['not valid yet']
        elif na and na - now < 14 * 86400:
            tone, notes = 'warn', notes + ['expires within 14 days']
        if 'sha1' in f['sig_alg'].lower() and not f['self_signed']:
            tone, notes = 'warn' if tone == 'good' else tone, notes + ['signed with SHA-1']
        if f['key_type'].startswith('rsa') and f['key_bits'] and f['key_bits'] < 2048:
            tone, notes = 'bad', notes + ['RSA under 2048 bits']
        if any(g is not None and g['sha256'] == f['sha256'] for g in infos[:i]):
            notes.append('sent twice')
            tone = 'warn' if tone == 'good' else tone
            if 'a certificate is sent twice' not in issues:
                issues.append('a certificate is sent twice')
        elif i and f['self_signed']:
            notes.append('the root itself - sent for nothing')
            issues.append('the root is sent along (not needed)')
        if link is False:
            notes.append('does not issue the next one')
        rows.append({'n': i, 'subject': _cn(f), 'issuer': _cn(f, 'issuer'),
                     'key': f['key_type'],
                     'sig': f['sig_alg'], 'not_after': f['not_after'], 'serial': f['serial'],
                     'sha256': f['sha256'], 'self_signed': f['self_signed'],
                     'ca': f['is_ca'], 'tone': tone, 'notes': notes, 'link': link})
    if any(r.get('link') is False for r in rows):
        issues.append('the certificates are not in order (each must be followed by its issuer)')
    if len(ders) == 1 and infos and infos[0] and not infos[0]['self_signed']:
        issues.append('only the server\'s certificate is sent - no intermediate')
    if trusted is False and why and re.search(r'(?i)local issuer|unable to get issuer', why):
        issues.append('an intermediate certificate is missing')
    return {'certs': rows, 'issues': issues}


def _cn(f, which='subject'):
    d = f.get(which) or {}
    return d.get('CN') or d.get('O') or f.get(which + '_dn') or ''


def _ts(v):
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


# ---------------------------------------------------------------------------
# Revocation
# ---------------------------------------------------------------------------
def _url_ok(url):
    """http(s) only; never loopback, link-local or a metadata address."""
    m = re.match(r'(?i)^https?://([^/:?#\[\]]+|\[[^\]]+\])', url or '')
    if not m:
        return False
    host = m.group(1).strip('[]')
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return True                                     # the fetch will say so
    import ipaddress
    for x in infos:
        try:
            ip = ipaddress.ip_address(x[4][0].split('%')[0])
        except ValueError:
            continue
        if ip.is_loopback or ip.is_link_local or str(ip) in ('169.254.169.254', 'fd00:ec2::254'):
            return False
    return True


def _fetch(url, body=None, ctype='', most=OCSP_MOST, timeout=PROBE_T):
    req = urllib.request.Request(url, data=body, headers={
        'User-Agent': 'acme-tlstest/1', **({'Content-Type': ctype} if ctype else {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:      # noqa: S310 (checked above)
        data = r.read(most + 1)
    if len(data) > most:
        raise ValueError('more than %d MB' % (most >> 20))
    return data


def _ocsp_text(resp_der, work, cert=None, issuer=None):
    """openssl's reading of an OCSP answer (not verified - the status read, the times)."""
    from acmelib.certs import pki
    rs = os.path.join(work, 'r.der')
    with open(rs, 'wb') as fh:
        fh.write(resp_der)
    args = ['ocsp', '-respin', rs, '-noverify', '-resp_text']
    if cert and issuer:
        args += ['-issuer', issuer, '-cert', cert]
    try:
        text = pki.openssl(args, timeout=20) or b''
    except Exception as e:                              # noqa: BLE001
        text = str(e)
    if isinstance(text, bytes):
        text = text.decode('utf-8', 'replace')
    out = {'status': '', 'this': '', 'next': '', 'revoked_at': '', 'reason': '',
           'response': ''}
    m = re.search(r'OCSP Response Status:\s*(\w+)', text)
    out['response'] = m.group(1) if m else ''
    m = re.search(r'Cert Status:\s*(\w+)', text)
    out['status'] = m.group(1).lower() if m else ''
    for k, rx in (('this', r'This Update:\s*([^\n]+)'), ('next', r'Next Update:\s*([^\n]+)'),
                  ('revoked_at', r'Revocation Time:\s*([^\n]+)'),
                  ('reason', r'Revocation Reason:\s*([^\n(]+)')):
        m = re.search(rx, text)
        out[k] = m.group(1).strip() if m else ''
    return out


def revocation_probe(ders, stapled=b''):
    """{stapled, ocsp, crl, state, says}: the certificate asked about everywhere it says."""
    from acmelib.certs import pki
    out = {'stapled': None, 'ocsp': None, 'crl': None, 'state': 'unknown', 'says': ''}
    if not ders:
        out['says'] = 'no certificate'
        return out
    try:
        leaf = pki.cert_info(ders[0])
    except Exception as e:                              # noqa: BLE001
        out['says'] = str(e)[:200]
        return out
    work = tempfile.mkdtemp(prefix='acme-rev-')
    try:
        cp = os.path.join(work, 'c.pem')
        with open(cp, 'w') as fh:
            fh.write(pki.der_to_pem(ders[0]))
        ip = None
        if len(ders) > 1:
            ip = os.path.join(work, 'i.pem')
            with open(ip, 'w') as fh:
                fh.write(pki.der_to_pem(ders[1]))
        if stapled:
            out['stapled'] = _ocsp_text(stapled, work, cp, ip)
        url = (leaf.get('ocsp') or [''])[0]
        if url and ip:
            o = {'url': url, 'status': '', 'error': ''}
            try:
                if not _url_ok(url):
                    raise ValueError('not an address asked (loopback or link-local)')
                rq = os.path.join(work, 'q.der')
                pki.openssl(['ocsp', '-issuer', ip, '-cert', cp, '-no_nonce', '-reqout', rq],
                            timeout=20)
                with open(rq, 'rb') as fh:
                    body = fh.read()
                t0 = time.time()
                raw = _fetch(url, body, 'application/ocsp-request')
                o['ms'] = int(1000 * (time.time() - t0))
                o.update(_ocsp_text(raw, work, cp, ip))
            except Exception as e:                      # noqa: BLE001
                o['error'] = str(e)[:200]
            out['ocsp'] = o
        elif url:
            out['ocsp'] = {'url': url, 'status': '', 'error': 'no issuer sent - cannot ask'}
        curl = next((u for u in leaf.get('crl') or [] if re.match(r'(?i)^https?://', u)), '')
        if curl:
            c = {'url': curl, 'status': '', 'error': ''}
            try:
                if not _url_ok(curl):
                    raise ValueError('not an address asked (loopback or link-local)')
                t0 = time.time()
                raw = _fetch(curl, most=CRL_MOST, timeout=15)
                c['ms'] = int(1000 * (time.time() - t0))
                c['bytes'] = len(raw)
                info = pki.crl_info(raw)
                ser = pki.norm_serial(leaf['serial'])
                hit = next((r for r in info.get('revoked') or []
                            if pki.norm_serial(r.get('serial') or '') == ser), None)
                c['entries'] = len(info.get('revoked') or [])
                c['this'] = info.get('this_update') or 0
                c['next'] = info.get('next_update') or 0
                c['status'] = 'revoked' if hit else 'good'
                if hit:
                    c['revoked_at'] = hit.get('at') or ''
                    c['reason'] = hit.get('reason') or ''
            except Exception as e:                      # noqa: BLE001
                c['error'] = str(e)[:200]
            out['crl'] = c
    finally:
        shutil.rmtree(work, ignore_errors=True)
    states = [x.get('status') for x in (out['stapled'], out['ocsp'], out['crl']) if x]
    if 'revoked' in states:
        out['state'], out['says'] = 'revoked', 'the certificate is REVOKED'
    elif 'good' in states:
        out['state'], out['says'] = 'good', 'not revoked'
    elif not leaf.get('ocsp') and not leaf.get('crl'):
        out['says'] = 'the certificate names no OCSP responder and no CRL'
    else:
        out['says'] = 'no answer to be had'
    out['must_staple'] = bool(leaf.get('must_staple'))
    out['sct_embedded'] = bool(leaf.get('sct'))
    return out


def sct_count(raw):
    """The SCTs of a signed_certificate_timestamp extension (a list of u16-long items)."""
    if not raw or len(raw) < 2:
        return 0
    n, p = 0, 2
    while p + 2 <= len(raw):
        ln = struct.unpack('!H', raw[p:p + 2])[0]
        p += 2 + ln
        n += 1
    return n
