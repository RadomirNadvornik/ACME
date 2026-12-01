# -*- coding: utf-8 -*-
"""
Show a certificate (1.0.23) - the viewer of the pages (web/assets/certview.js):

    POST /api/certs/inspect  {data_b64 + filename | text, password?, key_password?}

Anybody signed in may look (readonly too): what is given is read and described
(acmelib/certs/certview.py) and forgotten - nothing is kept, nothing is
contacted, no event is written. A private key is described (its type, whether
it was encrypted, which certificate it belongs to), never sent back.
"""
from __future__ import annotations

import base64
import binascii
import re
import threading

from acmelib import engine as E
from acmelib.certs import api as A
from acmelib.certs import certview

BUSY = threading.BoundedSemaphore(3)
MOST = 6 * 1024 * 1024


@A.api('POST', '/api/certs/inspect', 'readonly')
def _inspect(h, s):
    b = h.body()
    raw = b.get('data_b64')
    if raw:
        if not isinstance(raw, str):
            raise ValueError('data_b64 is the file as base64')
        try:
            data = base64.b64decode(raw.strip(), validate=False)
        except (binascii.Error, ValueError):
            raise ValueError('data_b64 is not base64')
        # letters base64 has none of were dropped, and what was left read as nothing - or as
        # bytes never sent (hunt q3: "nothing was given" for a text that is not base64)
        if not data or re.search(r'[^A-Za-z0-9+/=_\-\s]', raw):
            raise ValueError('data_b64 is not base64')
    else:
        data = A._text(b, 'text', MOST).encode('utf-8')
    if len(data) > MOST:
        raise E.ApiError(413, 'a file of %d MB at most is shown' % (MOST // 1024 // 1024))
    if not BUSY.acquire(timeout=30):
        raise E.ApiError(503, 'too many files are being read at once: try again in a moment')
    try:
        return certview.describe(data, A._text(b, 'filename', 300),
                                 A._text(b, 'password', 1000), A._text(b, 'key_password', 1000))
    finally:
        BUSY.release()


# ---- from the network (1.0.156) ---------------------------------------------------------------
# What a server serves (its TLS handshake, the whole chain it sends) or a file at an address
# (http/https: a certificate, a chain, a CRL...) - read and described as a file is, nothing kept.
# A certificate administrator's and above: it makes this server connect where it is told.
ONLINE_TIMEOUT = 12


def _host_port(target, port=None):
    """'host', 'host:port', '[v6]:port', 'https://host[:port]/...' -> (host, port)."""
    import urllib.parse
    t = str(target or '').strip()
    if not t:
        raise ValueError('the address of the server - www.example.com or www.example.com:8443')
    if '://' in t:
        u = urllib.parse.urlsplit(t)
        host = u.hostname or ''
        p = u.port or {'https': 443, 'ldaps': 636, 'imaps': 993, 'pop3s': 995, 'smtps': 465,
                       'ftps': 990}.get(u.scheme, 443)
    else:
        m = re.match(r'^\[([0-9a-fA-F:.]+)\](?::(\d{1,5}))?\Z', t) or \
            re.match(r'^([^\s:/]+)(?::(\d{1,5}))?\Z', t)
        if not m:
            raise ValueError('"%s" is not an address of a server (name or IP, and :port)' % t[:80])
        host, p = m.group(1), int(m.group(2) or 443)
    if port not in (None, '', 0):
        p = int(port)
    if not host or not re.match(r'^[A-Za-z0-9.\-:_]{1,253}\Z', host):
        raise ValueError('"%s" is not a name or an address' % str(host)[:80])
    if not 1 <= int(p) <= 65535:
        raise ValueError('the port is 1 to 65535')
    return host, int(p)


def _served(host, port, sni):
    import socket
    import ssl
    from acmelib.plugins.base import PluginError
    from acmelib.plugins.checks import _tls as T
    sock = T.connect(host, port, ONLINE_TIMEOUT)
    try:
        got = T.tls(sock, sni, False, ONLINE_TIMEOUT)
    except PluginError:
        raise
    finally:
        try:
            sock.close()
        except OSError:
            pass
    # whether this machine trusts it for the name asked (a second, checked handshake)
    trusted, why = None, ''
    name = T.server_name(sni)
    if name:
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=ONLINE_TIMEOUT) as s2:
                with ctx.wrap_socket(s2, server_hostname=name):
                    trusted = True
        except ssl.SSLCertVerificationError as e:
            trusted, why = False, str(getattr(e, 'verify_message', '') or e)[:300]
        except (ssl.SSLError, OSError) as e:
            trusted, why = None, str(e)[:300]
    return got, trusted, why


@A.api('POST', '/api/certs/inspect_online', 'certadmin')
def _inspect_online(h, s):
    b = h.body()
    what = str(b.get('what') or 'served')
    target = A._text(b, 'target', 2000).strip()
    if not BUSY.acquire(timeout=30):
        raise E.ApiError(503, 'too many files are being read at once: try again in a moment')
    try:
        if what == 'served':
            host, port = _host_port(target, b.get('port'))
            sni = A._text(b, 'sni', 253).strip() or (host if not re.match(
                r'^[0-9.]+\Z|:', host) else '')
            got, trusted, why = _served(host, port, sni)
            pem = ''.join(certview_pem(der) for der in got['chain'])
            ans = certview.describe(pem.encode('ascii'), '%s-%d.pem' % (host, port), '', '')
            ans['online'] = {'what': 'served', 'host': host, 'port': port, 'sni': sni,
                             'tls': got.get('tls') or '', 'cipher': got.get('cipher') or '',
                             'whole_chain': bool(got.get('whole_chain')),
                             'sent': len(got['chain']), 'trusted': trusted, 'why': why}
            return ans
        if what == 'file':
            import urllib.parse
            import urllib.request
            if not re.match(r'^https?://[^\s/]+', target):
                raise ValueError('the address of the file starts http:// or https://')
            req = urllib.request.Request(target, headers={'User-Agent': 'acme-certview/1',
                                                          'Accept': '*/*'})
            try:
                resp = E.url_open(req, timeout=ONLINE_TIMEOUT)
                data = E.read_within(resp, MOST + 1, ONLINE_TIMEOUT)
                status = getattr(resp, 'status', 200)
                ctype = resp.headers.get('Content-Type') or ''
            except Exception as e:                      # noqa: BLE001
                code = getattr(e, 'code', None)
                raise ValueError('%s could not be fetched: %s' % (
                    urllib.parse.urlsplit(target).hostname,
                    ('the server answered %s' % code) if code else (getattr(e, 'reason', None)
                                                                    or e)))
            if len(data) > MOST:
                raise E.ApiError(413, 'a file of %d MB at most is shown' % (MOST // 1024 // 1024))
            if not data:
                raise ValueError('the address gave nothing')
            name = urllib.parse.unquote(urllib.parse.urlsplit(target).path.rsplit('/', 1)[-1]) \
                or 'download'
            ans = certview.describe(data, name[:200], A._text(b, 'password', 1000), '')
            ans['online'] = {'what': 'file', 'url': target, 'status': status,
                             'type': ctype[:120], 'size': len(data)}
            return ans
        raise ValueError('what is served or file')
    except E.ApiError:
        raise
    except Exception as e:                              # noqa: BLE001
        from acmelib.plugins.base import PluginError
        if isinstance(e, (ValueError, PluginError)):
            raise E.ApiError(400, str(e))
        raise
    finally:
        BUSY.release()


def certview_pem(der):
    return '-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n' % '\n'.join(
        base64.b64encode(der).decode('ascii')[i:i + 64]
        for i in range(0, len(base64.b64encode(der)), 64))


# ---- the server tested (1.0.157): an SSL test of what serves the certificate -------------------
SCAN_BUSY = threading.BoundedSemaphore(2)


@A.api('POST', '/api/certs/tlsscan', 'certadmin')
def _tlsscan(h, s):
    """Every version, suite, group and extension the server speaks, the clients simulated, the
    known weaknesses, HTTP's security headers, CAA - and a grade (acmelib/certs/tlsscan.py)."""
    from acmelib.certs import tlsscan
    b = h.body()
    host, port = _host_port(A._text(b, 'target', 2000).strip(), b.get('port'))
    sni = A._text(b, 'sni', 253).strip() or (host if not re.match(r'^[0-9.]+\Z|:', host)
                                            else '')
    if not SCAN_BUSY.acquire(timeout=5):
        raise E.ApiError(503, 'two servers are being tested already: try again in a minute')
    try:
        got = tlsscan.scan(host, port, sni, h.store)
    finally:
        SCAN_BUSY.release()
    pem = (got.get('chain') or {}).get('pem') or ''
    leaf = None
    if pem:
        try:
            d = certview.describe(pem.encode('ascii'), 'served.pem', '', '')
            leaf = next((t for t in d.get('things') or [] if t.get('kind') == 'cert'), None)
        except Exception:                               # noqa: BLE001
            leaf = None
    if leaf:
        exts = str(leaf.get('extensions') or '')
        got['cert'] = {'cn': leaf.get('cn') or '', 'names': leaf.get('names') or [],
                       'issuer': leaf.get('issuer_cn') or '', 'key': leaf.get('key') or {},
                       'sig_alg': leaf.get('sig_alg') or '', 'not_before': leaf.get('not_before'),
                       'not_after': leaf.get('not_after'), 'serial': leaf.get('serial') or '',
                       'sha256': leaf.get('sha256') or '', 'ocsp': leaf.get('ocsp') or [],
                       'crl': leaf.get('crl') or [], 'must_staple': leaf.get('must_staple'),
                       'self_signed': leaf.get('self_signed'),
                       'ct': '1.3.6.1.4.1.11129.2.4.2' in exts or 'SCT' in exts}
    got.get('chain', {}).pop('pem', None)
    E.log('a TLS test of %s:%d by %s: %s in %d ms' % (host, port, A.who(s),
                                                      (got.get('rating') or {}).get('grade'),
                                                      got.get('took_ms') or 0))
    return got


# ---- the domain (1.0.161): DNS, mail security, name servers, RDAP / WHOIS ----------------------
DOMAIN_BUSY = threading.BoundedSemaphore(3)


@A.api('POST', '/api/certs/domaininfo', 'certadmin')
def _domaininfo(h, s):
    """The domain of a name: its records, its name servers, its mail's security, DNSSEC - and who
    holds it (RDAP, WHOIS) and the networks of its addresses (acmelib/certs/domaininfo.py)."""
    from acmelib.certs import domaininfo
    b = h.body()
    raw = A._text(b, 'name', 2000).strip()
    if '://' in raw or ':' in raw.strip('[]'):
        try:
            raw = _host_port(raw)[0]
        except ValueError:
            pass
    if not DOMAIN_BUSY.acquire(timeout=5):
        raise E.ApiError(503, 'three domains are being looked at already: try again in a minute')
    try:
        got = domaininfo.inspect(raw, h.store)
    except ValueError as e:
        raise E.ApiError(400, str(e))
    finally:
        DOMAIN_BUSY.release()
    E.log('the domain %s looked at by %s in %d ms' % (got.get('domain'), A.who(s),
                                                     got.get('took_ms') or 0))
    return got
