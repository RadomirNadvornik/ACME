"""The domain of a server (1.0.161) - the third page of "Show a certificate" online:

- DNS: A, AAAA, CNAME, NS (with their addresses, and the SOA serial each of them gives - they
  must agree), SOA, MX (with addresses and DANE for SMTP), TXT, CAA, HTTPS/SVCB, the reverse
  names (PTR) of the addresses, and the network each address is in (its AS, by Team Cymru's DNS).
- Mail security: SPF, DMARC, MTA-STS (its TXT and its policy file), TLS-RPT, BIMI, DKIM at the
  usual selectors.
- DNSSEC from the root (dnssec.py).
- Who holds it: RDAP (the registry found through IANA's bootstrap): the registrar, the states,
  the dates, the name servers, DS records, every contact the registry shows (registrant, admin,
  tech, abuse - their vCards); raw WHOIS (port 43, the server named by whois.iana.org) as well;
  and RDAP of each address (the network, its holder, the country).

Nothing is kept; each part is asked in parallel and says its own error.
"""
import concurrent.futures as CF
import ipaddress
import json
import re
import socket
import struct
import threading
import time
import urllib.request

from acmelib.plugins.challenges import _dns as D

T = 4.0
WHOIS_MOST = 64 * 1024
RDAP_MOST = 2 * 1024 * 1024
BOOT_S = 24 * 3600
_BOOT = {}
_BOOT_LOCK = threading.Lock()
DKIM_SELECTORS = ('default', 'selector1', 'selector2', 'google', 'k1', 'k2', 's1', 's2', 'mail',
                  'dkim', 'mx', 'smtp', 'everlytickey1', 'mandrill', 'sendgrid', 'zoho')


def fetch(url, accept='application/json', most=RDAP_MOST, timeout=8):
    """GET over http(s): (status, bytes). Overridden by the tests."""
    req = urllib.request.Request(url, headers={'Accept': accept,
                                               'User-Agent': 'acme-domaininfo/1'})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:   # noqa: S310
            data = r.read(most + 1)
            return r.status, data[:most]
    except urllib.error.HTTPError as e:
        return e.code, (e.read(4096) if hasattr(e, 'read') else b'')


def whois_ask(server, query, timeout=6):
    """One WHOIS question (RFC 3912). Overridden by the tests."""
    with socket.create_connection((server, 43), timeout=timeout) as s:
        q = query.encode('ascii') if query.isascii() else query.encode('idna')
        s.sendall(q + b'\r\n')
        out = b''
        s.settimeout(timeout)
        while len(out) < WHOIS_MOST:
            got = s.recv(8192)
            if not got:
                break
            out += got
    return out.decode('utf-8', 'replace')


class Ask(object):
    """The resolver of the 'public' set, asked by name and type; answers kept for the run."""

    def __init__(self, store=None, resolver=None):
        if resolver is None:
            from acmelib.certs import dnssets
            resolver = dnssets.resolver('public', store)
        self.r = resolver
        self.memo = {}
        self.lock = threading.Lock()

    def __call__(self, name, qtype):
        k = (D.norm(name), qtype)
        with self.lock:
            if k in self.memo:
                return self.memo[k]
        try:
            m = self.r.ask_any(name, qtype, timeout=T)
            got = {'rcode': m.rcode, 'ad': bool(getattr(m, 'flags', 0) & 0x20),
                   'rrs': [(D.norm(x.name), x.rtype, x.ttl, x.text, x.raw) for x in m.answer],
                   'auth': [(D.norm(x.name), x.rtype, x.ttl, x.text, x.raw)
                            for x in getattr(m, 'authority', [])]}
        except Exception as e:                          # noqa: BLE001
            got = {'rcode': -1, 'error': str(e)[:200], 'rrs': [], 'auth': []}
        with self.lock:
            self.memo[k] = got
        return got

    def texts(self, name, qtype):
        g = self(name, qtype)
        return [t for (_n, rt, _ttl, t, _raw) in g['rrs'] if rt == qtype]

    def rows(self, name, qtype):
        g = self(name, qtype)
        return [{'name': n, 'ttl': ttl, 'text': t, 'raw': raw}
                for (n, rt, ttl, t, raw) in g['rrs'] if rt == qtype]


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------
SVC_KEYS = {0: 'mandatory', 1: 'alpn', 2: 'no-default-alpn', 3: 'port', 4: 'ipv4hint',
            5: 'ech', 6: 'ipv6hint'}


def svcb_text(raw):
    """An HTTPS / SVCB record as its presentation text (RFC 9460)."""
    try:
        prio = struct.unpack('!H', raw[:2])[0]
        p = 2
        labels = []
        while raw[p]:
            ln = raw[p]
            labels.append(raw[p + 1:p + 1 + ln].decode('ascii', 'replace'))
            p += 1 + ln
        p += 1
        target = '.'.join(labels) + '.' if labels else '.'
        parts = ['%d %s' % (prio, target)]
        while p + 4 <= len(raw):
            k, ln = struct.unpack('!HH', raw[p:p + 4])
            v = raw[p + 4:p + 4 + ln]
            p += 4 + ln
            name = SVC_KEYS.get(k, 'key%d' % k)
            if k == 1:
                ids, q = [], 0
                while q < len(v):
                    ids.append(v[q + 1:q + 1 + v[q]].decode('ascii', 'replace'))
                    q += 1 + v[q]
                parts.append('alpn=%s' % ','.join(ids))
            elif k == 3 and ln == 2:
                parts.append('port=%d' % struct.unpack('!H', v)[0])
            elif k == 4:
                parts.append('ipv4hint=%s' % ','.join(socket.inet_ntop(socket.AF_INET, v[i:i + 4])
                                                     for i in range(0, ln, 4)))
            elif k == 6:
                parts.append('ipv6hint=%s' % ','.join(socket.inet_ntop(socket.AF_INET6,
                                                                       v[i:i + 16])
                                                     for i in range(0, ln, 16)))
            elif k == 2:
                parts.append(name)
            elif k == 5:
                parts.append('ech=(%d bytes)' % ln)
            else:
                parts.append('%s=%s' % (name, v.hex()))
        return ' '.join(parts)
    except (IndexError, struct.error, ValueError, OSError):
        return '(%d bytes)' % len(raw or b'')


def zone_of(ask, name):
    """The zone a name is in: the owner of the SOA its question finds."""
    n = D.norm(name)
    for _ in range(12):
        g = ask(n, 6)
        for (owner, rt, _ttl, _t, _raw) in g['rrs'] + g['auth']:
            if rt == 6:
                return owner
        if '.' not in n:
            break
        n = n.split('.', 1)[1]
    return D.registrable(name)


def soa_parts(text):
    p = (text or '').split()
    if len(p) < 7:
        return {'text': text}
    return {'mname': p[0], 'rname': p[1], 'serial': int(p[2]), 'refresh': int(p[3]),
            'retry': int(p[4]), 'expire': int(p[5]), 'minimum': int(p[6])}


def _addrs(ask, host):
    return ask.texts(host, 1) + ask.texts(host, 28)


def ns_check(ask, zone):
    """Each name server of the zone: its addresses, and the SOA serial it gives (asked
    directly, without recursion) - all must agree and answer with authority."""
    rows = []
    g = ask(zone, 2)
    if g.get('error'):
        return {'servers': [], 'count': 0, 'consistent': None, 'error': g['error'],
                'notes': []}
    names = sorted(set(ask.texts(zone, 2)))

    def one(ns):
        ips = _addrs(ask, ns)
        row = {'name': ns, 'ips': ips, 'serial': None, 'aa': None, 'error': '', 'ms': None}
        for ip in ips[:2]:
            try:
                t0 = time.time()
                m = D.query(ip, zone, 6, timeout=T, rd=False)
                row['ms'] = int(1000 * (time.time() - t0))
                soa = [x.text for x in m.answer if x.rtype == 6]
                row['aa'] = bool(m.flags & 0x0400)
                if soa:
                    row['serial'] = soa_parts(soa[0]).get('serial')
                    row['error'] = ''
                    break
                row['error'] = 'no SOA (%s)' % D.RCODES.get(m.rcode, m.rcode)
            except Exception as e:                      # noqa: BLE001
                row['error'] = str(e)[:120]
        if not ips:
            row['error'] = 'no address'
        return row
    with CF.ThreadPoolExecutor(max_workers=6) as pool:
        rows = list(pool.map(one, names))
    serials = {r['serial'] for r in rows if r['serial'] is not None}
    answered = [r for r in rows if r['serial'] is not None]
    nets = {_net24(ip) for r in rows for ip in r['ips']}
    out = {'servers': rows, 'count': len(rows), 'consistent': len(serials) <= 1 if answered
           else None, 'all_answer': len(answered) == len(rows) and bool(rows),
           'authoritative': all(r['aa'] for r in answered) if answered else None,
           'networks': len(nets)}
    notes = []
    if len(rows) < 2:
        notes.append('fewer than two name servers (RFC 1034 asks for two)')
    if out['consistent'] is False:
        notes.append('the name servers give different serials: %s' % ', '.join(
            str(s) for s in sorted(serials)))
    if answered and len(answered) < len(rows):
        notes.append('%d of %d name servers did not answer' % (len(rows) - len(answered),
                                                               len(rows)))
    if answered and out['authoritative'] is False:
        notes.append('a name server answers without authority (lame delegation)')
    if len(rows) >= 2 and len(nets) == 1:
        notes.append('all the name servers are in one network')
    out['notes'] = notes
    return out


def _net24(ip):
    try:
        a = ipaddress.ip_address(ip)
        return str(ipaddress.ip_network('%s/%d' % (ip, 24 if a.version == 4 else 48),
                                        strict=False))
    except ValueError:
        return ip


def ptr_name(ip):
    a = ipaddress.ip_address(ip)
    return a.reverse_pointer


def asn_of(ask, ip):
    """Team Cymru's IP-to-ASN by DNS: {asn, prefix, cc, registry, since, as_name}."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if not a.is_global:
        return None
    rev = a.reverse_pointer.rsplit('.in-addr.arpa', 1)[0] if a.version == 4 else \
        a.reverse_pointer.rsplit('.ip6.arpa', 1)[0]
    q = '%s.%s' % (rev, 'origin.asn.cymru.com' if a.version == 4 else 'origin6.asn.cymru.com')
    t = ask.texts(q, 16)
    if not t:
        return None
    p = [x.strip() for x in t[0].split('|')]
    out = {'asn': p[0].split()[0] if p and p[0] else '', 'prefix': p[1] if len(p) > 1 else '',
           'cc': p[2] if len(p) > 2 else '', 'registry': p[3] if len(p) > 3 else '',
           'since': p[4] if len(p) > 4 else '', 'as_name': ''}
    if out['asn']:
        n = ask.texts('AS%s.asn.cymru.com' % out['asn'], 16)
        if n:
            q = [x.strip() for x in n[0].split('|')]
            out['as_name'] = q[-1] if q else ''
    return out


# ---------------------------------------------------------------------------
# Mail
# ---------------------------------------------------------------------------
def _tags(rec):
    out = {}
    for part in rec.split(';'):
        if '=' in part:
            k, v = part.split('=', 1)
            out[k.strip().lower()] = v.strip()
    return out


def spf_judge(recs):
    spf = [r for r in recs if r.lower().startswith('v=spf1')]
    if not spf:
        return {'record': '', 'tone': 'warn', 'says': 'no SPF record - anybody may send as this '
                'domain'}
    if len(spf) > 1:
        return {'record': ' | '.join(spf), 'tone': 'bad', 'says': 'more than one SPF record - '
                'SPF fails (RFC 7208 4.5)'}
    r = spf[0]
    terms = r.split()[1:]
    lookups = sum(1 for t in terms if re.match(r'(?i)^[+?~-]?(include:|a\b|a:|a/|mx\b|mx:|mx/|'
                                               r'ptr|exists:|redirect=)', t))
    allm = next((t for t in terms if re.match(r'(?i)^[+?~-]?all$', t)), '')
    out = {'record': r, 'lookups': lookups, 'all': allm}
    if allm in ('+all', 'all'):
        out.update(tone='bad', says='+all - anybody may send as this domain')
    elif allm == '?all' or (not allm and not any(t.lower().startswith('redirect=')
                                                  for t in terms)):
        out.update(tone='warn', says='neutral - mail from elsewhere is not refused')
    elif allm == '~all':
        out.update(tone='good', says='soft fail for the rest (~all)')
    else:
        out.update(tone='good', says='the rest refused (-all)')
    if lookups > 10:
        out.update(tone='bad', says='%d DNS lookups at its own level - more than 10 fails' %
                   lookups)
    if any(t.lower().lstrip('+?~-').startswith('ptr') for t in terms):
        out['says'] += '; ptr is not to be used (RFC 7208 5.5)'
    return out


def dmarc_judge(recs):
    d = [r for r in recs if r.lower().replace(' ', '').startswith('v=dmarc1')]
    if not d:
        return {'record': '', 'tone': 'warn', 'says': 'no DMARC record'}
    if len(d) > 1:
        return {'record': ' | '.join(d), 'tone': 'bad', 'says': 'more than one DMARC record - '
                'none is used'}
    t = _tags(d[0])
    p = t.get('p', '').lower()
    out = {'record': d[0], 'policy': p, 'sp': t.get('sp', ''), 'pct': t.get('pct', '100'),
           'rua': t.get('rua', ''), 'ruf': t.get('ruf', ''), 'adkim': t.get('adkim', 'r'),
           'aspf': t.get('aspf', 'r')}
    if p == 'reject':
        out.update(tone='good', says='mail that fails is refused (p=reject)')
    elif p == 'quarantine':
        out.update(tone='good', says='mail that fails goes to spam (p=quarantine)')
    elif p == 'none':
        out.update(tone='warn', says='only watched (p=none) - nothing is refused')
    else:
        out.update(tone='bad', says='no valid policy (p=)')
    if p in ('reject', 'quarantine') and out['pct'] not in ('', '100'):
        out['says'] += '; for %s%% of the mail only' % out['pct']
    return out


def mail_check(ask, name, zone, mx_hosts):
    out = {'domain': name}
    out['spf'] = spf_judge(ask.texts(name, 16))
    dm = ask.texts('_dmarc.' + name, 16)
    if not dm and zone != name:
        dm = ask.texts('_dmarc.' + zone, 16)
    out['dmarc'] = dmarc_judge(dm)
    sts = [r for r in ask.texts('_mta-sts.' + name, 16) if r.lower().startswith('v=stsv1')]
    m = {'record': sts[0] if sts else '', 'policy': '', 'mode': '', 'mx': [], 'max_age': None,
         'error': ''}
    if sts:
        try:
            code, body = fetch('https://mta-sts.%s/.well-known/mta-sts.txt' % name,
                               accept='text/plain', most=64 * 1024)
            if code != 200:
                raise ValueError('the policy file gave HTTP %s' % code)
            txt = body.decode('utf-8', 'replace')
            m['policy'] = txt[:4000]
            for ln in txt.splitlines():
                if ':' in ln:
                    k, v = [x.strip() for x in ln.split(':', 1)]
                    if k == 'mode':
                        m['mode'] = v
                    elif k == 'mx':
                        m['mx'].append(v)
                    elif k == 'max_age':
                        m['max_age'] = int(v) if v.isdigit() else v
        except Exception as e:                          # noqa: BLE001
            m['error'] = str(e)[:200]
    m['tone'] = 'good' if m['mode'] == 'enforce' else 'warn' if sts else 'dim'
    out['mta_sts'] = m
    rpt = [r for r in ask.texts('_smtp._tls.' + name, 16) if r.lower().startswith('v=tlsrptv1')]
    out['tls_rpt'] = {'record': rpt[0] if rpt else '', 'tone': 'good' if rpt else 'dim'}
    bimi = [r for r in ask.texts('default._bimi.' + name, 16) if r.lower().startswith('v=bimi1')]
    out['bimi'] = {'record': bimi[0] if bimi else '', 'tone': 'good' if bimi else 'dim'}
    dk = []

    def sel(s):
        for r in ask.texts('%s._domainkey.%s' % (s, zone), 16):
            if 'p=' in r:
                t = _tags(r)
                return {'selector': s, 'k': t.get('k', 'rsa'), 'bits': _dkim_bits(t.get('p', '')),
                        'revoked': t.get('p', '') == '', 'record': r[:300]}
        return None
    with CF.ThreadPoolExecutor(max_workers=8) as pool:
        dk = [x for x in pool.map(sel, DKIM_SELECTORS) if x]
    out['dkim'] = dk
    # DANE for SMTP (RFC 7672) at each MX
    out['mx_dane'] = {h: bool(ask.texts('_25._tcp.' + h, 52) or ask.rows('_25._tcp.' + h, 52))
                      for h in mx_hosts[:6]}
    return out


def _dkim_bits(p):
    import base64
    try:
        der = base64.b64decode(re.sub(r'\s', '', p) + '==')
    except Exception:                                   # noqa: BLE001
        return 0
    if len(der) < 40:
        return 256 if len(der) in (32, 44) else 0      # ed25519
    try:
        from acmelib.certs import pki, asn1 as A
        return pki.spki_info(A.parse(der))[1]
    except Exception:                                   # noqa: BLE001
        return 0


# ---------------------------------------------------------------------------
# RDAP and WHOIS
# ---------------------------------------------------------------------------
def _boot(kind):
    """IANA's RDAP bootstrap (dns, ipv4, ipv6) - kept a day."""
    with _BOOT_LOCK:
        got = _BOOT.get(kind)
        if got and time.time() - got[0] < BOOT_S:
            return got[1]
    code, body = fetch('https://data.iana.org/rdap/%s.json' % kind)
    if code != 200:
        raise ValueError('IANA\'s RDAP list gave HTTP %s' % code)
    data = json.loads(body.decode('utf-8'))
    with _BOOT_LOCK:
        _BOOT[kind] = (time.time(), data)
    return data


def rdap_base_domain(domain):
    tld = domain.rsplit('.', 1)[-1].lower()
    for keys, urls in _boot('dns').get('services', []):
        if tld in [k.lower() for k in keys]:
            return next((u for u in urls if u.startswith('https')), urls[0] if urls else '')
    return ''


def rdap_base_ip(ip):
    a = ipaddress.ip_address(ip)
    best, blen = '', -1
    for keys, urls in _boot('ipv4' if a.version == 4 else 'ipv6').get('services', []):
        for k in keys:
            try:
                net = ipaddress.ip_network(k, strict=False)
            except ValueError:
                continue
            if a in net and net.prefixlen > blen:
                best = next((u for u in urls if u.startswith('https')), urls[0] if urls else '')
                blen = net.prefixlen
    return best


def vcard(arr):
    """A jCard (RFC 7095) as {name, org, kind, email, phone, address, country, url}."""
    out = {}
    try:
        for item in arr[1]:
            k, params, _t, v = item[0], item[1], item[2], item[3:]
            val = v[0] if len(v) == 1 else v
            if k == 'fn':
                out['name'] = val
            elif k == 'org':
                out['org'] = val if isinstance(val, str) else ' '.join(map(str, val))
            elif k == 'kind':
                out['kind'] = val
            elif k == 'email':
                out.setdefault('email', []).append(val)
            elif k == 'tel':
                out.setdefault('phone', []).append(str(val).replace('tel:', ''))
            elif k == 'url':
                out['url'] = val
            elif k == 'adr':
                label = (params or {}).get('label')
                if label:
                    out['address'] = str(label).replace('\n', ', ')
                elif isinstance(val, list):
                    flat = []
                    for x in val:
                        flat.extend(x if isinstance(x, list) else [x])
                    out['address'] = ', '.join(str(x) for x in flat if x)
                    if val and isinstance(val[-1], str) and val[-1]:
                        out['country'] = val[-1]
                if (params or {}).get('cc'):
                    out['country'] = params['cc']
    except (IndexError, TypeError, AttributeError):
        pass
    return out


def entities(lst, depth=0):
    out = []
    for e in lst or []:
        if not isinstance(e, dict):
            continue
        row = {'handle': e.get('handle', ''), 'roles': e.get('roles') or []}
        row.update(vcard(e.get('vcardArray') or ['vcard', []]))
        for pid in e.get('publicIds') or []:
            if 'IANA' in str(pid.get('type', '')):
                row['iana_id'] = pid.get('identifier')
        rem = [' '.join(r.get('description') or []) for r in e.get('remarks') or []]
        if rem:
            row['remarks'] = '; '.join(x for x in rem if x)[:400]
        out.append(row)
        if depth < 3:
            for sub in entities(e.get('entities'), depth + 1):
                sub['under'] = row['handle'] or (row.get('roles') or [''])[0]
                out.append(sub)
    return out


def _events(lst):
    return [{'action': e.get('eventAction', ''), 'date': e.get('eventDate', ''),
             'actor': e.get('eventActor', '')} for e in lst or [] if isinstance(e, dict)]


def rdap_domain(domain):
    base = rdap_base_domain(domain)
    if not base:
        return {'error': 'the registry of .%s offers no RDAP' % domain.rsplit('.', 1)[-1]}
    url = base.rstrip('/') + '/domain/' + domain
    code, body = fetch(url, accept='application/rdap+json')
    if code == 404:
        return {'url': url, 'error': 'the registry does not know %s' % domain}
    if code != 200:
        return {'url': url, 'error': 'the registry gave HTTP %s' % code}
    d = json.loads(body.decode('utf-8'))
    ents = entities(d.get('entities'))
    reg = next((e for e in ents if 'registrar' in e['roles']), {})
    sd = d.get('secureDNS') or {}
    return {'url': url, 'handle': d.get('handle', ''), 'name': d.get('ldhName') or domain,
            'unicode': d.get('unicodeName', ''), 'status': d.get('status') or [],
            'events': _events(d.get('events')), 'registrar': reg,
            'nameservers': [{'name': n.get('ldhName', ''),
                             'ips': [x for v in ((n.get('ipAddresses') or {}).values())
                                     for x in v]}
                            for n in d.get('nameservers') or [] if isinstance(n, dict)],
            'dnssec': {'signed': sd.get('delegationSigned'),
                       'ds': [{'tag': x.get('keyTag'), 'alg': x.get('algorithm'),
                               'digest_type': x.get('digestType'), 'digest': x.get('digest')}
                              for x in sd.get('dsData') or []]},
            'entities': ents,
            'notices': [{'title': n.get('title', ''), 'text': ' '.join(n.get('description')
                                                                     or [])[:500]}
                        for n in d.get('notices') or [] if isinstance(n, dict)][:6],
            'port43': d.get('port43', '')}


def rdap_ip(ip):
    base = rdap_base_ip(ip)
    if not base:
        return {'error': 'no RDAP for this address'}
    url = base.rstrip('/') + '/ip/' + ip
    code, body = fetch(url, accept='application/rdap+json')
    if code != 200:
        return {'url': url, 'error': 'the registry gave HTTP %s' % code}
    d = json.loads(body.decode('utf-8'))
    ents = entities(d.get('entities'))
    holder = next((e for e in ents if 'registrant' in e['roles']), {}) or \
        (ents[0] if ents else {})
    abuse = next((e for e in ents if 'abuse' in e['roles']), {})
    rng = '%s - %s' % (d.get('startAddress', ''), d.get('endAddress', ''))
    cidr = ', '.join('%s/%s' % (c.get('v4prefix') or c.get('v6prefix'), c.get('length'))
                     for c in d.get('cidr0_cidrs') or [])
    return {'url': url, 'handle': d.get('handle', ''), 'name': d.get('name', ''),
            'type': d.get('type', ''), 'country': d.get('country', ''), 'range': rng,
            'cidr': cidr, 'holder': holder.get('org') or holder.get('name') or '',
            'abuse': (abuse.get('email') or [''])[0], 'events': _events(d.get('events'))}


def whois(domain):
    """The raw WHOIS: the server whois.iana.org refers to, asked about the domain."""
    tld = domain.rsplit('.', 1)[-1]
    try:
        iana = whois_ask('whois.iana.org', tld)
    except Exception as e:                              # noqa: BLE001
        return {'server': 'whois.iana.org', 'error': str(e)[:200], 'text': ''}
    m = re.search(r'(?mi)^(?:refer|whois):\s*(\S+)', iana)
    if not m:
        return {'server': 'whois.iana.org', 'error': 'no WHOIS server for .%s' % tld, 'text': ''}
    srv = m.group(1)
    try:
        text = whois_ask(srv, domain)
    except Exception as e:                              # noqa: BLE001
        return {'server': srv, 'error': str(e)[:200], 'text': ''}
    return {'server': srv, 'error': '', 'text': text[:WHOIS_MOST]}


# ---------------------------------------------------------------------------
# Routing: RPKI, IRR, BGP (RIPEstat - every RIR's data) and block lists
# ---------------------------------------------------------------------------
def ripestat(what, **params):
    import urllib.parse
    params['sourceapp'] = 'acme-domaininfo'
    code, body = fetch('https://stat.ripe.net/data/%s/data.json?%s' % (
        what, urllib.parse.urlencode(params)), timeout=10)
    if code != 200:
        raise ValueError('RIPEstat %s gave HTTP %s' % (what, code))
    return (json.loads(body.decode('utf-8')) or {}).get('data') or {}


def routing_of(ip, asn=None):
    """The prefix an address is routed in, its origin AS, the RPKI validity of that route (its
    ROAs), the IRR route objects, how many of RIPE RIS's peers see it, the AS's holder."""
    out = {'prefix': '', 'origin': '', 'rpki': None, 'irr': [], 'visibility': None,
           'as_holder': '', 'first_seen': '', 'errors': []}
    try:
        po = ripestat('prefix-overview', resource=ip)
        out['prefix'] = po.get('resource') or ''
        asns = [str(a.get('asn')) for a in po.get('asns') or [] if a.get('asn')]
        out['origin'] = asns[0] if asns else ''
        out['as_holder'] = next((a.get('holder') or '' for a in po.get('asns') or []), '')
        out['announced'] = bool(po.get('announced'))
    except Exception as e:                              # noqa: BLE001
        out['errors'].append(str(e)[:160])
    if not out['prefix'] and asn and asn.get('prefix'):
        out['prefix'] = asn['prefix']
    if not out['origin'] and asn and asn.get('asn'):
        out['origin'] = asn['asn']
    if out['prefix'] and out['origin']:
        try:
            rv = ripestat('rpki-validation', resource='AS' + out['origin'],
                          prefix=out['prefix'])
            out['rpki'] = {'status': str(rv.get('status') or '').lower(),
                           'roas': [{'origin': str(r.get('origin', '')),
                                     'prefix': r.get('prefix', ''),
                                     'max_length': r.get('max_length'),
                                     'validity': r.get('validity', ''),
                                     'source': r.get('source', '')}
                                    for r in rv.get('validating_roas') or []][:10]}
        except Exception as e:                          # noqa: BLE001
            out['errors'].append(str(e)[:160])
    if out['prefix']:
        try:
            rs = ripestat('routing-status', resource=out['prefix'])
            vis = rs.get('visibility') or {}
            v = vis.get('v6' if ':' in ip else 'v4') or {}
            if v.get('total_ris_peers'):
                out['visibility'] = {'seen': v.get('ris_peers_seeing', 0),
                                     'total': v.get('total_ris_peers', 0)}
            out['first_seen'] = ((rs.get('first_seen') or {}).get('time') or '')[:10]
            out['origins'] = [str(o.get('origin')) for o in rs.get('origins') or []]
        except Exception as e:                          # noqa: BLE001
            out['errors'].append(str(e)[:160])
        try:
            wh = ripestat('whois', resource=out['prefix'])
            for rec in wh.get('irr_records') or []:
                d = {}
                for kv in rec:
                    k = str(kv.get('key', '')).lower()
                    if k in ('route', 'route6', 'origin', 'source', 'descr', 'mnt-by') and \
                            k not in d:
                        d[k] = str(kv.get('value', ''))
                if d.get('route') or d.get('route6'):
                    out['irr'].append({'route': d.get('route') or d.get('route6'),
                                       'origin': d.get('origin', ''),
                                       'source': d.get('source', ''),
                                       'descr': d.get('descr', ''),
                                       'mnt': d.get('mnt-by', '')})
            out['irr'] = out['irr'][:10]
            if out['origin']:
                out['irr_match'] = any(x['origin'].upper().replace('AS', '') == out['origin']
                                       for x in out['irr']) if out['irr'] else False
        except Exception as e:                          # noqa: BLE001
            out['errors'].append(str(e)[:160])
    return out


DNSBLS = ('zen.spamhaus.org', 'bl.spamcop.net', 'b.barracudacentral.org', 'psbl.surriel.com',
          'dnsbl-1.uceprotect.net', 'ix.dnsbl.manitu.net')


def dnsbl(ask, ip):
    """The address asked of the block lists (IPv4): listed, not listed - or the list refuses
    the resolver asking (Spamhaus answers 127.255.255.x to public resolvers)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return []
    if a.version != 4 or not a.is_global:
        return []
    rev = '.'.join(reversed(ip.split('.')))

    def one(zone):
        g = ask('%s.%s' % (rev, zone), 1)
        got = [t for (_n, rt, _ttl, t, _r) in g['rrs'] if rt == 1]
        if g.get('error'):
            return {'list': zone, 'state': 'error', 'says': g['error']}
        if not got:
            return {'list': zone, 'state': 'clean'}
        if any(x.startswith('127.255.255.') for x in got):
            return {'list': zone, 'state': 'refused',
                    'says': 'the list does not answer public resolvers'}
        if any(x.startswith('127.') for x in got):
            return {'list': zone, 'state': 'listed', 'says': ', '.join(got)}
        return {'list': zone, 'state': 'clean'}
    with CF.ThreadPoolExecutor(max_workers=6) as pool:
        return list(pool.map(one, DNSBLS))


# ---------------------------------------------------------------------------
# All of it
# ---------------------------------------------------------------------------
def inspect(name, store=None, ask=None, dnssec=True, budget=45):
    t0 = time.time()
    n = D.norm(str(name or '').strip().lower()).lstrip('*.') if name else ''
    if not n or '.' not in n or re.match(r'^[0-9.]+\Z|:', n):
        raise ValueError('a domain name - www.example.com')
    ask = ask or Ask(store)
    zone = zone_of(ask, n)
    domain_reg = D.registrable(n)
    out = {'name': n, 'zone': zone, 'domain': domain_reg, 'errors': []}
    pool = CF.ThreadPoolExecutor(max_workers=8)
    jobs = {
        'rdap': pool.submit(rdap_domain, domain_reg),
        'whois': pool.submit(whois, domain_reg),
        'ns': pool.submit(ns_check, ask, zone),
    }
    if dnssec:
        def ds():
            from acmelib.certs import dnssec as S
            return S.check(n, [(zone, 2), (zone, 15)], store)
        jobs['dnssec'] = pool.submit(ds)
    # the records
    dns = {}
    for label, q, t in (('A', n, 1), ('AAAA', n, 28), ('CNAME', n, 5), ('HTTPS', n, 65),
                        ('SVCB', n, 64), ('TXT', n, 16), ('CAA', n, 257), ('NS', zone, 2),
                        ('SOA', zone, 6), ('MX', n, 15), ('MX_ZONE', zone, 15),
                        ('TXT_ZONE', zone, 16), ('CAA_ZONE', zone, 257),
                        ('TLSA', '_443._tcp.' + n, 52)):
        rows = ask.rows(q, t)
        for r in rows:
            if t in (64, 65) and r.get('raw'):
                r['text'] = svcb_text(r['raw'])
            elif t == 52 and r.get('raw') and len(r['raw']) > 3:
                r['text'] = '%d %d %d %s' % (r['raw'][0], r['raw'][1], r['raw'][2],
                                             r['raw'][3:].hex())
            r.pop('raw', None)
        dns[label] = rows
    if n == zone:
        for k in ('MX_ZONE', 'TXT_ZONE', 'CAA_ZONE'):
            dns.pop(k, None)
    probe = ask(n, 1)
    if probe.get('error'):
        out['dns_error'] = 'DNS gave no answer: %s' % probe['error']
        out['errors'].append(out['dns_error'])
    soa = dns.get('SOA') or []
    out['soa'] = soa_parts(soa[0]['text']) if soa else None
    out['dns'] = dns
    mx_hosts = []
    for r in dns.get('MX') or dns.get('MX_ZONE') or []:
        p = r['text'].split()
        if len(p) == 2:
            mx_hosts.append(D.norm(p[1]))
    out['mx'] = [{'host': h, 'pref': int(r['text'].split()[0]),
                  'ips': _addrs(ask, h) if h not in ('', '.') else [], 'null': h in ('', '.')}
                 for h, r in zip(mx_hosts, dns.get('MX') or dns.get('MX_ZONE') or [])]
    # the mail domain (1.0.162): the name itself when it has mail of its own (an MX or SPF),
    # else its zone - barracuda.example.cz and www.example.cz send none, example.cz does
    own_mail = bool(dns.get('MX')) or any(r['text'].lower().startswith('v=spf1')
                                          for r in dns.get('TXT') or [])
    out['mail_domain'] = n if own_mail or n == zone else zone
    jobs['mail'] = pool.submit(mail_check, ask, out['mail_domain'], zone,
                               [h for h in mx_hosts if h])
    ips = [r['text'] for r in (dns.get('A') or []) + (dns.get('AAAA') or [])][:6]

    def ipinfo(ip):
        row = {'ip': ip, 'ptr': [], 'asn': None, 'rdap': None}
        try:
            row['ptr'] = ask.texts(ptr_name(ip), 12)
        except ValueError:
            pass
        row['asn'] = asn_of(ask, ip)
        try:
            row['rdap'] = rdap_ip(ip) if ipaddress.ip_address(ip).is_global else \
                {'error': 'a private address'}
        except Exception as e:                          # noqa: BLE001
            row['rdap'] = {'error': str(e)[:200]}
        # forward-confirmed reverse DNS
        row['fcrdns'] = any(ip in _addrs(ask, p) for p in row['ptr']) if row['ptr'] else None
        # its routing (1.0.162): RPKI, IRR, BGP visibility, the AS - and the block lists
        try:
            if ipaddress.ip_address(ip).is_global:
                row['routing'] = routing_of(ip, row['asn'])
        except Exception as e:                          # noqa: BLE001
            row['routing'] = {'error': str(e)[:200]}
        row['dnsbl'] = dnsbl(ask, ip)
        return row
    ipjobs = [pool.submit(ipinfo, ip) for ip in ips]
    left = lambda: max(1.0, budget - (time.time() - t0))    # noqa: E731
    for k, f in jobs.items():
        try:
            out[k] = f.result(timeout=left())
        except Exception as e:                          # noqa: BLE001
            out[k] = {'error': str(e)[:200] or e.__class__.__name__}
            out['errors'].append('%s: %s' % (k, out[k]['error']))
    out['ips'] = []
    for f in ipjobs:
        try:
            out['ips'].append(f.result(timeout=left()))
        except Exception as e:                          # noqa: BLE001
            out['errors'].append('ip: %s' % e)
    pool.shutdown(wait=False)
    out['summary'] = summary(out)
    out['took_ms'] = int(1000 * (time.time() - t0))
    return out


def summary(o):
    """The findings, each with a tone: what the page puts first."""
    s = []

    def add(tone, text):
        s.append({'tone': tone, 'text': text})
    if o.get('dns_error'):
        add('bad', o['dns_error'])
    rd = o.get('rdap') or {}
    for e in rd.get('events') or []:
        if e['action'] == 'expiration' and e['date']:
            try:
                import calendar
                at = calendar.timegm(time.strptime(e['date'][:19], '%Y-%m-%dT%H:%M:%S'))
                days = int((at - time.time()) // 86400)
                add('bad' if days < 14 else 'warn' if days < 45 else 'good',
                    'the domain expires in %d days' % days)
            except ValueError:
                pass
    st = [x.lower() for x in rd.get('status') or []]
    if any('hold' in x for x in st):
        add('bad', 'the domain is on hold - it does not resolve')
    if any('pending delete' in x or 'redemption' in x for x in st):
        add('bad', 'the domain is being deleted')
    # (a country's registry - .cz, .sk, .de - mostly has no such state: its transfer asks for
    # a code the holder alone has; only the generic domains are told)
    tld = str(o.get('domain') or '').rsplit('.', 1)[-1]
    if st and len(tld) > 2 and not any('transfer prohibited' in x for x in st):
        add('warn', 'no transfer lock (clientTransferProhibited)')
    ns = o.get('ns') or {}
    for x in ns.get('notes') or []:
        add('warn', x)
    if ns.get('consistent'):
        add('good', '%d name servers, the same serial' % ns.get('count', 0))
    ds = o.get('dnssec') or {}
    if ds.get('state') == 'secure':
        add('good', 'DNSSEC: signed and valid')
    elif ds.get('state') == 'bogus':
        add('bad', 'DNSSEC: signatures that do not verify')
    elif ds.get('state') == 'insecure':
        add('warn', 'DNSSEC: not signed')
    m = o.get('mail') or {}
    if o.get('dns_error'):
        return s
    for ip in o.get('ips') or []:
        rt = ip.get('routing') or {}
        st_ = (rt.get('rpki') or {}).get('status') or ''
        if st_.startswith('invalid'):
            add('bad', 'RPKI: the route of %s is INVALID (%s)' % (ip['ip'], st_))
        elif st_ == 'valid':
            add('good', 'RPKI: the route of %s is valid' % ip['ip'])
        elif st_ in ('unknown', 'not-found'):
            add('warn', 'RPKI: no ROA covers the route of %s' % ip['ip'])
        listed = [x['list'] for x in ip.get('dnsbl') or [] if x.get('state') == 'listed']
        if listed:
            add('warn', '%s is on a block list: %s' % (ip['ip'], ', '.join(listed)))
    if o.get('mx') or (m.get('spf') or {}).get('record'):
        for k in ('spf', 'dmarc'):
            x = m.get(k) or {}
            if x.get('tone') in ('warn', 'bad'):
                add(x['tone'], '%s: %s' % (k.upper(), x.get('says')))
    if not (o.get('dns') or {}).get('CAA') and not (o.get('dns') or {}).get('CAA_ZONE'):
        add('warn', 'no CAA - any CA may issue for it')
    for ip in o.get('ips') or []:
        if not ip.get('ptr'):
            add('dim', '%s has no reverse name' % ip['ip'])
    return s
