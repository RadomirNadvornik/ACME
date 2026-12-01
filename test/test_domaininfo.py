#!/usr/bin/env python3
"""The domain page (1.0.161, acmelib/certs/domaininfo.py), against a DNS, RDAP and WHOIS of its
own: the records (HTTPS decoded), the zone, the name servers asked one by one (a serial that
differs found), SPF / DMARC / MTA-STS / TLS-RPT / BIMI / DKIM judged, RDAP's registrar, states,
dates and contacts read from their vCards, the address's network (RDAP and the AS by DNS),
raw WHOIS through IANA's referral - and DNS that does not answer said so.

    python3 test/test_domaininfo.py
"""
import json
import os
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from acmelib.certs import domaininfo as M  # noqa: E402
from acmelib.plugins.challenges import _dns as D  # noqa: E402

HTTPS_RAW = struct.pack('!H', 1) + b'\x00' + struct.pack('!HH', 1, 6) + b'\x02h2\x02h3' + \
    struct.pack('!HH', 4, 4) + bytes([93, 184, 215, 10])
RECS = {
    ('www.example.test', 1): ['93.184.215.10'],
    ('_443._tcp.www.example.test', 52): [('x', bytes([3, 1, 1]) + b'\xab' * 32)],
    ('www.example.test', 28): ['2001:db8::10'],
    ('www.example.test', 65): [('\\# x', HTTPS_RAW)],
    ('www.example.test', 6): [],
    ('example.test', 6): ['ns1.example.test. hostmaster.example.test. 2026120101 3600 600 '
                          '1209600 300'],
    ('example.test', 2): ['ns1.example.test', 'ns2.example.test'],
    ('ns1.example.test', 1): ['192.0.2.53'],
    ('ns2.example.test', 1): ['198.51.100.53'],
    ('example.test', 15): ['10 mx.example.test'],
    ('www.example.test', 15): [],
    ('mx.example.test', 1): ['192.0.2.25'],
    ('example.test', 16): ['v=spf1 mx include:_spf.mail.test -all', 'google-site-verification=x'],
    ('www.example.test', 16): ['v=spf1 +all'],
    ('_dmarc.www.example.test', 16): [],
    ('_dmarc.example.test', 16): ['v=DMARC1; p=quarantine; pct=50; rua=mailto:d@example.test'],
    ('_mta-sts.www.example.test', 16): ['v=STSv1; id=2026'],
    ('_smtp._tls.www.example.test', 16): ['v=TLSRPTv1; rua=mailto:t@example.test'],
    ('selector1._domainkey.example.test', 16): ['v=DKIM1; k=rsa; p=' + 'A' * 40],
    ('example.test', 257): ['0 issue "letsencrypt.org"'],
    ('10.215.184.93.in-addr.arpa', 12): ['www.example.test'],
    ('10.215.184.93.zen.spamhaus.org', 1): ['127.255.255.254'],
    ('10.215.184.93.bl.spamcop.net', 1): ['127.0.0.2'],
    ('10.215.184.93.origin.asn.cymru.com', 16): ['64500 | 192.0.2.0/24 | CZ | ripencc | 2001-01-01'],
    ('as64500.asn.cymru.com', 16): ['64500 | CZ | ripencc | 2001-01-01 | EXAMPLE-AS, CZ'],
}


class FakeAsk(M.Ask):
    def __init__(self, broken=False):
        self.memo, self.broken = {}, broken
        import threading
        self.lock = threading.Lock()

    def __call__(self, name, qtype):
        if self.broken:
            return {'rcode': -1, 'error': 'timed out', 'rrs': [], 'auth': []}
        n = D.norm(name)
        rrs = []
        for v in RECS.get((n, qtype), []):
            text, raw = v if isinstance(v, tuple) else (v, b'')
            rrs.append((n, qtype, 300, text, raw))
        auth = []
        if qtype == 6 and not rrs and n.endswith('example.test'):
            auth = [('example.test', 6, 300, RECS[('example.test', 6)][0], b'')]
        return {'rcode': 0, 'rrs': rrs, 'auth': auth}


BOOT = {'dns': {'services': [[['test'], ['https://rdap.example.test/']]]},
        'ipv4': {'services': [[['93.184.0.0/16'], ['https://rdap.rir.test/']]]},
        'ipv6': {'services': []}}
RDAP_DOMAIN = {
    'objectClassName': 'domain', 'handle': 'D-1', 'ldhName': 'example.test',
    'status': ['active', 'client transfer prohibited'],
    'events': [{'eventAction': 'registration', 'eventDate': '2001-02-03T04:05:06Z'},
               {'eventAction': 'expiration', 'eventDate': '2099-02-03T04:05:06Z'}],
    'nameservers': [{'ldhName': 'ns1.example.test',
                     'ipAddresses': {'v4': ['192.0.2.53']}}],
    'secureDNS': {'delegationSigned': True,
                  'dsData': [{'keyTag': 12345, 'algorithm': 13, 'digestType': 2,
                              'digest': 'AB' * 32}]},
    'entities': [
        {'handle': 'REG-1', 'roles': ['registrar'],
         'publicIds': [{'type': 'IANA Registrar ID', 'identifier': '9999'}],
         'vcardArray': ['vcard', [['version', {}, 'text', '4.0'],
                                  ['fn', {}, 'text', 'Example Registrar s.r.o.']]],
         'entities': [{'handle': 'ABUSE', 'roles': ['abuse'], 'vcardArray': [
             'vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'Abuse desk'],
                       ['email', {}, 'text', 'abuse@registrar.test'],
                       ['tel', {'type': 'voice'}, 'uri', 'tel:+420.123456789']]]}]},
        {'handle': 'HOLDER-1', 'roles': ['registrant'], 'vcardArray': [
            'vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'Jana Example'],
                      ['org', {}, 'text', 'Example a.s.'],
                      ['email', {}, 'text', 'jana@example.test'],
                      ['adr', {}, 'text', ['', '', 'Street 1', 'Olomouc', '', '77900', 'CZ']]]]},
    ],
    'port43': 'whois.example.test'}
RDAP_IP = {'handle': '192.0.2.0 - 192.0.2.255', 'name': 'EXAMPLE-NET', 'country': 'CZ',
           'startAddress': '192.0.2.0', 'endAddress': '192.0.2.255',
           'cidr0_cidrs': [{'v4prefix': '192.0.2.0', 'length': 24}],
           'entities': [{'handle': 'ORG-1', 'roles': ['registrant'], 'vcardArray': [
               'vcard', [['fn', {}, 'text', 'Example Hosting']]]},
               {'handle': 'AB-1', 'roles': ['abuse'], 'vcardArray': [
                   'vcard', [['fn', {}, 'text', 'Abuse'],
                             ['email', {}, 'text', 'abuse@hosting.test']]]}]}


def fake_fetch(url, accept='application/json', most=0, timeout=0):
    for k in ('dns', 'ipv4', 'ipv6'):
        if url == 'https://data.iana.org/rdap/%s.json' % k:
            return 200, json.dumps(BOOT[k]).encode()
    if url == 'https://rdap.example.test/domain/example.test':
        return 200, json.dumps(RDAP_DOMAIN).encode()
    if url == 'https://rdap.rir.test/ip/93.184.215.10':
        return 200, json.dumps(RDAP_IP).encode()
    if url.startswith('https://stat.ripe.net/data/'):
        import urllib.parse
        what = url.split('/data/')[1].split('/')[0]
        q = dict(urllib.parse.parse_qsl(url.split('?', 1)[1]))
        data = {
            'prefix-overview': {'resource': '93.184.0.0/16', 'announced': True,
                                'asns': [{'asn': 64500, 'holder': 'EXAMPLE-AS - Example a.s.'}]},
            'rpki-validation': {'status': 'valid', 'validating_roas': [
                {'origin': '64500', 'prefix': '93.184.0.0/16', 'max_length': 24,
                 'validity': 'valid', 'source': 'RIPE NCC RPKI Root'}]},
            'routing-status': {'visibility': {'v4': {'ris_peers_seeing': 330,
                                                     'total_ris_peers': 334}},
                               'first_seen': {'time': '2008-06-02T00:00:00'},
                               'origins': [{'origin': 64500}]},
            'whois': {'irr_records': [[{'key': 'route', 'value': '93.184.0.0/16'},
                                       {'key': 'origin', 'value': 'AS64500'},
                                       {'key': 'source', 'value': 'RIPE'}]]},
        }.get(what)
        if data is None or q.get('sourceapp') != 'acme-domaininfo':
            return 404, b''
        return 200, json.dumps({'data': data}).encode()
    if url == 'https://mta-sts.www.example.test/.well-known/mta-sts.txt':
        return 200, b'version: STSv1\nmode: enforce\nmx: mx.example.test\nmax_age: 86400\n'
    return 404, b''


def fake_whois(server, q, timeout=0):
    if server == 'whois.iana.org':
        return 'domain: TEST\nrefer: whois.example.test\n'
    if server == 'whois.example.test' and q == 'example.test':
        return 'domain: example.test\nregistrant: HOLDER-1\nnsset: NSS-1\n'
    raise OSError('no such server')


class Msg(object):
    def __init__(self, serial):
        self.rcode = 0
        self.flags = 0x8400
        rr = D.RR('example.test', 6, text='ns1. h. %d 1 1 1 1' % serial)
        self.answer = [rr]


class Domain(unittest.TestCase):
    def setUp(self):
        self.saved = (M.fetch, M.whois_ask, D.query)
        M.fetch, M.whois_ask = fake_fetch, fake_whois
        serials = {'192.0.2.53': 2026120101, '198.51.100.53': 2026113000}
        D.query = lambda ip, name, qtype, **k: Msg(serials[ip])
        M._BOOT.clear()

    def tearDown(self):
        M.fetch, M.whois_ask, D.query = self.saved
        M._BOOT.clear()

    def test_all(self):
        o = M.inspect('www.example.test', ask=FakeAsk(), dnssec=False)
        self.assertEqual((o['zone'], o['domain']), ('example.test', 'example.test'))
        self.assertEqual(o['soa']['serial'], 2026120101)
        self.assertEqual(o['dns']['HTTPS'][0]['text'], '1 . alpn=h2,h3 ipv4hint=93.184.215.10')
        # the name servers: two serials - not the same
        ns = o['ns']
        self.assertEqual(ns['count'], 2)
        self.assertFalse(ns['consistent'])
        self.assertTrue(ns['authoritative'])
        self.assertTrue(any('different serials' in x for x in ns['notes']))
        # mail
        m = o['mail']
        self.assertEqual(m['spf']['tone'], 'bad')                 # +all at www
        self.assertEqual(m['dmarc']['policy'], 'quarantine')      # the zone's, www has none
        self.assertIn('50%', m['dmarc']['says'])
        self.assertEqual(m['mta_sts']['mode'], 'enforce')
        self.assertEqual(m['mta_sts']['mx'], ['mx.example.test'])
        self.assertTrue(m['tls_rpt']['record'])
        self.assertFalse(m['bimi']['record'])
        self.assertEqual([x['selector'] for x in m['dkim']], ['selector1'])
        self.assertEqual(o['mx'][0]['host'], 'mx.example.test')
        self.assertEqual(o['mx'][0]['ips'], ['192.0.2.25'])
        # RDAP
        rd = o['rdap']
        self.assertEqual(rd['registrar']['name'], 'Example Registrar s.r.o.')
        self.assertEqual(rd['registrar']['iana_id'], '9999')
        holder = next(e for e in rd['entities'] if 'registrant' in e['roles'])
        self.assertEqual(holder['org'], 'Example a.s.')
        self.assertEqual(holder['email'], ['jana@example.test'])
        self.assertIn('Olomouc', holder['address'])
        self.assertEqual(holder['country'], 'CZ')
        abuse = next(e for e in rd['entities'] if 'abuse' in e['roles'])
        self.assertEqual(abuse['phone'], ['+420.123456789'])
        self.assertEqual(abuse['under'], 'REG-1')
        self.assertTrue(rd['dnssec']['signed'])
        self.assertEqual(rd['dnssec']['ds'][0]['tag'], 12345)
        # WHOIS through IANA's referral
        self.assertEqual(o['whois']['server'], 'whois.example.test')
        self.assertIn('nsset: NSS-1', o['whois']['text'])
        # the address
        ip = next(x for x in o['ips'] if x['ip'] == '93.184.215.10')
        self.assertEqual(ip['ptr'], ['www.example.test'])
        self.assertTrue(ip['fcrdns'])
        self.assertEqual(ip['asn']['asn'], '64500')
        self.assertEqual(ip['asn']['as_name'], 'EXAMPLE-AS, CZ')
        self.assertEqual(ip['rdap']['name'], 'EXAMPLE-NET')
        self.assertEqual(ip['rdap']['cidr'], '192.0.2.0/24')
        self.assertEqual(ip['rdap']['holder'], 'Example Hosting')
        self.assertEqual(ip['rdap']['abuse'], 'abuse@hosting.test')
        # its routing (1.0.162): RPKI, IRR, RIS - and the block lists
        rt = ip['routing']
        self.assertEqual((rt['prefix'], rt['origin']), ('93.184.0.0/16', '64500'))
        self.assertEqual(rt['rpki']['status'], 'valid')
        self.assertEqual(rt['rpki']['roas'][0]['max_length'], 24)
        self.assertEqual(rt['visibility'], {'seen': 330, 'total': 334})
        self.assertEqual(rt['irr'][0]['origin'], 'AS64500')
        self.assertTrue(rt['irr_match'])
        bl = {x['list']: x['state'] for x in ip['dnsbl']}
        self.assertEqual(bl['zen.spamhaus.org'], 'refused')
        self.assertEqual(bl['bl.spamcop.net'], 'listed')
        self.assertEqual(bl['psbl.surriel.com'], 'clean')
        # TLSA in the records
        self.assertEqual(o['dns']['TLSA'][0]['text'], '3 1 1 ' + 'ab' * 32)
        self.assertEqual(o['mail_domain'], 'www.example.test')     # its own SPF
        # the summary
        words = [x['text'] for x in o['summary']]
        self.assertTrue(any(w.startswith('the domain expires in') for w in words), words)
        self.assertTrue(any('different serials' in w for w in words))
        self.assertTrue(any(w.startswith('SPF:') for w in words))
        self.assertIn('RPKI: the route of 93.184.215.10 is valid', words)
        self.assertIn('93.184.215.10 is on a block list: bl.spamcop.net', words)
        # .test is no country: the transfer lock is looked for (and found)
        self.assertFalse(any('transfer lock' in w for w in words))

    def test_mail_of_the_zone(self):
        # a name with no mail of its own: the zone's SPF and DMARC are judged
        o = M.inspect('shop.example.test', ask=FakeAsk(), dnssec=False)
        self.assertEqual(o['mail_domain'], 'example.test')
        self.assertEqual(o['mail']['spf']['tone'], 'good')
        self.assertEqual(o['mail']['spf']['all'], '-all')
        self.assertEqual(o['mail']['domain'], 'example.test')

    def test_country_domain_no_lock(self):
        o = {'domain': 'example.cz', 'rdap': {'status': ['active']}}
        self.assertFalse(any('transfer lock' in x['text'] for x in M.summary(o)))
        o = {'domain': 'example.com', 'rdap': {'status': ['active']}}
        self.assertTrue(any('transfer lock' in x['text'] for x in M.summary(o)))

    def test_dns_down(self):
        o = M.inspect('www.example.test', ask=FakeAsk(broken=True), dnssec=False)
        self.assertIn('DNS gave no answer', o['dns_error'])
        self.assertEqual(o['summary'][0]['tone'], 'bad')
        self.assertNotIn('fewer than two', ' '.join(x['text'] for x in o['summary']))

    def test_bad_name(self):
        for bad in ('', '192.0.2.1', 'localhost'):
            with self.assertRaises(ValueError):
                M.inspect(bad, ask=FakeAsk(), dnssec=False)

    def test_judges(self):
        self.assertEqual(M.spf_judge(['v=spf1 -all'])['tone'], 'good')
        self.assertEqual(M.spf_judge(['v=spf1 ~all', 'v=spf1 -all'])['tone'], 'bad')
        self.assertEqual(M.spf_judge([])['tone'], 'warn')
        many = 'v=spf1 ' + ' '.join('include:i%d.test' % i for i in range(11)) + ' -all'
        self.assertEqual(M.spf_judge([many])['lookups'], 11)
        self.assertEqual(M.spf_judge([many])['tone'], 'bad')
        self.assertEqual(M.dmarc_judge(['v=DMARC1; p=none'])['tone'], 'warn')
        self.assertEqual(M.dmarc_judge(['v=DMARC1; p=reject'])['tone'], 'good')
        self.assertEqual(M.dmarc_judge([])['tone'], 'warn')
        self.assertEqual(M.vcard(['vcard', [['fn', {}, 'text', 'X'], ['adr', {'label': 'A\nB'},
                                                                      'text', ['']]]]),
                         {'name': 'X', 'address': 'A, B'})


if __name__ == '__main__':
    unittest.main(verbosity=2)
