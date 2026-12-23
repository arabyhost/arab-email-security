"""count.py: turns the answers of survey.py into the shares of the study.

    python3 count.py raw.json

A question that got no answer is left out of that one share and never counted as "no". The e-mail shares count only the
domains that receive mail; the DNS ones count every domain that works.
"""
import json
import re
import sys


def facts(r):
    f = {}
    live = r['ns']['out'] or r['a']['out'] or r['mx']['out']
    f['live'] = bool(live)
    if r['mx']['rcode'] >= 0:
        f['mail'] = any(m.strip('.') for m in r['mx']['out'])
    if r['txt']['rcode'] >= 0:
        spf = [t for t in r['txt']['out'] if t.lower().startswith('v=spf1')]
        good = [t for t in spf if re.match(r'v=spf1(\s|$)', t, re.I)]
        f['spf'] = 'none' if not spf else 'broken' if len(good) != 1 or len(spf) > 1 else 'ok'
        if f['spf'] == 'ok':
            m = re.search(r'(?:^|\s)([-~?+]?)all(?:\s|$)', good[0], re.I)
            f['spf_all'] = {'-': 'fail', '~': 'soft', '?': 'neutral', '+': 'pass', '': 'pass'}[m.group(1)] if m else ('redirect' if 'redirect=' in good[0].lower() else 'missing')
    if r['dmarc']['rcode'] >= 0:
        rec = [t for t in r['dmarc']['out'] if re.match(r'v\s*=\s*DMARC1\s*(;|$)', t.strip())]
        if len(rec) != 1:
            f['dmarc'] = 'missing'
            f['dmarc_two'] = len(rec) > 1
        else:
            tags = dict((k.strip().lower(), v.strip().lower()) for k, _, v in (p.partition('=') for p in rec[0].split(';')) if k.strip())
            p = tags.get('p', '')
            f['dmarc'] = p if p in ('none', 'quarantine', 'reject') else 'none' if tags.get('rua') else 'missing'
            if f['dmarc'] in ('quarantine', 'reject') and tags.get('pct', '100').isdigit() and int(tags.get('pct', '100')) < 100:
                f['partial'] = True
    if r['ds']['rcode'] >= 0:
        f['dnssec'] = bool(r['ds']['out'])
    if r['aaaa']['rcode'] >= 0 and r['www6']['rcode'] >= 0:
        f['ipv6'] = bool(r['aaaa']['out'] or r['www6']['out'])
    if r['caa']['rcode'] >= 0:
        f['caa'] = bool(r['caa']['out'])
    if r['mtasts']['rcode'] >= 0:
        f['mtasts'] = any(t.lower().startswith('v=stsv1') for t in r['mtasts']['out'])
    return f


def share(rows, test, has):
    base = [f for f in rows if has in f]
    return (sum(1 for f in base if test(f)), len(base))


if len(sys.argv) != 2:
    sys.exit(__doc__)
rows = [f for f in (facts(r) for r in json.load(open(sys.argv[1])).values()) if f['live']]
mail = [f for f in rows if f.get('mail')]
print('%d working domains, %d receive mail' % (len(rows), len(mail)))
for name, base, key, test in [
        ('SPF valid', mail, 'spf', lambda f: f['spf'] == 'ok'),
        ('SPF broken', mail, 'spf', lambda f: f['spf'] == 'broken'),
        ('No DMARC', mail, 'dmarc', lambda f: f['dmarc'] == 'missing'),
        ('DMARC none', mail, 'dmarc', lambda f: f['dmarc'] == 'none'),
        ('DMARC quarantine', mail, 'dmarc', lambda f: f['dmarc'] == 'quarantine'),
        ('DMARC reject', mail, 'dmarc', lambda f: f['dmarc'] == 'reject'),
        ('MTA-STS', mail, 'mtasts', lambda f: f['mtasts']),
        ('DNSSEC', rows, 'dnssec', lambda f: f['dnssec']),
        ('IPv6', rows, 'ipv6', lambda f: f['ipv6']),
        ('CAA', rows, 'caa', lambda f: f['caa'])]:
    yes, all_ = share(base, test, key)
    print('%-18s%5d of %5d  %5.1f%%' % (name, yes, all_, 100 * yes / all_ if all_ else 0))
