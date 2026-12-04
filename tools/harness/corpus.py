"""Synthetic host corpus and policy diff between configurations."""
from .engine import Engine, parse_net

EXTRA = ('gvt2.com', 'redirector.gvt2.com', 'beacons.gvt2.com', 'beacons2.gvt2.com', 'beacons3.gvt2.com',
         'an.facebook.com', 'ads.facebook.com', 'www.lufax.com', 'fengkongcloud.com', 'img.yccdn.com',
         'log.zijieapi.com', 'store.steampowered.com', 'steamcdn-a.akamaihd.net', 'cdn.steamchina.com')


def corpus_from(rule_lists, expect_hosts=(), extra=EXTRA):
    """Every domain value in the expanded rules, a probe subdomain per suffix, a host
    per keyword, plus expectations and extra hosts."""
    c, nets = set(), []
    for rules in rule_lists:
        for r in rules:
            if r.kind in ('DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD'):
                v = r.value.lower().strip('.')
                if not v:
                    continue
                if r.kind == 'DOMAIN-KEYWORD':
                    c.add('x' + v + 'x.example')
                    continue
                c.add(v)
                if r.kind == 'DOMAIN-SUFFIX':
                    c.add('rp-probe.' + v)
            elif r.kind in ('IP-CIDR', 'IP-CIDR6'):
                net, _ = parse_net(r.value)
                if net is not None:
                    nets.append(net)
            elif r.kind == 'GEOIP':
                c.add('@geo:' + r.value.upper())
    c.update(ip_partition_probes(nets))
    c.update(h.lower() for h in expect_hosts)
    c.update(extra)
    return sorted(c)


def ip_partition_probes(nets):
    """One probe per address interval induced by all networks: every network start and
    the address after every network end. Membership in every network is constant inside
    each interval, so any policy change for any address is visible at some probe."""
    out = set()
    for net in nets:
        top = (1 << net.max_prefixlen) - 1
        start, end = int(net.network_address), int(net.broadcast_address)
        cls = type(net.network_address)
        out.add('@' + str(cls(start)))
        if end < top:
            out.add('@' + str(cls(end + 1)))
        if net.num_addresses > 1:
            out.add('@' + str(cls(end)))  # keep the last address as a readable probe too
    return out


def probe(engine, item):
    """item is a host, '@<ip>' (IP-only probe) or '@geo:<CC>' (GEOIP probe)."""
    if item.startswith('@geo:'):
        return engine.match('geo-probe.invalid', country=item[5:])
    if item.startswith('@'):
        return engine.match('ip-probe.invalid', ip=item[1:])
    return engine.match(item)


def load_approved(path):
    """TSV: host_or_.suffix <TAB> old <TAB> new <TAB> reason. '.example.com' covers the
    domain and all subdomains. old/new may be '*'."""
    out = []
    if not path:
        return out
    with open(path, encoding='utf-8') as fh:
        for ln in fh:
            if not ln.strip() or ln.startswith('#'):
                continue
            p = ln.rstrip('\n').split('\t')
            out.append(dict(pattern=p[0].lower(), old=p[1].upper() if len(p) > 1 else '*',
                            new=p[2].upper() if len(p) > 2 else '*', reason=p[3] if len(p) > 3 else ''))
    return out


def approved(h, old, new, rules):
    for a in rules:
        pat = a['pattern']
        hit = (h == pat.lstrip('.') or h.endswith(pat)) if pat.startswith('.') else h == pat
        if hit and a['old'] in ('*', old) and a['new'] in ('*', new):
            return a
    return None


def policy_diff(old_rules, new_rules, hosts, approved_rules=()):
    eo, en = Engine(old_rules), Engine(new_rules)
    changes = []
    for h in hosts:
        a, b = probe(eo, h), probe(en, h)
        if a['policy'] != b['policy']:
            ap = approved(h, a['policy'], b['policy'], approved_rules)
            changes.append(dict(host=h, old=a['policy'], old_rule=a['rule'].src if a['rule'] else None,
                                new=b['policy'], new_rule=b['rule'].src if b['rule'] else None,
                                approved=bool(ap), reason=ap['reason'] if ap else ''))
    return changes
