"""Synthetic host corpus and policy diff between configurations."""
from .engine import Engine, parse_net

EXTRA = ('gvt2.com', 'redirector.gvt2.com', 'beacons.gvt2.com', 'beacons2.gvt2.com', 'beacons3.gvt2.com',
         'an.facebook.com', 'ads.facebook.com', 'www.lufax.com', 'fengkongcloud.com', 'img.yccdn.com',
         'log.zijieapi.com', 'store.steampowered.com', 'steamcdn-a.akamaihd.net', 'cdn.steamchina.com')


def corpus_from(rule_lists, expect_hosts=(), extra=EXTRA):
    """Every domain value in the expanded rules, a probe subdomain per suffix, a host
    per keyword, plus expectations and extra hosts."""
    c, nets, kws = set(), [], set()
    # an unmasked probe label per suffix: never equal to any exact DOMAIN value in any config
    exact = {r.value.lower().strip('.') for rules in rule_lists for r in rules if r.kind == 'DOMAIN'}
    for rules in rule_lists:
        for r in rules:
            if r.kind in ('DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD'):
                v = r.value.lower().strip('.')
                if not v:
                    continue
                if r.kind == 'DOMAIN-KEYWORD':
                    c.add('x' + v + 'x.example')
                    kws.add(v)
                    continue
                c.add(v)
                if r.kind == 'DOMAIN-SUFFIX':
                    n, lab = 0, 'rp-probe'
                    while lab + '.' + v in exact:  # masked by an exact rule: pick a free label
                        n += 1
                        lab = 'rp-probe-%d' % n
                    c.add(lab + '.' + v)
            elif r.kind in ('IP-CIDR', 'IP-CIDR6'):
                net, _ = parse_net(r.value)
                if net is not None:
                    nets.append(net)
            elif r.kind == 'GEOIP':
                c.add('@geo:' + r.value.upper())
    # shared match region of two keywords: a host containing both, in both orders
    if len(kws) <= 400:
        for a in kws:
            for b in kws:
                if a != b and a not in b and b not in a:
                    c.add('x%s%sx.example' % (a, b))
    ipp = ip_partition_probes(nets)
    c.update(ipp)
    # combined contexts: every IP probe also evaluated as being in each GEOIP country, so a
    # reordering between IP-CIDR and GEOIP rules with different policies is visible
    geos = sorted(x[5:] for x in c if x.startswith('@geo:'))
    c.update('%s#geo:%s' % (p, cc) for p in ipp for cc in geos)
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
    """item is a host, '@<ip>' (IP-only probe), '@geo:<CC>' (GEOIP probe) or
    '@<ip>#geo:<CC>' (an address that is also in country CC)."""
    if item.startswith('@geo:'):
        return engine.match('geo-probe.invalid', country=item[5:])
    if item.startswith('@'):
        ip, _, cc = item[1:].partition('#geo:')
        return engine.match('ip-probe.invalid', ip=ip, country=cc or None)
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


def _unsup_signature(rules, unsupported):
    """(kind, value, policy, preceding supported rule) for every unsupported rule, in order."""
    allr = sorted([(r.order, 0, r) for r in rules] + [(u.order, 1, u) for u in unsupported],
                  key=lambda x: x[0])
    sig, prev = [], None
    for _, is_u, r in allr:
        if is_u:
            sig.append((r.kind, r.value, r.policy, prev))
        else:
            prev = '%s,%s,%s' % (r.kind, r.value, r.policy)
    return sig


def unsupported_diff(old_rules, old_unsup, new_rules, new_unsup, approved_rules=()):
    """Rules the engine cannot simulate (USER-AGENT, URL-REGEX, ...) are compared
    conservatively: any added, removed, policy-changed or moved one (its nearest preceding
    simulated rule differs) is reported as a change of host '!unsupported:KIND,value'
    with policies old/new or ABSENT. Approve with that exact pattern if intended."""
    a, b = _unsup_signature(old_rules, old_unsup), _unsup_signature(new_rules, new_unsup)
    if a == b:
        return []
    sa, sb = set(a), set(b)
    if sa == sb and len(a) == len(b):
        # same rules in the same gaps but a different relative order: overlapping patterns
        # (e.g. USER-AGENT,Synthetic* vs USER-AGENT,*) may now decide differently
        h = '!unsupported:order'
        ap = approved(h, 'ORDER', 'REORDERED', approved_rules)
        return [dict(host=h, old='ORDER', old_rule=None, new='REORDERED',
                     new_rule='relative order of unsupported rules changed',
                     approved=bool(ap), reason=ap['reason'] if ap else 'not simulated: review manually')]
    out = []
    for k, v, pol, prev in a:
        if (k, v, pol, prev) not in sb:
            out.append(('%s,%s' % (k, v), pol, prev))
    gone = {x[0]: x for x in out}
    changes = []
    for k, v, pol, prev in b:
        if (k, v, pol, prev) not in sa:
            key = '%s,%s' % (k, v)
            old = gone.pop(key, None)
            changes.append((key, old[1] if old else 'ABSENT', pol,
                            'moved/changed (after %s)' % prev if old else 'added (after %s)' % prev))
    changes += [(key, pol, 'ABSENT', 'removed') for key, pol, prev in gone.values()]
    res = []
    for key, o, n, what in changes:
        h = '!unsupported:' + key.lower()
        ap = approved(h, o.upper(), n.upper(), approved_rules)
        res.append(dict(host=h, old=o, old_rule=None, new=n, new_rule=what,
                        approved=bool(ap), reason=ap['reason'] if ap else 'not simulated: review manually'))
    return res


def precedence_diff(old_rules, new_rules, approved_rules=(), max_report=50):
    """Conservative check of relative order between domain-class rules (DOMAIN, SUFFIX,
    KEYWORD) and IP-class rules (IP-CIDR, IP-CIDR6, GEOIP) that carry different policies.
    A host that matches both kinds (a domain whose resolved address falls in the CIDR or
    country) is decided by whichever comes first, a context the single-kind probes cannot
    see. Any rule pair present in both configs whose relative order flipped is reported as
    host '!precedence:<ip rule>|<domain rule>' (policies: ip-first -> domain-first)."""
    def index(rules):
        # dom: rules that decide a host by name (exact, suffix, keyword);
        # ipc: rules that can also capture that host in a combined context (IP, GEOIP, keyword)
        dom, ipc = {}, {}
        for r in rules:
            k = (r.kind, r.value.lower().strip('.'), r.policy)
            if r.kind in ('DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD'):
                dom.setdefault(k, r.order)
            if r.kind in ('IP-CIDR', 'IP-CIDR6', 'GEOIP', 'DOMAIN-KEYWORD'):
                ipc.setdefault(k, r.order)
        return dom, ipc
    do, io = index(old_rules)
    dn, inn = index(new_rules)
    eo, en = Engine(old_rules), Engine(new_rules)
    exact = {r.value.lower().strip('.') for rules in (old_rules, new_rules) for r in rules if r.kind == 'DOMAIN'}
    cache = {}

    def representatives(dk):
        if dk[0] == 'DOMAIN-KEYWORD':
            return ['x' + dk[1] + 'x.example']
        if dk[0] == 'DOMAIN':
            return [dk[1]]
        # suffix: the apex and an unmasked subdomain, since an exact rule may mask only the apex
        n, lab = 0, 'rp-probe'
        while lab + '.' + dk[1] in exact:
            n += 1
            lab = 'rp-probe-%d' % n
        return [dk[1], lab + '.' + dk[1]]

    def deciding(dk):
        """True when the rule decides some representative host of its region in both
        configs (otherwise an earlier rule masks it everywhere and the plain single-kind
        probes show any real change)."""
        if dk not in cache:
            ok = False
            for host in representatives(dk):
                both = True
                for e in (eo, en):
                    r = e.match(host)['rule']
                    both = both and r is not None and (r.kind, r.value.lower().strip('.'), r.policy) == dk
                if both:
                    ok = True
                    break
            cache[dk] = ok
        return cache[dk]

    common_d = [(k, do[k], dn[k]) for k in do if k in dn]
    res, seen = [], 0

    def pair_entry(ik, dk, old_p, new_p, what):
        h = ('!precedence:%s,%s|%s,%s' % (ik[0], ik[1], dk[0], dk[1])).lower()
        ap = approved(h, old_p, new_p, approved_rules)
        return dict(host=h, old=old_p, old_rule=None, new=new_p, new_rule=what,
                    approved=bool(ap), reason=ap['reason'] if ap else 'overlapping contexts: review')

    def overlaps(ik, dk):
        if ik[0] == 'DOMAIN-KEYWORD' and dk[0] == 'DOMAIN-KEYWORD':
            return False  # keyword/keyword order is covered by the shared-region corpus probes
        # an exact host that lacks the keyword cannot overlap it
        return not (ik[0] == 'DOMAIN-KEYWORD' and dk[0] == 'DOMAIN' and ik[1] not in dk[1])

    # every affected (IP/GEOIP/keyword rule, domain rule) pair is judged and approved on its own
    for ik, ipo in io.items():
        if ik in inn:
            ipn = inn[ik]
            for dk, po, pn in common_d:
                if dk[2] == ik[2] or not overlaps(ik, dk):
                    continue
                if (po < ipo) != (pn < ipn) and deciding(dk):
                    before_old = po < ipo
                    old_p, new_p = (dk[2], ik[2]) if before_old else (ik[2], dk[2])
                    res.append(pair_entry(ik, dk, old_p, new_p, 'rule order flipped vs this IP/GEOIP/keyword rule'))
        else:
            # removed rule: every shared domain rule listed after it was shadowed by it
            for dk, po, pn in common_d:
                if dk[2] != ik[2] and overlaps(ik, dk) and po > ipo and deciding(dk):
                    res.append(pair_entry(ik, dk, ik[2], dk[2], 'IP/GEOIP/keyword rule removed above this domain rule'))
    for ik, ipn in inn.items():
        if ik in io:
            continue
        # added rule: every shared domain rule listed after it is now shadowed by it
        for dk, po, pn in common_d:
            if dk[2] != ik[2] and overlaps(ik, dk) and pn > ipn and deciding(dk):
                res.append(pair_entry(ik, dk, dk[2], ik[2], 'IP/GEOIP/keyword rule added above this domain rule'))
    # keep the report bounded without hiding anything unapproved
    unapproved = [r for r in res if not r['approved']]
    ok = [r for r in res if r['approved']][:max_report]
    if len(unapproved) > 200:
        extra = len(unapproved) - 200
        unapproved = unapproved[:200] + [dict(host='!precedence:truncated', old='-', old_rule=None, new='-',
                                              new_rule='%d more unapproved precedence pairs not listed' % extra,
                                              approved=False, reason='too many to list: review')]
    return unapproved + ok
