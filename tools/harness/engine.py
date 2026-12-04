"""Parser and first-match engine (Shadowrocket semantics, simplified).

Rule order is file order. A remote RULE-SET or DOMAIN-SET is expanded in place;
every entry inherits the set's policy. IP-CIDR only matches when an IP is
supplied; GEOIP is unknown unless a country code is supplied.
"""
import ipaddress
from dataclasses import dataclass

POLICIES = {'DIRECT', 'PROXY', 'REJECT'}
KNOWN = (
    'DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD', 'IP-CIDR', 'IP-CIDR6', 'GEOIP',
    'USER-AGENT', 'RULE-SET', 'DOMAIN-SET', 'URL-REGEX', 'PROCESS-NAME',
    'DST-PORT', 'SRC-IP-CIDR', 'IP-ASN',
)


@dataclass
class Rule:
    order: int
    kind: str
    value: str
    policy: str
    src: str              # 'L123' or 'filename#L12'
    line: int = 0
    origin: str = 'local'  # 'local' or remote URL / path
    opts: tuple = ()


def parse_line(raw):
    s = raw.strip()
    if not s or s.startswith('#') or s.startswith('//') or s.startswith(';'):
        return None
    return [x.strip() for x in s.split(',')]


def parse_conf(text):
    """Return (items, errors). item: dict(kind, value, policy, opts, line)."""
    items, errs, sec, ln = [], [], None, 0
    for raw in text.splitlines():
        ln += 1
        s = raw.strip()
        if s.startswith('[') and s.endswith(']'):
            sec = s[1:-1]
            continue
        if sec != 'Rule':
            continue
        p = parse_line(raw)
        if p is None:
            continue
        k = p[0].upper()
        if k == 'FINAL':
            items.append(dict(kind='FINAL', value='', policy=p[1] if len(p) > 1 else '', opts=(), line=ln))
        elif k in KNOWN:
            if len(p) < 3:
                errs.append((ln, 'too few fields: ' + s[:80]))
                continue
            pol = p[2].upper() if p[2].upper() in POLICIES else p[2]
            items.append(dict(kind=k, value=p[1], policy=pol, opts=tuple(p[3:]), line=ln))
        else:
            errs.append((ln, 'unknown rule type: ' + s[:80]))
    return items, errs


def parse_remote(text, declared):
    """Parse a remote list body. Returns (entries[(kind,value,lineno)], bad[(lineno,text)])."""
    out, bad, ln = [], [], 0
    for raw in text.splitlines():
        ln += 1
        s = raw.strip()
        if not s or s[0] in '#;' or s.startswith('//'):
            continue
        if declared == 'DOMAIN-SET':
            if ',' in s:
                bad.append((ln, s[:80]))
                continue
            if s.startswith('.'):
                out.append(('DOMAIN-SUFFIX', s[1:].lower(), ln))
            elif s.startswith('*.'):
                out.append(('DOMAIN-SUFFIX', s[2:].lower(), ln))
            else:
                out.append(('DOMAIN', s.lower(), ln))
        else:
            p = [x.strip() for x in s.split(',')]
            k = p[0].upper()
            if k in ('DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD') and len(p) >= 2:
                out.append((k, p[1].lower(), ln))
            elif k in ('IP-CIDR', 'IP-CIDR6') and len(p) >= 2:
                out.append((k, p[1], ln))
            elif k in ('USER-AGENT', 'URL-REGEX', 'PROCESS-NAME', 'GEOIP', 'IP-ASN', 'DST-PORT', 'SRC-IP-CIDR') and len(p) >= 2:
                out.append((k, p[1], ln))
            else:
                bad.append((ln, s[:80]))
    return out, bad


def parse_net(v):
    try:
        return ipaddress.ip_network(v, strict=True), None
    except ValueError as e:
        try:
            return ipaddress.ip_network(v, strict=False), str(e)
        except ValueError:
            return None, str(e)


class Engine:
    def __init__(self, rules, unsupported=()):
        """unsupported: rules the engine cannot evaluate (USER-AGENT, URL-REGEX, ...),
        kept with their order so match() can report them as uncertain."""
        self.rules = rules
        self.unsup = list(unsupported)
        self.exact, self.suffix, self.kw, self.nets, self.geo = {}, {}, [], [], []
        self.final = None
        for r in rules:
            if r.kind == 'DOMAIN':
                self.exact.setdefault(r.value.lower(), []).append(r)
            elif r.kind == 'DOMAIN-SUFFIX':
                self.suffix.setdefault(r.value.lower(), []).append(r)
            elif r.kind == 'DOMAIN-KEYWORD':
                self.kw.append(r)
            elif r.kind in ('IP-CIDR', 'IP-CIDR6'):
                n, _ = parse_net(r.value)
                if n is not None:
                    self.nets.append((n, r))
            elif r.kind == 'GEOIP':
                self.geo.append(r)
            elif r.kind == 'FINAL' and self.final is None:
                self.final = r

    def match(self, host, ip=None, country=None):
        """Return dict(policy, rule, pending).

        pending is True when an unresolved GEOIP or IP rule sits before the
        decision, so the real client may decide differently after DNS.
        """
        h = host.lower().rstrip('.')
        cands = []
        if h in self.exact:
            cands.append(self.exact[h][0])
        parts = h.split('.')
        for j in range(len(parts)):
            s = '.'.join(parts[j:])
            if s in self.suffix:
                cands.append(self.suffix[s][0])
        for r in self.kw:
            if r.value.lower() in h:
                cands.append(r)
                break
        if ip:
            ipo = ipaddress.ip_address(ip)
            for n, r in self.nets:
                if ipo.version == n.version and ipo in n:
                    cands.append(r)
        if country:
            for r in self.geo:
                if r.value.upper() == country.upper():
                    cands.append(r)
                    break
        best = min(cands, key=lambda r: r.order) if cands else None
        if best is None:
            best = self.final
        # pending: an IP-CIDR rule (no IP given) or a GEOIP rule (no country given) sits
        # before the decision, so the real client may decide differently after DNS.
        lim = best.order if best else 1 << 60
        pending = (not ip and any(r.order < lim for _, r in self.nets)) or \
                  (not country and any(r.order < lim for r in self.geo))
        # uncertain: policies of rules before the decision that could not be evaluated
        # (IP-CIDR without an IP, GEOIP without a country, unsupported rule types)
        unc = set()
        if not ip:
            unc.update(r.policy for _, r in self.nets if r.order < lim)
        if not country:
            unc.update(r.policy for r in self.geo if r.order < lim)
        unc.update(r.policy for r in self.unsup if r.order < lim)
        return dict(policy=best.policy if best else None, rule=best, pending=pending,
                    uncertain=sorted(unc))
