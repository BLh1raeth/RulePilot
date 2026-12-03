"""Static checks. Each finding is a dict with level fail|warn|info, code, msg, and extras."""
from .engine import parse_net


def F(level, code, msg, **kw):
    return dict(level=level, code=code, msg=msg, **kw)


def check_cidr(items):
    out = []
    for it in items:
        if it['kind'] in ('IP-CIDR', 'IP-CIDR6'):
            n, err = parse_net(it['value'])
            if n is None:
                out.append(F('fail', 'cidr-unparseable', '%s unparseable' % it['value'], line=it['line']))
            elif err:
                out.append(F('fail', 'cidr-host-bits',
                             '%s has host bits set (should be %s)' % (it['value'], n),
                             line=it['line'], fix=str(n)))
    return out


def check_dupes(rules):
    seen, out = {}, []
    for r in rules:
        if r.kind in ('FINAL', 'USER-AGENT'):
            continue
        k = (r.kind, r.value.lower())
        if k in seen:
            p = seen[k]
            same = p.policy == r.policy
            extra = '' if same else ' (conflicting; ok if earlier is a deliberate sec-00..06 exception)'
            out.append(F(
                'warn', 'dup-exact' if same else 'dup-conflict',
                '%s,%s (%s) is dead: earlier %s already decides %s%s' % (
                    r.kind, r.value, r.policy, p.src, p.policy, extra),
                line=r.line, origin=r.origin, first=p.src))
        else:
            seen[k] = r
    return out


def _suffixes(h):
    a = h.split('.')
    return ['.'.join(a[j:]) for j in range(len(a))]


def check_shadow(rules):
    """A later rule is shadowed if an earlier rule covers every host it matches.

    Returns (pairs, redundant_same_policy_count). pairs only include different policies.
    """
    ex, sf, kw = {}, {}, []
    out, redundant = [], 0
    for r in rules:
        shadow = None
        if r.kind == 'DOMAIN':
            v = r.value.lower()
            c = [ex[v]] if v in ex else []
            c += [sf[s] for s in _suffixes(v) if s in sf]
            c += [k for k in kw if k.value in v][:1]
            if c:
                shadow = min(c, key=lambda x: x.order)
        elif r.kind == 'DOMAIN-SUFFIX':
            v = r.value.lower()
            c = [sf[s] for s in _suffixes(v) if s in sf]
            c += [k for k in kw if k.value in v][:1]
            if c:
                shadow = min(c, key=lambda x: x.order)
        elif r.kind == 'DOMAIN-KEYWORD':
            v = r.value.lower()
            c = [k for k in kw if k.value in v]
            if c:
                shadow = c[0]
        if shadow is not None and shadow is not r:
            if shadow.policy != r.policy:
                # exact same-key conflicts are already reported by check_dupes
                if not (r.kind == 'DOMAIN' and shadow.kind == 'DOMAIN' and shadow.value.lower() == r.value.lower()):
                    out.append(dict(rule=r, by=shadow))
            else:
                redundant += 1
        v = r.value.lower()
        if r.kind == 'DOMAIN':
            ex.setdefault(v, r)
        elif r.kind == 'DOMAIN-SUFFIX':
            sf.setdefault(v, r)
        elif r.kind == 'DOMAIN-KEYWORD':
            kw.append(r)
    return out, redundant


def shadow_findings(pairs):
    """Local REJECT shadowed by a broader local rule is fail; remote-involved cases are aggregated."""
    fl, remote = [], {}
    for p in pairs:
        r, b = p['rule'], p['by']
        msg = '%s,%s,%s [%s] is shadowed by %s,%s,%s [%s]' % (
            r.kind, r.value, r.policy, r.src, b.kind, b.value, b.policy, b.src)
        if r.origin == 'local' and b.origin == 'local':
            lvl = 'fail' if r.policy == 'REJECT' else 'warn'
            fl.append(F(lvl, 'shadow-local', msg, line=r.line,
                        rule='%s,%s' % (r.kind, r.value), by_line=b.line,
                        by='%s,%s' % (b.kind, b.value)))
        else:
            key = (r.origin, b.origin, r.policy, b.policy)
            remote.setdefault(key, []).append(msg)
    for (ro, bo, rp, bp), msgs in remote.items():
        lv = 'warn' if (rp == 'REJECT' or bp == 'REJECT') else 'info'
        fl.append(F(
            lv, 'shadow-remote',
            '%d entries from %s (%s) shadowed by %s (%s); e.g. %s' % (
                len(msgs), ro if ro != 'local' else 'local rules', rp,
                bo if bo != 'local' else 'local rules', bp, msgs[0]),
            count=len(msgs), examples=msgs[:5]))
    return fl
