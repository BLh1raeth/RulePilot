"""Generators referenced from src/targets.json as "gen:<name>:<arg>"."""
import json

from build import ROOT, SRC, generator
import ruleset_lib as RL

EXC_COLS = ('module', 'kind', 'value', 'policy', 'expect', 'level', 'purpose', 'rationale', 'evidence', 'added')
RULE_KINDS = {'DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD', 'IP-CIDR', 'IP-CIDR6'}
POLICIES = {'DIRECT', 'PROXY', 'REJECT'}


def unesc(s):
    out, i = [], 0
    while i < len(s):
        if s[i] == '\\' and i + 1 < len(s):
            out.append({'t': '\t', '\\': '\\'}.get(s[i + 1], '\\' + s[i + 1]))
            i += 2
        else:
            out.append(s[i])
            i += 1
    return ''.join(out)


def load_exceptions(path=None):
    """Rows of src/exceptions.tsv in file order, validated."""
    path = path or (SRC / 'exceptions.tsv')
    lines = path.read_text(encoding='utf-8').split('\n')
    if lines[-1] != '':
        raise SystemExit('exceptions.tsv must end with a newline')
    head = tuple(lines[0].split('\t'))
    if head != EXC_COLS:
        raise SystemExit('exceptions.tsv header must be: ' + '\t'.join(EXC_COLS))
    rows, seen = [], {}
    for n, ln in enumerate(lines[1:-1], 2):
        p = ln.split('\t')
        if len(p) != len(EXC_COLS):
            raise SystemExit('exceptions.tsv:%d: expected %d columns, got %d' % (n, len(EXC_COLS), len(p)))
        r = dict(zip(EXC_COLS, (unesc(x) for x in p)), line=n)
        k = r['kind']
        if k in RULE_KINDS:
            if r['policy'] not in POLICIES:
                raise SystemExit('exceptions.tsv:%d: bad policy %r' % (n, r['policy']))
            if r['expect'] and r['expect'] not in POLICIES:
                raise SystemExit('exceptions.tsv:%d: bad expect %r' % (n, r['expect']))
            if r['level'] not in ('fail', 'warn'):
                raise SystemExit('exceptions.tsv:%d: level must be fail or warn' % n)
            if not r['purpose'] or not r['evidence'] or not r['added']:
                raise SystemExit('exceptions.tsv:%d: purpose, evidence and added are required' % n)
            key = (k, r['value'].lower())
            if key in seen:
                raise SystemExit('exceptions.tsv:%d: duplicate of line %d' % (n, seen[key]))
            seen[key] = n
        elif k not in ('MODULE', 'NOTE', 'BLANK'):
            raise SystemExit('exceptions.tsv:%d: unknown kind %r' % (n, k))
        rows.append(r)
    return rows


@generator('exceptions')
def gen_exceptions(arg):
    """arg: one module id or several joined by '+', rendered in that order as one block
    followed by a blank line. Leading BLANK rows of the first module are dropped, so a
    sub-module (e.g. 01a) can be rendered on its own or appended to its parent."""
    allrows = load_exceptions()
    rows = []
    for module in arg.split('+'):
        mrows = [r for r in allrows if r['module'] == module]
        if not mrows:
            raise SystemExit('exceptions module %s has no rows' % module)
        rows += mrows
    while rows and rows[0]['kind'] == 'BLANK':
        rows.pop(0)
    out = []
    for r in rows:
        k = r['kind']
        if k in ('MODULE', 'NOTE'):
            out.append('# ' + r['value'])
        elif k == 'BLANK':
            out.append('')
        else:
            out.append('%s,%s,%s' % (k, r['value'], r['policy']))
    return '\n'.join(out) + '\n\n'


def exception_expectations():
    """(host, policy, level, note) derived from exceptions.tsv rule rows."""
    out = []
    for r in load_exceptions():
        if r['kind'] not in ('DOMAIN', 'DOMAIN-SUFFIX'):
            continue
        pol = r['expect'] or r['policy']
        note = 'exceptions.tsv:%d %s' % (r['line'], r['purpose'])
        out.append((r['value'].lower(), pol, r['level'], note))
        if r['kind'] == 'DOMAIN-SUFFIX':
            out.append(('rp-probe.' + r['value'].lower(), pol, r['level'], note + ' (suffix probe)'))
    return out


@generator('expectations')
def gen_expectations(_):
    """Hand-written src/expectations.tsv followed by rows generated from exceptions.tsv.
    A generated row that contradicts a hand-written policy is a build error; on a level
    disagreement the stricter level (fail) wins."""
    hand = (SRC / 'expectations.tsv').read_text(encoding='utf-8')
    if not hand.endswith('\n'):
        hand += '\n'
    have, lines = {}, hand.split('\n')
    for i, ln in enumerate(lines):
        if ln.strip() and not ln.startswith('#'):
            p = ln.split('\t')
            have[p[0].lower()] = (i, p[1].upper(), p[2].lower() if len(p) > 2 else 'fail')
    extra = ['# --- generated from src/exceptions.tsv by scripts/build.py; do not edit below ---']
    for host, pol, lvl, note in exception_expectations():
        if host in have:
            i, hpol, hlvl = have[host]
            if hpol != pol:
                raise SystemExit('expectation conflict for %s: src/expectations.tsv says %s, exceptions.tsv says %s'
                                 % (host, hpol, pol))
            if hlvl != lvl and 'fail' in (hlvl, lvl) and hlvl != 'fail':
                # stricter level wins: a handwritten warn cannot weaken an exception's fail
                cols = lines[i].split('\t')
                cols += [''] * (3 - len(cols))
                cols[2] = 'fail'
                lines[i] = '\t'.join(cols)
                have[host] = (i, hpol, 'fail')
            continue
        have[host] = (len(lines), pol, lvl)
        extra.append('\t'.join((host, pol, lvl, note)))
    return '\n'.join(lines) + '\n'.join(extra) + '\n'


@generator('ruleset')
def gen_ruleset(name):
    """rulesets/<name>.list from src/rulesets/<name>/{upstream.json, upstream.list, delta.tsv}.
    Offline: the extracted upstream input is committed; network access is only needed by
    scripts/update_ads_ruleset.py when re-pinning."""
    d = SRC / 'rulesets' / name
    meta = json.loads((d / 'upstream.json').read_text(encoding='utf-8'))
    blob, rules = RL.read_upstream_extract((d / 'upstream.list').read_text(encoding='utf-8'))
    if blob != meta['upstream']['blob']:
        raise SystemExit('src/rulesets/%s/upstream.list is for blob %s but upstream.json pins %s'
                         % (name, blob, meta['upstream']['blob']))
    body, stats = RL.apply_delta(rules, RL.load_delta(ROOT / meta['delta']))
    return RL.render(meta, body, stats).decode('utf-8')
