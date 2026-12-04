"""Deterministic RulePilot build: src/ is the single source of truth.

    python3 scripts/build.py            # write every target listed in src/targets.json
    python3 scripts/build.py --check    # rebuild in memory, fail if any output differs
    python3 scripts/build.py --target preview --stdout

Each target concatenates its parts byte-for-byte. A part is either a path under
src/ or a generator reference "gen:<name>[:<arg>]" (see GENERATORS). No network,
no timestamps, no environment input: identical sources give identical bytes.
"""
from pathlib import Path
import argparse, hashlib, json, sys

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / 'src'
GENERATORS = {}


def generator(name):
    def deco(fn):
        GENERATORS[name] = fn
        return fn
    return deco


def load_targets():
    return json.loads((SRC / 'targets.json').read_text(encoding='utf-8'))['targets']


def render_part(part):
    if part.startswith('gen:'):
        name, _, arg = part[4:].partition(':')
        if name not in GENERATORS:
            raise SystemExit('unknown generator: %s' % name)
        return GENERATORS[name](arg)
    p = SRC / part
    data = p.read_bytes().decode('utf-8')
    if '\r' in data:
        raise SystemExit('CR characters are not allowed: %s' % part)
    return data


def module_ids(part):
    """Module ids a part contributes: 'rules/09-steam-cn.list' -> ['09'],
    'gen:exceptions:01+01a' -> ['01', '01a']."""
    if part.startswith('gen:exceptions:'):
        return part.split(':', 2)[2].split('+')
    if part.startswith('rules/'):
        return [part[6:].split('-', 1)[0]]
    return []


def check_order(target, constraints=None):
    """Every [before, after, reason] pair must hold where both modules are present."""
    if constraints is None:
        constraints = json.loads((SRC / 'targets.json').read_text(encoding='utf-8')).get('order_constraints', [])
    pos = {}
    for i, p in enumerate(target['parts']):
        for m in module_ids(p):
            pos[m] = i
    for a, b, why in constraints:
        if a in pos and b in pos and not pos[a] < pos[b]:
            raise SystemExit('order constraint violated in %s: module %s must precede %s (%s)'
                             % (target.get('output'), a, b, why))


def render(target):
    if target.get('kind', 'config') == 'config':
        check_order(target)
    out = ''.join(render_part(p) for p in target['parts'])
    lint(out, target)
    return out.encode('utf-8')


FORBIDDEN = ('ca-p12', 'ca-passphrase', '[Proxy]', '[Proxy Group]', 'password=', 'uuid=')


def lint(text, target):
    low = text.lower()
    for bad in FORBIDDEN:
        if bad.lower() in low:
            raise SystemExit('forbidden content %r in target %s' % (bad, target.get('output')))
    if target.get('kind', 'config') == 'config':
        for sec in ('[General]', '[Rule]', '[MITM]'):
            if sec not in text:
                raise SystemExit('missing section %s in %s' % (sec, target['output']))
        rules = [l for l in text.split('[Rule]', 1)[1].split('[URL Rewrite]', 1)[0].splitlines()
                 if l.strip() and not l.lstrip().startswith('#')]
        if not rules or not rules[-1].startswith('FINAL,'):
            raise SystemExit('FINAL must be the last rule in %s' % target['output'])


def sha256(b):
    return hashlib.sha256(b).hexdigest()


# Generators are registered by scripts/build_generators.py via @generator. Make the
# running module importable as `build` so the registry is shared when run as a script.
sys.modules.setdefault('build', sys.modules[__name__])
sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_generators  # noqa: E402,F401


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--target', action='append')
    ap.add_argument('--stdout', action='store_true')
    a = ap.parse_args(argv)
    targets = load_targets()
    names = a.target or list(targets)
    bad = 0
    for name in names:
        t = targets[name]
        data = render(t)
        out = ROOT / t['output']
        if a.stdout:
            sys.stdout.buffer.write(data)
            continue
        if a.check:
            cur = out.read_bytes() if out.exists() else b''
            ok = cur == data
            bad += not ok
            print('%-8s %s %s sha256=%s' % ('OK' if ok else 'DIFFERS', name, t['output'], sha256(data)))
        else:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(data)
            print('wrote %s %s sha256=%s' % (name, t['output'], sha256(data)))
    return 1 if bad else 0


if __name__ == '__main__':
    raise SystemExit(main())
