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


def render(target):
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


# Generators are registered by importing modules that use @generator.
try:
    import build_generators  # noqa: F401  (scripts/build_generators.py, optional)
except ImportError:
    pass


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
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    raise SystemExit(main())
