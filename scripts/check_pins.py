"""Verify self-pinned remote sets and print harness --map arguments for them.

A config may reference this repository's own files through an immutable raw URL:
    https://raw.githubusercontent.com/BLh1raeth/RulePilot/<40-hex commit>/<path>
For every such URL in the config targets this checks that
  1. the commit exists locally and is contained in a tag (so it stays reachable after
     squash merges / branch deletion),
  2. `git show <commit>:<path>` is byte-identical to the working-tree file, so the
     reviewed source, the pinned artifact and what the harness evaluates are the same.

    python3 scripts/check_pins.py            # verify, exit 1 on any problem
    python3 scripts/check_pins.py --maps     # verify, then print "--map PREFIX=." args
"""
from pathlib import Path
import json, re, subprocess, sys

ROOT = Path(__file__).resolve().parent.parent
SELF = re.compile(r'https://raw\.githubusercontent\.com/BLh1raeth/RulePilot/([0-9a-f]{40})/([^,\s]+)')


def git(*a):
    return subprocess.run(['git', *a], cwd=ROOT, capture_output=True)


def pins():
    targets = json.loads((ROOT / 'src' / 'targets.json').read_text())['targets']
    found = {}
    for t in targets.values():
        out = ROOT / t['output']
        if t.get('kind', 'config') == 'config' and out.exists():
            for sha, path in SELF.findall(out.read_text(encoding='utf-8')):
                found.setdefault((sha, path), []).append(t['output'])
    return found


def main(argv=None):
    maps = '--maps' in (argv if argv is not None else sys.argv[1:])
    bad = 0
    prefixes = set()
    for (sha, path), users in sorted(pins().items()):
        blob = git('show', '%s:%s' % (sha, path))
        if blob.returncode:
            print('BAD  %s:%s not found locally (fetch tags/history?)' % (sha[:10], path), file=sys.stderr)
            bad += 1
            continue
        tags = git('tag', '--contains', sha).stdout.decode().split()
        cur = (ROOT / path).read_bytes() if (ROOT / path).exists() else None
        problems = []
        if not tags:
            problems.append('commit not contained in any tag')
        if cur != blob.stdout:
            problems.append('working tree %s differs from pinned commit (bump the pin by PR)' % path)
        print('%s %s:%s tags=%s used by %s%s' % ('BAD ' if problems else 'OK  ', sha[:10], path,
              ','.join(tags) or '-', ','.join(users), ('  ' + '; '.join(problems)) if problems else ''),
              file=sys.stderr)
        bad += bool(problems)
        prefixes.add('https://raw.githubusercontent.com/BLh1raeth/RulePilot/%s/' % sha)
    if maps and not bad:
        print(' '.join('--map %s=.' % p for p in sorted(prefixes)))
    return 1 if bad else 0


if __name__ == '__main__':
    raise SystemExit(main())
