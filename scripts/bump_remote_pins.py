"""SHA-pin third-party remote rule sets and bump active pins.

Usage:
  python3 scripts/bump_remote_pins.py --check          # local sync + (optional) network
  python3 scripts/bump_remote_pins.py --check --offline  # json vs src files only
  python3 scripts/bump_remote_pins.py --bump             # update every bump:true pin that moved
  python3 scripts/bump_remote_pins.py --bump china-v2fly
  python3 scripts/bump_remote_pins.py --sync             # rewrite used_in files from json (no network)
  python3 scripts/bump_remote_pins.py --rewrite-conf IN OUT  # rewrite third-party URLs in a config to pinned SHAs

--check exit codes: 0 current, 1 error / local drift, 2 a bumpable pin has a newer tip.
--bump  exit codes: 0 nothing to do or updated with 0 unapproved policy changes,
                    1 error, 3 updated but unapproved policy changes remain (review the PR).
--check and --bump cannot be combined. --bump does not write json until the new tip
is fetched and hashed; it then rewrites used_in files, runs scripts/build.py, and
diffs preview against HEAD (or --against).

Does not commit, open a PR, or fill approved-changes.tsv.
"""
from __future__ import annotations

import argparse, hashlib, json, os, re, subprocess, sys, tempfile, urllib.error, urllib.request
from datetime import datetime, timezone
from pathlib import Path

# repo root is parent of scripts/

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from tools.harness.engine import parse_remote  # noqa: E402

PINS_PATH = ROOT / 'src' / 'remote-pins.json'
RAW_RE = re.compile(r'https://raw\.githubusercontent\.com/([^/]+/[^/]+)/([^/]+)/([^,\s]+)')
SHA_RE = re.compile(r'^[0-9a-f]{40}$')
USER_AGENT = 'RulePilot-bump-remote-pins'


def load_pins(path=PINS_PATH):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def save_pins(data, path=PINS_PATH):
    Path(path).write_text(json.dumps(data, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')


def pin_url(p, commit=None):
    return 'https://raw.githubusercontent.com/%s/%s/%s' % (p['repo'], commit or p['commit'], p['path'])


def url_pattern(p):
    return re.compile(
        r'https://raw\.githubusercontent\.com/'
        + re.escape(p['repo']) + r'/[^/]+/'
        + re.escape(p['path'])
    )


def apply_pin(p, root=ROOT):
    """Replace any URL for this repo/path with the pinned commit URL. Returns substitutions."""
    target, n_all = pin_url(p), 0
    pat = url_pattern(p)
    for rel in p['used_in']:
        path = root / rel
        text = path.read_text(encoding='utf-8')
        new, n = pat.subn(target, text)
        if n == 0:
            raise SystemExit('no URL for %s in %s' % (p['id'], rel))
        if new != text:
            path.write_text(new, encoding='utf-8')
        n_all += n
    return n_all


def local_errors(data, root=ROOT):
    """Return a list of local consistency problems (no network)."""
    errs = []
    seen = set()
    for p in data['pins']:
        if p['id'] in seen:
            errs.append('duplicate pin id %s' % p['id'])
        seen.add(p['id'])
        if not SHA_RE.match(p.get('commit') or ''):
            errs.append('%s: commit is not a 40-hex SHA' % p['id'])
        for rel in p.get('used_in') or []:
            path = root / rel
            if not path.is_file():
                errs.append('%s: missing %s' % (p['id'], rel))
                continue
            text = path.read_text(encoding='utf-8')
            if pin_url(p) not in text:
                errs.append('%s: %s does not contain the pinned URL' % (p['id'], rel))
    for f in sorted((root / 'src' / 'rules').glob('*.list')) if (root / 'src' / 'rules').is_dir() else []:
        for m in RAW_RE.finditer(f.read_text(encoding='utf-8')):
            repo, ref, path = m.group(1), m.group(2), m.group(3)
            if repo in {p['repo'] for p in data['pins']} and not SHA_RE.match(ref):
                errs.append('%s still references branch %s (%s)' % (f, ref, path))
    return errs


def _request(url, headers=None, timeout=30):
    h = {'User-Agent': USER_AGENT}
    token = os.environ.get('GITHUB_TOKEN') or os.environ.get('GH_TOKEN')
    if token and 'api.github.com' in url:
        h['Authorization'] = 'Bearer ' + token
        h['Accept'] = 'application/vnd.github+json'
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read()


def fetch_bytes(url):
    status, body = _request(url)
    if status != 200:
        raise RuntimeError('HTTP %s for %s' % (status, url))
    return body


def latest_commit(p):
    """Return (sha, iso8601 date) of the latest commit that touched the pin's path on its branch."""
    api = 'https://api.github.com/repos/%s/commits?path=%s&sha=%s&per_page=1' % (
        p['repo'], urllib.request.quote(p['path']), p.get('branch') or 'HEAD')
    status, body = _request(api)
    if status != 200:
        raise RuntimeError('GitHub API HTTP %s for %s' % (status, p['id']))
    rows = json.loads(body.decode())
    if not rows:
        raise RuntimeError('no commits for %s' % p['id'])
    sha = rows[0]['sha']
    date = rows[0]['commit']['committer']['date']
    return sha, date


def digest(body):
    return hashlib.sha256(body).hexdigest(), len(body)


def validate_remote_body(kind, body, max_bad_ratio=0.02):
    """Return a reason string when the fetched list is unusable, else None."""
    if not body or not body.strip():
        return 'empty body'
    try:
        text = body.decode('utf-8')
    except UnicodeDecodeError as e:
        return 'not utf-8 (%s)' % e
    ents, bad = parse_remote(text, kind)
    if not ents:
        return 'no usable %s entries' % kind
    if len(bad) > max_bad_ratio * (len(ents) + len(bad)):
        return '%d/%d unparseable lines' % (len(bad), len(ents) + len(bad))
    return None


def check_network(data, offline=False):
    """Return (errors, moved). moved is a list of (pin, new_sha, new_date, sha256, bytes)."""
    if offline:
        return [], []
    errs, moved = [], []
    for p in data['pins']:
        try:
            body = fetch_bytes(pin_url(p))
        except Exception as e:
            errs.append('%s: cannot fetch pinned URL: %s' % (p['id'], e))
            continue
        problem = validate_remote_body(p['kind'], body)
        if problem:
            errs.append('%s: pinned URL is unusable: %s' % (p['id'], problem))
            continue
        sha, n = digest(body)
        if p.get('sha256') and sha != p['sha256']:
            errs.append('%s: pinned URL sha256 %s != recorded %s' % (p['id'], sha, p['sha256']))
        if not p.get('bump'):
            continue
        try:
            tip, date = latest_commit(p)
            tip_body = fetch_bytes(pin_url(p, tip)) if tip != p['commit'] else body
        except Exception as e:
            errs.append('%s: cannot inspect branch tip: %s' % (p['id'], e))
            continue
        problem = validate_remote_body(p['kind'], tip_body)
        if problem:
            errs.append('%s: upstream tip %s is unusable (%s); pin not updated' % (
                p['id'], tip[:12], problem))
            continue
        tsha, tn = digest(tip_body)
        if tip != p['commit'] or tsha != p.get('sha256'):
            moved.append((p, tip, date, tsha, tn))
    return errs, moved


def run_build():
    r = subprocess.run([sys.executable, 'scripts/build.py'], cwd=ROOT)
    if r.returncode:
        raise SystemExit('build.py failed (exit %d)' % r.returncode)


def maps_args():
    r = subprocess.run([sys.executable, 'scripts/check_pins.py', '--maps'],
                       cwd=ROOT, capture_output=True, text=True)
    if r.returncode:
        sys.stderr.write(r.stderr)
        return []
    return r.stdout.split()


def materialize_against(against):
    """Return a filesystem path for the policy-diff baseline, or a (path, cleanup) pair."""
    if not against.startswith('git:'):
        return Path(against), None
    spec = against[4:] or 'HEAD:preview/RulePilot.conf'
    r = subprocess.run(['git', 'show', spec], cwd=ROOT, capture_output=True)
    if r.returncode:
        raise SystemExit('git show %s failed' % spec)
    fd, name = tempfile.mkstemp(prefix='rulepilot-against-', suffix='.conf')
    try:
        os.write(fd, r.stdout)
    finally:
        os.close(fd)
    return Path(name), (lambda: Path(name).unlink(missing_ok=True))


def run_diff(against, output='preview/RulePilot.conf'):
    old, cleanup = materialize_against(against)
    try:
        cmd = [sys.executable, '-m', 'tools.harness', 'diff', str(old), str(ROOT / output),
               '--approved', str(ROOT / 'baseline' / 'approved-changes.tsv'), *maps_args()]
        return subprocess.run(cmd, cwd=ROOT).returncode
    finally:
        if cleanup:
            cleanup()



def replacements_from_pins(data):
    return [(p['repo'], p['path'], pin_url(p)) for p in data['pins']]


def replacements_from_manifest(path):
    """Use the frozen baseline manifest so a PR that bumps src/remote-pins.json
    cannot silently re-evaluate the baseline against the new list."""
    man = json.loads(Path(path).read_text(encoding='utf-8'))
    out = []
    for r in man.get('remote_sets') or []:
        u = r.get('upstream') or {}
        repo, rel, pin = u.get('repo'), u.get('path'), u.get('pinned_raw_url')
        if repo and rel and pin:
            out.append((repo, rel, pin))
    if not out:
        raise SystemExit('%s has no upstream.pinned_raw_url entries' % path)
    return out


def rewrite_conf_text(text, replacements):
    """Replace moving-branch (non-SHA) URLs with the provided pin. Existing
    40-hex SHA references are left untouched."""
    for repo, rel, pinned in replacements:
        pat = re.compile(
            r'https://raw\.githubusercontent\.com/'
            + re.escape(repo) + r'/([^/]+)/'
            + re.escape(rel)
        )

        def sub(m, pinned=pinned):
            return m.group(0) if SHA_RE.match(m.group(1)) else pinned

        text = pat.sub(sub, text)
    return text


def cmd_rewrite_conf(src, dst, manifest=None):
    src_p, dst_p = Path(src), Path(dst)
    if not manifest:
        sibling = src_p.parent / 'manifest.json'
        if sibling.is_file():
            manifest = str(sibling)
    if manifest:
        reps = replacements_from_manifest(manifest)
        origin = manifest
    else:
        reps = replacements_from_pins(load_pins())
        origin = 'src/remote-pins.json'
    raw = src_p.read_text(encoding='utf-8')
    new = rewrite_conf_text(raw, reps)
    dst_p.write_text(new, encoding='utf-8')
    n = sum(1 for a, b in zip(raw.splitlines(), new.splitlines()) if a != b)
    print('rewrote %s -> %s using %s (%d line(s) changed)' % (src, dst, origin, n))
    return 0


def cmd_sync(data):
    for p in data['pins']:
        apply_pin(p)
        print('synced', p['id'], pin_url(p))
    return 0


def cmd_check(data, offline=False):
    errs = local_errors(data)
    if errs:
        for e in errs:
            print('BAD ', e, file=sys.stderr)
        return 1
    net_errs, moved = check_network(data, offline=offline)
    for e in net_errs:
        print('BAD ', e, file=sys.stderr)
    if net_errs:
        return 1
    for p, tip, date, sha, n in moved:
        print('MOVED', p['id'], p['commit'][:12], '->', tip[:12], date, 'sha256', sha[:16], 'bytes', n)
    if moved:
        print('%d bumpable pin(s) have a newer tip; run: python3 scripts/bump_remote_pins.py --bump' % len(moved))
        return 2
    print('OK   %d pins, %s' % (len(data['pins']), 'offline' if offline else 'in sync with upstream tips'))
    return 0


def cmd_bump(data, only=None, against='git:HEAD:preview/RulePilot.conf'):
    errs = local_errors(data)
    if errs:
        for e in errs:
            print('BAD ', e, file=sys.stderr)
        return 1
    net_errs, moved = check_network(data, offline=False)
    if net_errs:
        for e in net_errs:
            print('BAD ', e, file=sys.stderr)
        return 1
    if only:
        want = set(only)
        unknown = want - {p['id'] for p in data['pins']}
        if unknown:
            print('unknown pin id(s):', ', '.join(sorted(unknown)), file=sys.stderr)
            return 1
        moved = [m for m in moved if m[0]['id'] in want]
        not_bump = [i for i in want if not next(p for p in data['pins'] if p['id'] == i).get('bump')]
        if not_bump:
            print('refusing to bump archived/frozen pin(s):', ', '.join(not_bump), file=sys.stderr)
            return 1
    if not moved:
        print('already current; nothing to bump')
        return 0
    today = datetime.now(timezone.utc).strftime('%Y-%m-%d')
    for p, tip, date, sha, n in moved:
        print('bump', p['id'], p['commit'], '->', tip, date)
        p['commit'] = tip
        p['commit_date'] = date
        p['sha256'] = sha
        p['bytes'] = n
        p['pinned_at'] = today
        apply_pin(p)
    save_pins(data)
    run_build()
    print('--- policy diff vs', against)
    rc = run_diff(against)
    if rc:
        print('policy changes present; do not auto-approve. Review and open a PR (exit 3).')
        return 3
    print('policy diff clean (0 unapproved changes)')
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--bump', nargs='*', metavar='ID',
                    help='bump all moved bumpable pins, or only the given ids')
    ap.add_argument('--sync', action='store_true', help='rewrite used_in files from json (no network)')
    ap.add_argument('--rewrite-conf', nargs=2, metavar=('IN','OUT'),
                    help='rewrite moving-branch remote URLs in a config to pinned SHAs (no network)')
    ap.add_argument('--from-manifest', metavar='FILE',
                    help='with --rewrite-conf, use this baseline manifest (default: sibling manifest.json)')
    ap.add_argument('--offline', action='store_true', help='with --check, skip network')
    ap.add_argument('--against', default='git:HEAD:preview/RulePilot.conf',
                    help='policy-diff baseline: path, or git:REV:path (default git:HEAD:preview/RulePilot.conf)')
    args = ap.parse_args(argv)
    modes = sum([bool(args.check), args.bump is not None, bool(args.sync), args.rewrite_conf is not None])
    if modes != 1:
        ap.error('exactly one of --check, --bump, --sync, --rewrite-conf is required')
    if args.offline and not args.check:
        ap.error('--offline only applies to --check')
    if args.from_manifest and not args.rewrite_conf:
        ap.error('--from-manifest only applies to --rewrite-conf')
    data = load_pins()
    if args.sync:
        return cmd_sync(data)
    if args.rewrite_conf:
        return cmd_rewrite_conf(args.rewrite_conf[0], args.rewrite_conf[1], manifest=args.from_manifest)
    if args.check:
        return cmd_check(data, offline=args.offline)
    return cmd_bump(data, only=args.bump or None, against=args.against)


if __name__ == '__main__':
    raise SystemExit(main())
