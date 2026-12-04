"""Freeze a released config as a regression baseline.

    python3 scripts/freeze_baseline.py v3.2.9 [--conf preview/RulePilot.conf]

Writes baseline/<name>/RulePilot.conf (byte copy) and baseline/<name>/manifest.json
with the file sha256 and, for every remote RULE-SET / DOMAIN-SET, the URL, HTTP
status, ETag, sha256, entry count and (for raw.githubusercontent.com URLs) the
upstream commit that last touched the file. Third-party list bodies are NOT
committed; the commit SHA makes them retrievable.
"""
from pathlib import Path
import argparse, hashlib, json, os, re, subprocess, sys, time, urllib.request

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from tools.harness.engine import parse_conf, parse_remote  # noqa: E402

RAW = re.compile(r'^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)$')


def gh_json(url):
    h = {'User-Agent': 'rulepilot-freeze', 'Accept': 'application/vnd.github+json'}
    tok = os.environ.get('GITHUB_TOKEN') or os.environ.get('GH_TOKEN')
    if tok:
        h['Authorization'] = 'Bearer ' + tok
    with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=30) as r:
        return json.load(r)


def upstream_commit(url):
    m = RAW.match(url)
    if not m:
        return None
    owner, repo, ref, path = m.groups()
    try:
        c = gh_json('https://api.github.com/repos/%s/%s/commits?sha=%s&path=%s&per_page=1' % (owner, repo, ref, path))
        info = gh_json('https://api.github.com/repos/%s/%s' % (owner, repo))
        return dict(repo='%s/%s' % (owner, repo), ref=ref, path=path,
                    commit=c[0]['sha'] if c else None,
                    commit_date=c[0]['commit']['committer']['date'] if c else None,
                    archived=info.get('archived'), license=(info.get('license') or {}).get('spdx_id'),
                    pinned_raw_url=('https://raw.githubusercontent.com/%s/%s/%s/%s' % (owner, repo, c[0]['sha'], path)) if c else None)
    except Exception as e:  # recorded, not fatal
        return dict(repo='%s/%s' % (owner, repo), ref=ref, path=path, error=str(e))


def fetch(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'rulepilot-freeze'})
    with urllib.request.urlopen(req, timeout=60) as r:
        raw = r.read()
        return r.status, r.headers.get('ETag'), r.headers.get('Last-Modified'), raw


def validate_remote(status, ents, bad, max_bad_ratio=0.02):
    """Return a reason string when a fetched remote set is unusable, else None."""
    if status != 200:
        return 'HTTP %s' % status
    if not ents:
        return 'no usable entries'
    if len(bad) > max_bad_ratio * (len(ents) + len(bad)):
        return '%d/%d unparseable lines' % (len(bad), len(ents) + len(bad))
    return None


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('name')
    ap.add_argument('--conf', default='preview/RulePilot.conf')
    a = ap.parse_args(argv)
    conf = ROOT / a.conf
    data = conf.read_bytes()
    out = ROOT / 'baseline' / a.name
    items, errs = parse_conf(data.decode('utf-8'))
    if errs:
        raise SystemExit('refusing to freeze: config syntax errors %r' % errs[:3])
    try:
        rev = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    except Exception:
        rev = None
    remotes = []
    for it in items:
        if it['kind'] not in ('RULE-SET', 'DOMAIN-SET'):
            continue
        url = it['value']
        # resolve the upstream revision first, then bind the fetched bytes to it
        upstream = upstream_commit(url)
        st, etag, lm, raw = fetch(url)
        ents, bad = parse_remote(raw.decode('utf-8', 'replace'), it['kind'])
        problem = validate_remote(st, ents, bad)
        if problem:
            raise SystemExit('refusing to freeze: %s -> %s' % (url, problem))
        if upstream and upstream.get('pinned_raw_url'):
            pst, _, _, praw = fetch(upstream['pinned_raw_url'])
            if pst != 200 or praw != raw:
                raise SystemExit('refusing to freeze: %s changed while freezing (pinned %s does not match '
                                 'the fetched bytes); retry' % (url, upstream['commit'][:10]))
            upstream['pinned_content_verified'] = True
        remotes.append(dict(line=it['line'], type=it['kind'], policy=it['policy'], url=url,
                            options=list(it['opts']), http_status=st, etag=etag, last_modified=lm,
                            sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw),
                            entries=len(ents), unparseable_lines=len(bad),
                            upstream=upstream))
    rules = [i for i in items if i['kind'] not in ('RULE-SET', 'DOMAIN-SET')]
    manifest = dict(
        name=a.name, source=a.conf, repo_commit=rev,
        frozen_at=time.strftime('%Y-%m-%dT%H:%M:%S%z'),
        file=dict(sha256=hashlib.sha256(data).hexdigest(), bytes=len(data),
                  lines=data.count(b'\n'), local_rules=len(rules), remote_refs=len(remotes)),
        remote_sets=remotes)
    # write only after every remote set validated
    out.mkdir(parents=True, exist_ok=True)
    (out / 'RulePilot.conf').write_bytes(data)
    (out / 'manifest.json').write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print(json.dumps(manifest['file']), len(remotes), 'remote sets')


if __name__ == '__main__':
    main()
