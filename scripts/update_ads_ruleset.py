"""Refresh the extracted upstream input of a reviewed ruleset (the only networked step).

    python3 scripts/update_ads_ruleset.py --check            # verify src/rulesets/ads/upstream.list
                                                              # against the pinned blob (exit 2 if
                                                              # the blob cannot be fetched)
    python3 scripts/update_ads_ruleset.py                    # re-extract from the pinned blob
    python3 scripts/update_ads_ruleset.py --upstream FILE --bump   # re-pin to FILE's blob SHA

After any change run `python3 scripts/build.py`, which generates rulesets/ads.list offline
from src/rulesets/ads/{upstream.json, upstream.list, delta.tsv}. The raw upstream file is
never committed; its blob SHA is verified before use. See docs/maintenance.md, section 4a.
"""
from pathlib import Path
import argparse, json, os, sys, urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ruleset_lib as RL  # noqa: E402
from ruleset_lib import blob_sha, extract, apply_delta, load_delta, DELTA_COLS  # noqa: E402,F401  (tests)

ROOT = Path(__file__).resolve().parent.parent


def fetch_blob(repo, sha):
    req = urllib.request.Request('https://api.github.com/repos/%s/git/blobs/%s' % (repo, sha),
                                 headers={'Accept': 'application/vnd.github.raw', 'User-Agent': 'rulepilot'})
    tok = os.environ.get('GITHUB_TOKEN') or os.environ.get('GH_TOKEN')
    if tok:
        req.add_header('Authorization', 'Bearer ' + tok)
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--meta', default=str(ROOT / 'src/rulesets/ads/upstream.json'))
    ap.add_argument('--upstream', help='local copy of the upstream file')
    ap.add_argument('--check', action='store_true', help='verify only; never writes')
    ap.add_argument('--bump', action='store_true', help='re-pin upstream.json to the given --upstream file')
    a = ap.parse_args(argv)
    if a.check and a.bump:
        ap.error('--check and --bump are mutually exclusive')
    if a.bump and not a.upstream:
        ap.error('--bump needs --upstream FILE')
    mp = Path(a.meta)
    meta = json.loads(mp.read_text(encoding='utf-8'))
    up = meta['upstream']
    extract_path = mp.parent / 'upstream.list'
    try:
        data = Path(a.upstream).read_bytes() if a.upstream else fetch_blob(up['repo'], up['blob'])
    except Exception as e:  # upstream unavailable: exit 2 so CI can warn instead of fail
        print('upstream blob unavailable: %s' % e, file=sys.stderr)
        return 2
    sha = blob_sha(data)
    text = data.decode('utf-8')
    if a.bump:
        new_meta = json.loads(json.dumps(meta))
        new_meta['upstream']['blob'] = sha
        new_meta['upstream']['build_time'] = RL.build_time(text) or up['build_time']
    elif sha != up['blob']:
        raise SystemExit('upstream blob %s does not match pin %s' % (sha, up['blob']))
    else:
        new_meta = meta
    rules = extract(text, new_meta['policy'])
    apply_delta(rules, load_delta(ROOT / new_meta['delta']))  # validate before any write
    out = RL.render_upstream_extract(new_meta, rules)
    if a.check:
        same = extract_path.exists() and extract_path.read_bytes() == out
        print('%s %s (blob %s, %d rules)' % ('OK' if same else 'DIFFERS', extract_path.relative_to(ROOT),
                                            sha[:10], len(rules)))
        return 0 if same else 1
    extract_path.write_bytes(out)
    if a.bump:
        mp.write_text(json.dumps(new_meta, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
        print('re-pinned to blob', sha)
    print('wrote %s (%d rules); now run python3 scripts/build.py' % (extract_path.relative_to(ROOT), len(rules)))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
