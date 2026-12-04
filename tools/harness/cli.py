"""CLI: python3 -m tools.harness check path/to/RulePilot.conf"""
import argparse
import json
import os
import sys
import time
from collections import Counter

from .engine import Rule, Engine, parse_conf, parse_remote
from . import remote as R, checks as C, corpus as K, replay as RP

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CACHE = os.path.join(HERE, 'cache')
DEFAULT_EXPECT = os.path.join(HERE, 'expectations.tsv')
UNSUPPORTED = ('USER-AGENT', 'URL-REGEX', 'PROCESS-NAME', 'DST-PORT', 'SRC-IP-CIDR', 'IP-ASN')


def map_url(url, url_map):
    """Map a remote URL to a local file. Mapping directories are resolved against the
    invocation directory (not the config's directory), so both sides of a diff agree."""
    for prefix, local in url_map or ():
        if url.startswith(prefix):
            return os.path.join(os.path.abspath(local), url[len(prefix):])
    return url


def build(conf_path, cache, offline, max_age, findings, remote_info, url_map=None, memo=None,
          unsupported=None):
    """memo: optional dict shared across calls so every URL is fetched once per run
    (a diff then compares both configs against identical remote snapshots).
    unsupported: optional list that receives rules the engine cannot evaluate
    (USER-AGENT, URL-REGEX, ...) with their position, so callers can treat decisions
    after them as uncertain."""
    with open(conf_path, encoding='utf-8') as fh:
        text = fh.read()
    items, errs = parse_conf(text)
    for ln, m in errs:
        findings.append(C.F('fail', 'syntax', m, line=ln))
    findings += C.check_cidr(items)
    conf_dir = os.path.dirname(os.path.abspath(conf_path))
    rules, order = [], 0
    for it in items:
        k = it['kind']
        if k in ('RULE-SET', 'DOMAIN-SET'):
            url = it['value']
            src = map_url(url, url_map)
            local = R._local_path(src, conf_dir)
            if local is not None:  # key local files by resolved path, not the relative text
                src = os.path.abspath(local)
            if memo is not None and src in memo:
                res = memo[src]
            else:
                res = R.fetch(src, cache, offline, max_age, conf_dir=conf_dir)
                if memo is not None:
                    memo[src] = res
            ents, bad = parse_remote(res['body'], k) if res['body'] else ([], [])
            kinds = Counter(e[0] for e in ents)
            info = dict(
                url=url, type=k, policy=it['policy'], line=it['line'], status=res['status'],
                bytes=res.get('bytes'), entries=len(ents), kinds=dict(kinds),
                bad_lines=len(bad), bad_examples=bad[:3], from_cache=res.get('from_cache'),
                fetched_at=res.get('fetched_at'), last_modified=res.get('last_modified'),
                error=res.get('error'))
            remote_info.append(info)
            if res['status'] != 200 or not res['body']:
                findings.append(C.F('fail', 'remote-unavailable',
                                    '%s -> %s %s' % (url, res['status'], res.get('error') or ''),
                                    line=it['line']))
            elif not ents:
                findings.append(C.F('fail', 'remote-empty', 'no usable entries: ' + url, line=it['line']))
            else:
                if res.get('error'):
                    findings.append(C.F('warn', 'remote-stale-cache',
                                        '%s (%s)' % (url, res['error']), line=it['line']))
                if bad and len(bad) > 0.02 * (len(ents) + len(bad)):
                    findings.append(C.F('fail', 'remote-format',
                                        '%s declared %s but %d/%d lines unparseable, e.g. %r' % (
                                            url, k, len(bad), len(ents) + len(bad), bad[0]),
                                        line=it['line']))
                elif bad:
                    findings.append(C.F('warn', 'remote-format',
                                        '%s: %d unparseable lines, e.g. %r' % (url, len(bad), bad[0]),
                                        line=it['line']))
                if k == 'DOMAIN-SET' and kinds.get('DOMAIN-SUFFIX', 0) + kinds.get('DOMAIN', 0) < len(ents):
                    findings.append(C.F('warn', 'remote-type',
                                        'DOMAIN-SET contains non-domain entries: ' + url, line=it['line']))
                ua = kinds.get('USER-AGENT', 0) + kinds.get('URL-REGEX', 0)
                if ua:
                    findings.append(C.F('info', 'remote-unsupported',
                                        '%d USER-AGENT/URL-REGEX entries ignored in %s' % (ua, url),
                                        line=it['line']))
                ad = R.age_days(res.get('last_modified'))
                if ad is not None and ad > 180:
                    findings.append(C.F('warn', 'remote-old',
                                        '%s Last-Modified %.0f days ago' % (url, ad), line=it['line']))
            short = url.rsplit('/', 1)[-1]
            for kind, val, rl in ents:
                if kind in UNSUPPORTED:
                    if unsupported is not None:
                        unsupported.append(Rule(order, kind, val, it['policy'], '%s#L%d' % (short, rl), rl, url))
                        order += 1
                    continue
                rules.append(Rule(order, kind, val, it['policy'], '%s#L%d' % (short, rl), rl, url))
                order += 1
        elif k in UNSUPPORTED:
            findings.append(C.F('info', 'unsupported', '%s not simulated' % k, line=it['line']))
            if unsupported is not None:
                unsupported.append(Rule(order, k, it['value'], it['policy'], 'L%d' % it['line'], it['line']))
                order += 1
        else:
            rules.append(Rule(order, k, it['value'], it['policy'], 'L%d' % it['line'],
                              it['line'], 'local', it['opts']))
            order += 1
    return items, rules


def load_expect(path):
    out = []
    with open(path, encoding='utf-8') as fh:
        lines = list(fh)
    for i, ln in enumerate(lines, 1):
        if not ln.strip() or ln.startswith('#'):
            continue
        p = ln.rstrip('\n').split('\t')
        if len(p) < 3:
            continue
        out.append(dict(host=p[0], expect=p[1].upper(), level=p[2].lower(),
                        note=p[3] if len(p) > 3 else '', line=i))
    return out


def run_expect(engine, exps):
    res = []
    for e in exps:
        m = engine.match(e['host'])
        got, r = m['policy'], m['rule']
        ok = got == e['expect']
        lvl = 'pass' if ok else ('fail' if e['level'] == 'fail' else 'warn')
        rule_s = None
        if r:
            rule_s = '%s%s [%s]' % (r.kind, ',' + r.value if r.value else '', r.src)
        res.append(dict(host=e['host'], expect=e['expect'], got=got, status=lvl,
                        pending_geoip=m['pending'], rule=rule_s, level=e['level'], note=e['note']))
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(prog='python3 -m tools.harness')
    sub = ap.add_subparsers(dest='cmd', required=True)
    c = sub.add_parser('check', help='static checks + expectation regressions')
    c.add_argument('conf')
    c.add_argument('--expect', default=DEFAULT_EXPECT)
    c.add_argument('--cache', default=DEFAULT_CACHE)
    c.add_argument('--offline', action='store_true', help='use cached remote lists only')
    c.add_argument('--max-age', type=int, default=0, help='reuse cache younger than N seconds')
    c.add_argument('--json', metavar='FILE', help="write JSON report ('-' = stdout, suppresses text)")
    c.add_argument('--max-examples', type=int, default=8)
    q = sub.add_parser('match', help='explain the first-match policy for one host')
    q.add_argument('conf')
    q.add_argument('host')
    q.add_argument('--ip')
    q.add_argument('--country')
    q.add_argument('--cache', default=DEFAULT_CACHE)
    q.add_argument('--offline', action='store_true')
    q.add_argument('--max-age', type=int, default=0)
    d = sub.add_parser('diff', help='policy diff between two configs over the expanded corpus')
    d.add_argument('old')
    d.add_argument('new')
    d.add_argument('--approved', help='TSV of approved changes (host_or_.suffix, old, new, reason)')
    d.add_argument('--expect', default=DEFAULT_EXPECT)
    d.add_argument('--json', metavar='FILE')
    rp = sub.add_parser('replay', help='replay a local Shadowrocket log export against a config')
    rp.add_argument('conf')
    rp.add_argument('log', help='.db/.sqlite (table logging) or TSV/CSV with host[,ip][,observed][,count]')
    rp.add_argument('--json', metavar='FILE')
    rp.add_argument('--top', type=int, default=30)
    rp.add_argument('--segment-time', choices=('day', 'hour', 'none'), default='day',
                    help='time bucket (UTC) for per-segment statistics')
    for p in (c, q, d, rp):
        if p in (d, rp):
            p.add_argument('--cache', default=DEFAULT_CACHE)
            p.add_argument('--offline', action='store_true')
            p.add_argument('--max-age', type=int, default=0)
        p.add_argument('--map', action='append', default=[], metavar='URL_PREFIX=DIR',
                       help='resolve remote URLs with this prefix from a local directory')
    a = ap.parse_args(argv)
    url_map = [tuple(m.split('=', 1)) for m in a.map]
    if a.cmd == 'diff':
        return cmd_diff(a, url_map)
    if a.cmd == 'replay':
        return cmd_replay(a, url_map)
    t0 = time.time()
    findings, rinfo = [], []
    items, rules = build(a.conf, a.cache, a.offline, a.max_age, findings, rinfo, url_map)
    eng = Engine(rules)
    if a.cmd == 'match':
        m = eng.match(a.host, getattr(a, 'ip', None), getattr(a, 'country', None))
        r = m['rule']
        print(a.host, '->', m['policy'], '| rule:',
              r and '%s,%s,%s [%s]' % (r.kind, r.value, r.policy, r.src),
              '| geoip/ip rule pending' if m['pending'] else '')
        return 0
    findings += C.check_dupes(rules)
    pairs, redundant = C.check_shadow(rules)
    findings += C.shadow_findings(pairs)
    exps = run_expect(eng, load_expect(a.expect)) if os.path.exists(a.expect) else []
    for e in exps:
        if e['status'] != 'pass':
            findings.append(C.F(
                e['status'], 'expect-' + e['expect'].lower(),
                '%s expected %s got %s via %s%s%s' % (
                    e['host'], e['expect'], e['got'], e['rule'],
                    ' (GEOIP/IP pending)' if e['pending_geoip'] else '',
                    ' ' + e['note'] if e['note'] else ''),
                host=e['host']))
    elapsed = time.time() - t0
    cnt = Counter(f['level'] for f in findings)
    rep = dict(
        conf=os.path.abspath(a.conf),
        generated=time.strftime('%Y-%m-%d %H:%M:%S %z'),
        elapsed_s=round(elapsed, 2),
        rules_total=len(rules),
        rules_local=sum(1 for r in rules if r.origin == 'local'),
        remote=rinfo,
        redundant_same_policy_shadows=redundant,
        counts=dict(fail=cnt['fail'], warn=cnt['warn'], info=cnt['info']),
        expectations=dict(
            total=len(exps),
            passed=sum(e['status'] == 'pass' for e in exps),
            failed=sum(e['status'] == 'fail' for e in exps),
            warned=sum(e['status'] == 'warn' for e in exps),
            results=exps),
        findings=findings)
    if a.json:
        s = json.dumps(rep, indent=1, ensure_ascii=False, default=str)
        if a.json == '-':
            print(s)
        else:
            with open(a.json, 'w', encoding='utf-8') as fh:
                fh.write(s)
    if a.json != '-':
        text_report(rep, a.max_examples)
    return 1 if cnt['fail'] else 0


def _load(path, a, url_map, memo=None):
    findings, rinfo, unsup = [], [], []
    _, rules = build(path, a.cache, a.offline, a.max_age, findings, rinfo, url_map, memo, unsup)
    # any fail-level syntax or remote finding (unavailable, empty, malformed beyond the
    # threshold) makes the input incomplete: refuse to certify a diff or replay on it
    bad = [f for f in findings if f['level'] == 'fail' and (f['code'] == 'syntax' or f['code'].startswith('remote-'))]
    if bad:
        raise SystemExit('cannot evaluate %s: %s' % (path, '; '.join(f['msg'] for f in bad)))
    return rules, rinfo, unsup


def cmd_diff(a, url_map):
    memo = {}  # one snapshot of every remote set for both sides
    old, oi, ou = _load(a.old, a, url_map, memo)
    new, ni, nu = _load(a.new, a, url_map, memo)
    exp = [e['host'] for e in load_expect(a.expect)] if os.path.exists(a.expect) else []
    hosts = K.corpus_from([old, new], exp)
    appr = K.load_approved(a.approved)
    ch = K.policy_diff(old, new, hosts, appr) + K.unsupported_diff(old, ou, new, nu, appr) \
        + K.precedence_diff(old, new, appr)
    un = [c for c in ch if not c['approved']]
    rep = dict(old=a.old, new=a.new, corpus=len(hosts), rules_old=len(old), rules_new=len(new),
               changes=len(ch), approved=len(ch) - len(un), unapproved=len(un), details=ch)
    if a.json:
        with (sys.stdout if a.json == '-' else open(a.json, 'w', encoding='utf-8')) as fh:
            fh.write(json.dumps(rep, indent=1, ensure_ascii=False) + '\n')
    if a.json != '-':
        print('policy diff %s -> %s' % (a.old, a.new))
        print('flattened rules: %d -> %d, corpus %d probes' % (len(old), len(new), len(hosts)))
        print('changes: %d (approved %d, UNAPPROVED %d)' % (len(ch), len(ch) - len(un), len(un)))
        for c in ch[:200]:
            print('  %s %-40s %s -> %s   [%s => %s]%s' % (
                'ok ' if c['approved'] else '!! ', c['host'], c['old'], c['new'],
                c['old_rule'], c['new_rule'], '  ' + c['reason'] if c['reason'] else ''))
    return 1 if un else 0


def cmd_replay(a, url_map):
    rules, _, unsup = _load(a.conf, a, url_map)
    info = {}
    out, stats = RP.replay(Engine(rules, unsup), RP.read_log(a.log, info), a.segment_time)
    stats.update(info)
    stats['unsupported_rules'] = len(unsup)
    rep = dict(conf=a.conf, stats=stats, rows=out)
    if a.json:
        with (sys.stdout if a.json == '-' else open(a.json, 'w', encoding='utf-8')) as fh:
            fh.write(json.dumps(rep, indent=1, ensure_ascii=False) + '\n')
    if a.json != '-':
        print('replay %s: %s' % (a.conf, ', '.join('%s=%d' % kv for kv in sorted(stats.items()) if kv[0] != 'segments')))
        if unsup:
            print('  note: %d unsupported rules (USER-AGENT/URL-REGEX/...) are not simulated; a differing'
                  ' observation that one of them could explain is counted as indeterminate' % len(unsup))
        for seg, c in stats.get('segments', {}).items():
            print('  segment %-28s %s' % (seg, ', '.join('%s=%d' % kv for kv in sorted(c.items()))))
        mm = [r for r in out if r['status'] == 'mismatch']
        for r in mm[:a.top]:
            print('  %-40s observed %-6s predicted %-6s x%d via %s [%s|%s]' % (
                r['host'], r['observed'], r['predicted'], r['count'], r['rule'], r['node'] or '-', r['period'] or '-'))
    return 0


def text_report(rep, mx):
    print('RulePilot harness report  %s  (%.1fs)' % (rep['conf'], rep['elapsed_s']))
    print('flattened rules: %d (local %d, from remote %d)' % (
        rep['rules_total'], rep['rules_local'], rep['rules_total'] - rep['rules_local']))
    print('\nREMOTE SETS')
    if not rep['remote']:
        print('  (none)')
    for r in rep['remote']:
        short = r['url']
        for prefix in ('master/rule/', 'main/'):
            if prefix in short:
                short = short.split(prefix, 1)[-1]
        print('  L%-6d %-10s %-6s HTTP %s  %7d entries  %s%s' % (
            r['line'], r['type'], r['policy'], r['status'], r['entries'], short,
            '  [cache]' if r['from_cache'] else ''))
    e = rep['expectations']
    print('\nEXPECTATIONS: %d total, %d pass, %d FAIL, %d warn' % (
        e['total'], e['passed'], e['failed'], e['warned']))
    print('same-policy redundant shadows (info only): %d' % rep['redundant_same_policy_shadows'])
    by = {}
    for f in rep['findings']:
        by.setdefault((f['level'], f['code']), []).append(f)
    rank = {'fail': 0, 'warn': 1, 'info': 2}
    for (lv, code), fs in sorted(by.items(), key=lambda x: (rank[x[0][0]], x[0][1])):
        total = sum(f.get('count', 1) for f in fs)
        print('\n[%s] %s  (%d)' % (lv.upper(), code, total))
        for f in fs[:mx]:
            print('   %s%s' % ('L%d: ' % f['line'] if f.get('line') else '', f['msg']))
        if len(fs) > mx:
            print('   ... %d more' % (len(fs) - mx))
    c = rep['counts']
    print('\nSUMMARY: %d fail, %d warn, %d info -> %s' % (
        c['fail'], c['warn'], c['info'], 'FAIL' if c['fail'] else 'OK'))
