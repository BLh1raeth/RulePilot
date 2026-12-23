"""V3.3 tooling tests: deterministic build, policy diff, log replay, invariants. Offline."""
import io, json, sqlite3, subprocess, sys, tempfile, unittest
from contextlib import redirect_stdout
from pathlib import Path

from tools.harness import cli, corpus as K, replay as RP
from tools.harness.engine import Rule, Engine, parse_conf

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / 'tests' / 'fixtures' / 'harness'
sys.path.insert(0, str(ROOT / 'scripts'))
import build  # noqa: E402


def rules_of(path):
    items, errs = parse_conf(Path(path).read_text())
    assert not errs, errs
    return [Rule(i, it['kind'], it['value'], it['policy'], 'L%d' % it['line'], it['line'])
            for i, it in enumerate(items)]


def general(text):
    sec, out = None, {}
    for ln in text.splitlines():
        s = ln.strip()
        if s.startswith('[') and s.endswith(']'):
            sec = s
            continue
        if sec in ('[General]', '[MITM]') and '=' in s and not s.startswith('#'):
            k, v = s.split('=', 1)
            out[(sec, k.strip())] = v.strip()
    return out


class BuildTests(unittest.TestCase):
    def test_check_passes_and_is_deterministic(self):
        t = build.load_targets()
        for name, tgt in t.items():
            a, b = build.render(tgt), build.render(tgt)
            self.assertEqual(a, b)
            self.assertEqual(a, (ROOT / tgt['output']).read_bytes(), name)

    def test_preview_byte_matches_frozen_baseline_when_unchanged(self):
        man = json.loads((ROOT / 'baseline' / 'v3.2.9' / 'manifest.json').read_text())
        data = (ROOT / 'baseline' / 'v3.2.9' / 'RulePilot.conf').read_bytes()
        self.assertEqual(build.sha256(data), man['file']['sha256'])

    def test_lint_rejects_secrets_and_missing_final(self):
        with self.assertRaises(SystemExit):
            build.lint('[General]\n[Rule]\nFINAL,PROXY\n[MITM]\nca-p12 = x\n', {'output': 'x'})
        with self.assertRaises(SystemExit):
            build.lint('[General]\n[Rule]\nDOMAIN,a.com,DIRECT\n[MITM]\n', {'output': 'x'})
        build.lint('[General]\n[Rule]\nDOMAIN,a.com,DIRECT\nFINAL,PROXY\n[URL Rewrite]\n[MITM]\n', {'output': 'x'})

    def test_dns_ipv6_mitm_invariant(self):
        base = general((ROOT / 'baseline' / 'v3.2.9' / 'RulePilot.conf').read_text())
        keys = {k for k in base if k[0] == '[MITM]' or any(
            w in k[1] for w in ('dns', 'ipv6', 'hijack', 'fake-ip', 'skip-proxy', 'bypass', 'tun'))}
        self.assertTrue(keys)
        for name, tgt in build.load_targets().items():
            if tgt.get('kind', 'config') != 'config':
                continue
            cur = general(build.render(tgt).decode())
            for k in keys:
                if k == ('[General]', 'skip-proxy'):
                    # V3.2.12 plan B (owner approved): only reviewed change is
                    # dropping the *.ls.apple.com wildcard so the gspe1-ssl
                    # region probe can be routed by [Rule]; all else identical.
                    expect = base[k].replace(', *.ls.apple.com', '')
                    self.assertEqual(cur.get(k), expect, '%s %s' % (name, k))
                else:
                    self.assertEqual(cur.get(k), base[k], '%s %s' % (name, k))


class DiffTests(unittest.TestCase):
    def test_reorder_is_policy_neutral_except_approved(self):
        old, new = rules_of(FIX / 'diff-old.conf'), rules_of(FIX / 'diff-new.conf')
        hosts = K.corpus_from([old, new])
        ch = K.policy_diff(old, new, hosts, K.load_approved(FIX / 'diff-approved.tsv'))
        self.assertEqual([(c['host'], c['old'], c['new'], c['approved']) for c in ch],
                         [('cdn.example.com', 'PROXY', 'DIRECT', True)])

    def test_shadowing_and_ip_change_detected(self):
        old, new = rules_of(FIX / 'diff-old.conf'), rules_of(FIX / 'diff-shadow.conf')
        hosts = K.corpus_from([old, new])
        ch = {c['host']: c for c in K.policy_diff(old, new, hosts)}
        self.assertEqual(ch['ads.example.com']['new'], 'PROXY')
        self.assertIn('@192.0.2.0', ch)
        self.assertFalse(any(c['approved'] for c in ch.values()))

    def test_cli_diff_exit_codes(self):
        f = io.StringIO()
        with redirect_stdout(f):
            self.assertEqual(cli.main(['diff', str(FIX / 'diff-old.conf'), str(FIX / 'diff-new.conf'),
                                       '--approved', str(FIX / 'diff-approved.tsv'), '--expect', '/nonexistent']), 0)
            self.assertEqual(cli.main(['diff', str(FIX / 'diff-old.conf'), str(FIX / 'diff-shadow.conf'),
                                       '--expect', '/nonexistent']), 1)

    def test_suffix_approval_pattern(self):
        a = K.load_approved(FIX / 'diff-approved.tsv') + [dict(pattern='.example.org', old='*', new='REJECT', reason='')]
        self.assertTrue(K.approved('x.example.org', 'PROXY', 'REJECT', a))
        self.assertTrue(K.approved('example.org', 'DIRECT', 'REJECT', a))
        self.assertFalse(K.approved('badexample.org', 'PROXY', 'REJECT', a))


class ReplayTests(unittest.TestCase):
    def eng(self):
        return Engine(rules_of(FIX / 'diff-old.conf'))

    def test_tsv_replay(self):
        out, stats = RP.replay(self.eng(), RP.read_log(FIX / 'replay-sample.tsv'))
        by = {r['host']: r for r in out}
        self.assertEqual(by['ads.example.com']['status'], 'match')
        self.assertEqual(by['www.example.cn']['status'], 'mismatch')
        self.assertEqual(by['x.example.cn']['status'], 'match')  # URL reduced to host
        self.assertEqual(by['ip-only.invalid']['predicted'], 'DIRECT')
        self.assertEqual(by['unknown.example']['status'], 'no-observation')
        self.assertEqual(stats, {'match': 10, 'mismatch': 2, 'no-observation': 1})

    def test_sqlite_replay_excludes_global_mode(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'synthetic.db'
            con = sqlite3.connect(p)
            con.execute('CREATE TABLE logging(url,ua,result,type,created)')
            con.executemany('INSERT INTO logging VALUES(?,?,?,?,?)', [
                ('https://www.example.cn/a?token=x', 'ua', 'DOMAIN-SUFFIX,example.cn,DIRECT', 'DIRECT', '1'),
                ('www.example.cn:443', 'ua', 'DOMAIN-SUFFIX,example.cn,DIRECT', 'DIRECT', '2'),
                ('ads.example.com:443', 'ua', 'ROUTING,PROXY # secret-label', 'PROXY', '3'),
            ])
            con.commit()
            con.close()
            out, stats = RP.replay(self.eng(), RP.read_log(p))
        self.assertEqual(stats['match'], 2)
        self.assertEqual(stats['excluded-global'], 1)
        self.assertNotIn('token', json.dumps(out))
        self.assertNotIn('secret-label', json.dumps([out, stats]))


if __name__ == '__main__':
    unittest.main()


class ReviewFixTests(unittest.TestCase):
    """Regression tests for the Codex review findings on PR #1."""

    def test_two_address_networks_probe_both(self):
        rules = rules_of_text('[Rule]\nIP-CIDR,192.0.2.0/32,DIRECT,no-resolve\nIP-CIDR,192.0.2.0/31,DIRECT,no-resolve\nFINAL,PROXY\n')
        new = rules_of_text('[Rule]\nIP-CIDR,192.0.2.0/32,DIRECT,no-resolve\nFINAL,PROXY\n')
        hosts = K.corpus_from([rules, new])
        self.assertIn('@192.0.2.1', hosts)
        self.assertEqual([c['host'] for c in K.policy_diff(rules, new, hosts)], ['@192.0.2.1'])

    def test_replay_pending_geoip_is_indeterminate(self):
        eng = Engine(rules_of_text('[Rule]\nDOMAIN-SUFFIX,example.com,PROXY\nGEOIP,CN,DIRECT\nFINAL,PROXY\n'))
        rows = [dict(host='domestic.example', ip=None, observed='DIRECT', count=1, mode='rule'),
                dict(host='www.example.com', ip=None, observed='PROXY', count=1, mode='rule')]
        _, stats = RP.replay(eng, rows)
        self.assertEqual(stats, {'indeterminate': 1, 'match': 1})

    def test_sqlite_path_with_uri_delimiters(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'synthetic#1?.db'
            con = sqlite3.connect(str(p))
            con.execute('CREATE TABLE logging(url,ua,result,type,created)')
            con.execute("INSERT INTO logging VALUES('a.example.com','ua','FINAL,PROXY','PROXY','1')")
            con.commit()
            con.close()
            rows = list(RP.read_sqlite(p))
            self.assertEqual(rows[0]['host'], 'a.example.com')
            self.assertEqual(sorted(x.name for x in Path(d).iterdir()), ['synthetic#1?.db'])

    def test_map_url_is_relative_to_invocation_dir(self):
        got = cli.map_url('https://x.test/rules/a.list', [('https://x.test/', '.')])
        self.assertEqual(got, str(Path('.').resolve() / 'rules' / 'a.list'))

    def test_diff_fetches_each_remote_once(self):
        from unittest import mock
        calls = []

        def fake(url, *a, **k):
            calls.append(url)
            body = 'DOMAIN-SUFFIX,v%d.example\n' % len(calls)  # changes on every fetch
            return dict(url=url, status=200, body=body, error=None, from_cache=False, bytes=len(body))
        with tempfile.TemporaryDirectory() as d:
            c = Path(d) / 'a.conf'
            c.write_text('[Rule]\nRULE-SET,https://x.test/list.list,REJECT\nFINAL,PROXY\n')
            f = io.StringIO()
            with mock.patch('tools.harness.remote.fetch', side_effect=fake), redirect_stdout(f):
                rc = cli.main(['diff', str(c), str(c), '--expect', '/nonexistent', '--cache', d])
        self.assertEqual(rc, 0)
        self.assertEqual(calls, ['https://x.test/list.list'])

    def test_freeze_rejects_unusable_remote(self):
        sys.path.insert(0, str(ROOT / 'scripts'))
        import freeze_baseline as FB
        self.assertEqual(FB.validate_remote(200, [], []), 'no usable entries')
        self.assertIn('unparseable', FB.validate_remote(200, [1], ['x', 'y']))
        self.assertEqual(FB.validate_remote(404, [1], []), 'HTTP 404')
        self.assertIsNone(FB.validate_remote(200, [1] * 100, []))


class ReviewFixTests2(unittest.TestCase):
    """Second Codex round on PR #1."""

    def test_replay_keeps_node_and_time_segments(self):
        eng = Engine(rules_of_text('[Rule]\nDOMAIN-SUFFIX,example.com,PROXY\nFINAL,DIRECT\n'))
        rows = [dict(host='a.example.com', ip=None, observed='PROXY', count=1, mode='rule',
                     node='HK private label', time='1764806400'),       # 2025-12-04 UTC
                dict(host='a.example.com', ip=None, observed='DIRECT', count=1, mode='rule',
                     node='JP private label', time='1764892800000'),   # ms, next day
                dict(host='a.example.com', ip=None, observed='PROXY', count=2, mode='rule',
                     node='HK private label', time='2025-12-04 10:00:00')]
        out, st = RP.replay(eng, rows)
        self.assertEqual(st['segments'], {'node-1|2025-12-04': {'match': 3},
                                          'node-2|2025-12-05': {'mismatch': 1}})
        self.assertNotIn('private label', json.dumps([out, st]))
        _, st2 = RP.replay(eng, rows, 'none')
        self.assertEqual(st2['segments'], {'node-1|-': {'match': 3}, 'node-2|-': {'mismatch': 1}})

    def test_diff_memo_keys_local_sets_by_resolved_path(self):
        with tempfile.TemporaryDirectory() as d:
            for side, pol_host in (('old', 'a.example'), ('new', 'b.example')):
                (Path(d) / side).mkdir()
                (Path(d) / side / 'rules.list').write_text('DOMAIN-SUFFIX,%s\n' % pol_host)
                (Path(d) / side / 'c.conf').write_text('[Rule]\nRULE-SET,rules.list,DIRECT\nFINAL,PROXY\n')
            f = io.StringIO()
            with redirect_stdout(f):
                rc = cli.main(['diff', str(Path(d) / 'old' / 'c.conf'), str(Path(d) / 'new' / 'c.conf'),
                               '--expect', '/nonexistent', '--cache', d])
        self.assertEqual(rc, 1)
        self.assertIn('changes: 4', f.getvalue())


def rules_of_text(text):
    items, errs = parse_conf(text)
    assert not errs, errs
    return [Rule(i, it['kind'], it['value'], it['policy'], 'L%d' % it['line'], it['line'])
            for i, it in enumerate(items)]

class ExceptionsTests(unittest.TestCase):
    HEAD = '\t'.join(__import__('build_generators').EXC_COLS)

    def _load(self, body):
        import build_generators as G
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'exc.tsv'
            p.write_text(self.HEAD + '\n' + body, encoding='utf-8')
            return G.load_exceptions(p)

    def test_valid_rows_and_render_roundtrip(self):
        import build_generators as G
        rows = G.load_exceptions()
        self.assertTrue(any(r['kind'] == 'MODULE' for r in rows))
        # every rule row carries purpose/evidence/added (validated by the loader)
        self.assertTrue(all(r['evidence'] for r in rows if r['kind'] in G.RULE_KINDS))
        txt = G.gen_exceptions('00')
        self.assertTrue(txt.startswith('# 00 ') and txt.endswith('\n\n'))
        self.assertTrue(G.gen_exceptions('01a').startswith('# Apple Account'))

    def test_rejects_duplicates_and_missing_metadata(self):
        row = '99\tDOMAIN\ta.example\tDIRECT\t\tfail\tp\t\tcommit x\tV0\n'
        with self.assertRaises(SystemExit):
            self._load(row + row)
        with self.assertRaises(SystemExit):
            self._load('99\tDOMAIN\ta.example\tDIRECT\t\tfail\tp\t\t\tV0\n')
        with self.assertRaises(SystemExit):
            self._load('99\tDOMAIN\ta.example\tALLOW\t\tfail\tp\t\tcommit x\tV0\n')
        self.assertEqual(len(self._load(row)), 1)

    def test_expectations_generated_from_exceptions(self):
        exp = (ROOT / 'tools' / 'harness' / 'expectations.tsv').read_text()
        self.assertIn('generated from src/exceptions.tsv', exp)
        self.assertIn('account.apple.com\tDIRECT\tfail', exp)


class OrderTests(unittest.TestCase):
    def test_constraints_hold_for_all_targets(self):
        for t in build.load_targets().values():
            if t.get('kind', 'config') == 'config':
                build.check_order(t)

    def test_violation_detected(self):
        t = {'output': 'x', 'parts': ['rules/11-a.list', 'rules/09-b.list']}
        with self.assertRaises(SystemExit):
            build.check_order(t, [['09', '11', 'steam']])
        self.assertEqual(build.module_ids('gen:exceptions:01+01a'), ['01', '01a'])


class AdsRulesetTests(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT / 'scripts'))
        import update_ads_ruleset as U
        self.U = U

    def test_extract_and_delta(self):
        up = self.U.extract('# c\nDOMAIN-SUFFIX,A.example,Reject # x\nDOMAIN-SUFFIX,b.example,Proxy\n'
                            'DOMAIN-SUFFIX,c.example,REJECT\nDOMAIN-SUFFIX,a.example,Reject\n', 'REJECT')
        self.assertEqual(up, ['DOMAIN-SUFFIX,a.example', 'DOMAIN-SUFFIX,c.example'])
        delta = [dict(op='remove', rule='DOMAIN-SUFFIX,c.example', after='', reason='r', ref='x', comment='', line=2),
                 dict(op='add', rule='DOMAIN,z.example', after='DOMAIN-SUFFIX,a.example', reason='r', ref='x',
                      comment='why', line=3)]
        out, st = self.U.apply_delta(up, delta)
        self.assertEqual(out, ['DOMAIN-SUFFIX,a.example', '# why', 'DOMAIN,z.example'])
        self.assertEqual(st, dict(upstream=2, removed=1, added=1, entries=2))

    def test_stale_delta_rejected(self):
        with self.assertRaises(SystemExit):
            self.U.apply_delta(['DOMAIN-SUFFIX,a.example'], [dict(op='remove', rule='DOMAIN-SUFFIX,gone.example',
                               after='', reason='r', ref='x', comment='', line=2)])

    def test_blob_sha(self):
        self.assertEqual(self.U.blob_sha(b''), 'e69de29bb2d1d6434b8b29ae775ad8c2e48c5391')

    def test_committed_ruleset_header_and_attribution(self):
        txt = (ROOT / 'rulesets' / 'ads.list').read_text()
        self.assertIn('CC BY-SA 4.0', txt.split('\n', 5)[3])
        self.assertIn('Johnshall', txt)
        n = sum(1 for l in txt.splitlines() if l and not l.startswith('#'))
        self.assertIn('# Entries: %d' % n, txt)


class PinTests(unittest.TestCase):
    def test_self_references_are_sha_pinned(self):
        import re
        for t in build.load_targets().values():
            txt = (ROOT / t['output']).read_text()
            for url in re.findall(r'https://raw\.githubusercontent\.com/BLh1raeth/RulePilot/[^\s,]+', txt):
                if 'update-url' in txt.split(url)[0].splitlines()[-1]:
                    continue  # the channel's own update-url follows a branch by design
                self.assertRegex(url, r'/RulePilot/[0-9a-f]{40}/', url)

    def test_preview_update_url_unchanged(self):
        self.assertIn('update-url = https://raw.githubusercontent.com/BLh1raeth/RulePilot/main/preview/RulePilot.conf',
                      (ROOT / 'preview' / 'RulePilot.conf').read_text())

class ReviewFixTests3(unittest.TestCase):
    """Third Codex round on PR #1."""

    def _db(self, d, rows):
        p = Path(d) / 'synthetic.db'
        con = sqlite3.connect(p)
        con.execute('CREATE TABLE logging(url,ua,result,type,created)')
        con.executemany('INSERT INTO logging VALUES(?,?,?,?,?)', rows)
        con.commit()
        con.close()
        return p

    def test_sqlite_exact_duplicates_counted_once(self):
        row = ('www.example.cn:443', 'ua', 'DOMAIN-SUFFIX,example.cn,DIRECT', 'DIRECT', '1')
        with tempfile.TemporaryDirectory() as d:
            p = self._db(d, [row, row, row[:4] + ('2',)])
            info = {}
            _, st = RP.replay(Engine(rules_of(FIX / 'diff-old.conf')), RP.read_log(p, info), 'none')
        self.assertEqual(info, dict(raw_rows=3, unique_rows=2, duplicate_rows=1))
        self.assertEqual(st['match'], 2)

    def test_ip_literal_destinations_use_ip_rules(self):
        eng = Engine(rules_of_text('[Rule]\nIP-CIDR,192.0.2.0/24,DIRECT,no-resolve\nFINAL,PROXY\n'))
        with tempfile.TemporaryDirectory() as d:
            p = self._db(d, [('192.0.2.1:443', 'ua', 'IP-CIDR,192.0.2.0/24,DIRECT', 'DIRECT', '1'),
                             ('[2001:db8::1]:443', 'ua', 'FINAL,PROXY', 'PROXY', '1')])
            out, st = RP.replay(eng, RP.read_log(p), 'none')
        by = {r['host']: r for r in out}
        self.assertEqual(by['192.0.2.1']['status'], 'match')
        self.assertEqual(by['2001:db8::1']['ip'], '2001:db8::1')
        self.assertEqual(st, {'match': 2})

    def test_diff_refuses_malformed_remote(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / 'rules.list').write_text('DOMAIN-SUFFIX,a.example\n<html>\n<body>\n')
            c = Path(d) / 'c.conf'
            c.write_text('[Rule]\nRULE-SET,rules.list,DIRECT\nFINAL,PROXY\n')
            f = io.StringIO()
            with redirect_stdout(f), self.assertRaises(SystemExit):
                cli.main(['diff', str(c), str(c), '--expect', '/nonexistent', '--cache', d])


class ReviewFixTests4(unittest.TestCase):
    """Fourth Codex round on PR #1."""

    def test_ip_interior_change_detected(self):
        old = rules_of_text('[Rule]\nIP-CIDR,192.0.2.0/32,DIRECT,no-resolve\nIP-CIDR,192.0.2.255/32,DIRECT,no-resolve\n'
                            'IP-CIDR,192.0.2.0/24,DIRECT,no-resolve\nFINAL,PROXY\n')
        new = rules_of_text('[Rule]\nIP-CIDR,192.0.2.0/32,DIRECT,no-resolve\nIP-CIDR,192.0.2.255/32,DIRECT,no-resolve\n'
                            'FINAL,PROXY\n')
        hosts = K.corpus_from([old, new])
        ch = [c['host'] for c in K.policy_diff(old, new, hosts)]
        self.assertIn('@192.0.2.1', ch)

    def test_unsupported_rule_makes_replay_indeterminate(self):
        items, _ = parse_conf('[Rule]\nUSER-AGENT,SyntheticClient*,DIRECT\nFINAL,PROXY\n')
        unsup = [Rule(0, 'USER-AGENT', 'SyntheticClient*', 'DIRECT', 'L2', 2)]
        eng = Engine([Rule(1, 'FINAL', '', 'PROXY', 'L3', 3)], unsup)
        rows = [dict(host='a.example', ip=None, observed='DIRECT', count=1, mode='rule'),
                dict(host='b.example', ip=None, observed='REJECT', count=1, mode='rule'),
                dict(host='c.example', ip=None, observed='PROXY', count=1, mode='rule')]
        _, st = RP.replay(eng, rows, 'none')
        self.assertEqual(st, {'indeterminate': 1, 'mismatch': 1, 'match': 1})

    def test_cli_replay_collects_unsupported_rules(self):
        with tempfile.TemporaryDirectory() as d:
            c = Path(d) / 'c.conf'
            c.write_text('[Rule]\nUSER-AGENT,SyntheticClient*,DIRECT\nFINAL,PROXY\n')
            log = Path(d) / 'log.tsv'
            log.write_text('host\tobserved\na.example\tDIRECT\n')
            out = Path(d) / 'r.json'
            f = io.StringIO()
            with redirect_stdout(f):
                cli.main(['replay', str(c), str(log), '--json', str(out), '--cache', d])
            st = json.loads(out.read_text())['stats']
        self.assertEqual(st['unsupported_rules'], 1)
        self.assertEqual(st['indeterminate'], 1)


class ReviewFixTestsPR3(unittest.TestCase):
    """Codex review on PR #3."""

    def test_ads_ruleset_built_offline_from_src(self):
        t = build.load_targets()['ads-ruleset']
        self.assertEqual(build.render(t), (ROOT / 'rulesets' / 'ads.list').read_bytes())

    def test_check_and_bump_rejected_before_writing(self):
        sys.path.insert(0, str(ROOT / 'scripts'))
        import update_ads_ruleset as U
        meta = ROOT / 'src' / 'rulesets' / 'ads' / 'upstream.json'
        before = meta.read_bytes()
        with tempfile.TemporaryDirectory() as d:
            up = Path(d) / 'up.conf'
            up.write_text('DOMAIN-SUFFIX,a.example,Reject\n')
            with self.assertRaises(SystemExit), redirect_stdout(io.StringIO()), \
                    __import__('contextlib').redirect_stderr(io.StringIO()):
                U.main(['--upstream', str(up), '--bump', '--check'])
            # stale delta: bump must fail validation without touching metadata
            with self.assertRaises(SystemExit), redirect_stdout(io.StringIO()):
                U.main(['--upstream', str(up), '--bump'])
        self.assertEqual(meta.read_bytes(), before)

    def test_blob_mismatch_between_extract_and_pin_fails_build(self):
        import ruleset_lib as RL
        blob, rules = RL.read_upstream_extract((ROOT / 'src/rulesets/ads/upstream.list').read_text())
        meta = json.loads((ROOT / 'src/rulesets/ads/upstream.json').read_text())
        self.assertEqual(blob, meta['upstream']['blob'])
        self.assertEqual(len(rules), 54989)

class ReviewFixTests5(unittest.TestCase):
    """Fifth Codex round on PR #1."""

    def _diff(self, old_text, new_text, approved=None):
        with tempfile.TemporaryDirectory() as d:
            o, n = Path(d) / 'o.conf', Path(d) / 'n.conf'
            o.write_text(old_text)
            n.write_text(new_text)
            args = ['diff', str(o), str(n), '--expect', '/nonexistent', '--cache', d, '--json', str(Path(d) / 'r.json')]
            if approved:
                (Path(d) / 'a.tsv').write_text(approved)
                args += ['--approved', str(Path(d) / 'a.tsv')]
            with redirect_stdout(io.StringIO()):
                rc = cli.main(args)
            return rc, json.loads((Path(d) / 'r.json').read_text())

    def test_unsupported_rule_change_fails_gate(self):
        base = '[Rule]\nUSER-AGENT,SyntheticClient*,%s\nFINAL,PROXY\n'
        rc, rep = self._diff(base % 'DIRECT', base % 'REJECT')
        self.assertEqual(rc, 1)
        self.assertEqual(rep['details'][0]['host'], '!unsupported:user-agent,syntheticclient*')
        rc, _ = self._diff(base % 'DIRECT', base % 'REJECT',
                           '!unsupported:user-agent,syntheticclient*\tDIRECT\tREJECT\tsynthetic\n')
        self.assertEqual(rc, 0)
        rc, _ = self._diff(base % 'DIRECT', base % 'DIRECT')
        self.assertEqual(rc, 0)

    def test_unsupported_rule_move_detected(self):
        rc, rep = self._diff('[Rule]\nUSER-AGENT,X*,DIRECT\nDOMAIN,a.example,REJECT\nFINAL,PROXY\n',
                             '[Rule]\nDOMAIN,a.example,REJECT\nUSER-AGENT,X*,DIRECT\nFINAL,PROXY\n')
        self.assertEqual(rc, 1)

    def test_ip_geoip_precedence_change_detected(self):
        rc, rep = self._diff('[Rule]\nIP-CIDR,192.0.2.0/24,DIRECT,no-resolve\nGEOIP,CN,PROXY\nFINAL,REJECT\n',
                             '[Rule]\nGEOIP,CN,PROXY\nIP-CIDR,192.0.2.0/24,DIRECT,no-resolve\nFINAL,REJECT\n')
        self.assertEqual(rc, 1)
        self.assertIn('@192.0.2.0#geo:CN', [c['host'] for c in rep['details']])


class ReviewFixTests6(unittest.TestCase):
    """Sixth Codex round on PR #1."""
    _diff = ReviewFixTests5._diff

    def test_domain_ip_precedence_flip_detected(self):
        rc, rep = self._diff('[Rule]\nDOMAIN,service.example,DIRECT\nIP-CIDR,192.0.2.0/24,PROXY,no-resolve\nFINAL,REJECT\n',
                             '[Rule]\nIP-CIDR,192.0.2.0/24,PROXY,no-resolve\nDOMAIN,service.example,DIRECT\nFINAL,REJECT\n')
        self.assertEqual(rc, 1)
        self.assertTrue(any(c['host'].startswith('!precedence:') for c in rep['details']))
        rc, _ = self._diff('[Rule]\nDOMAIN,service.example,DIRECT\nIP-CIDR,192.0.2.0/24,PROXY,no-resolve\nFINAL,REJECT\n',
                           '[Rule]\nDOMAIN,other.example,PROXY\nDOMAIN,service.example,DIRECT\nIP-CIDR,192.0.2.0/24,PROXY,no-resolve\nFINAL,REJECT\n'
                           .replace('DOMAIN,other.example,PROXY\n', ''))
        self.assertEqual(rc, 0)

    def test_suffix_probe_avoids_exact_masking(self):
        old = rules_of_text('[Rule]\nDOMAIN,service.example,DIRECT\nDOMAIN,rp-probe.service.example,DIRECT\n'
                            'DOMAIN-SUFFIX,service.example,DIRECT\nFINAL,PROXY\n')
        new = rules_of_text('[Rule]\nDOMAIN,service.example,DIRECT\nDOMAIN,rp-probe.service.example,DIRECT\nFINAL,PROXY\n')
        ch = K.policy_diff(old, new, K.corpus_from([old, new]))
        self.assertTrue(any(c['host'].endswith('.service.example') and c['old'] == 'DIRECT' and c['new'] == 'PROXY' for c in ch))

    def test_unsupported_reorder_detected(self):
        rc, rep = self._diff('[Rule]\nUSER-AGENT,Synthetic*,DIRECT\nUSER-AGENT,*,REJECT\nFINAL,PROXY\n',
                             '[Rule]\nUSER-AGENT,*,REJECT\nUSER-AGENT,Synthetic*,DIRECT\nFINAL,PROXY\n')
        self.assertEqual(rc, 1)
        self.assertEqual(rep['details'][0]['host'], '!unsupported:order')

    def test_iso_timestamps_normalized_to_utc(self):
        a = RP.time_bucket('2025-12-04T23:30:00-02:00', 'hour')
        b = RP.time_bucket('2025-12-05T01:30:00Z', 'hour')
        self.assertEqual(a, b)
        self.assertEqual(RP.time_bucket('2025-12-04T23:30:00-02:00', 'day'), '2025-12-05')
        self.assertEqual(RP.time_bucket('2025-12-04 10:00:00', 'day'), '2025-12-04')


class ExpectationSeverityTests(unittest.TestCase):
    def test_stricter_level_wins_in_generated_expectations(self):
        exp = (ROOT / 'tools' / 'harness' / 'expectations.tsv').read_text()
        row = [l for l in exp.splitlines() if l.startswith('mzstatic.com\t')][0].split('\t')
        self.assertEqual(row[2], 'fail')

class ReviewFixTests7(unittest.TestCase):
    _diff = ReviewFixTests5._diff

    def test_overlapping_keywords_reorder_detected(self):
        rc, rep = self._diff('[Rule]\nDOMAIN-KEYWORD,alpha,DIRECT\nDOMAIN-KEYWORD,beta,PROXY\nFINAL,REJECT\n',
                             '[Rule]\nDOMAIN-KEYWORD,beta,PROXY\nDOMAIN-KEYWORD,alpha,DIRECT\nFINAL,REJECT\n')
        self.assertEqual(rc, 1)
        self.assertTrue(any('alphabeta' in c['host'] or 'betaalpha' in c['host'] for c in rep['details']))

    def test_keyword_vs_suffix_reorder_detected(self):
        rc, rep = self._diff('[Rule]\nDOMAIN-KEYWORD,ads,REJECT\nDOMAIN-SUFFIX,example.com,DIRECT\nFINAL,PROXY\n',
                             '[Rule]\nDOMAIN-SUFFIX,example.com,DIRECT\nDOMAIN-KEYWORD,ads,REJECT\nFINAL,PROXY\n')
        self.assertEqual(rc, 1)


class ExpectationMergeTests(unittest.TestCase):
    def test_generated_rows_with_conflicting_levels_merge_to_fail(self):
        import build_generators as G
        rows = [('DOMAIN-SUFFIX', 'warn'), ('DOMAIN', 'fail')]
        body = ''.join('99\t%s\texample.com\tDIRECT\t\t%s\tp\t\tcommit x\tV0\n' % (k, l) for k, l in rows)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'exc.tsv'
            p.write_text('\t'.join(G.EXC_COLS) + '\n99\tMODULE\t99 test\t\t\t\tp\t\t\t\n' + body)
            real = G.load_exceptions
            G.load_exceptions = lambda path=None: real(p)
            try:
                text = G.gen_expectations('')
            finally:
                G.load_exceptions = real
        lines = [l.split('\t') for l in text.splitlines() if l.startswith('example.com\t')]
        self.assertEqual([(l[1], l[2]) for l in lines], [('DIRECT', 'fail')])

class ReviewFixTests8(unittest.TestCase):
    _diff = ReviewFixTests5._diff

    def test_exact_domain_and_nonmatching_keyword_reorder_is_neutral(self):
        rc, _ = self._diff('[Rule]\nDOMAIN,service.example,DIRECT\nDOMAIN-KEYWORD,ads,REJECT\nFINAL,PROXY\n',
                           '[Rule]\nDOMAIN-KEYWORD,ads,REJECT\nDOMAIN,service.example,DIRECT\nFINAL,PROXY\n')
        self.assertEqual(rc, 0)
        rc, _ = self._diff('[Rule]\nDOMAIN,ads.example,DIRECT\nDOMAIN-KEYWORD,ads,REJECT\nFINAL,PROXY\n',
                           '[Rule]\nDOMAIN-KEYWORD,ads,REJECT\nDOMAIN,ads.example,DIRECT\nFINAL,PROXY\n')
        self.assertEqual(rc, 1)


class ReviewFixTests9(unittest.TestCase):
    """Eighth Codex round on PR #1: added/removed IP rules and per-pair approvals."""
    _diff = ReviewFixTests5._diff

    def test_added_ip_rule_above_domain_rule_detected(self):
        rc, rep = self._diff('[Rule]\nDOMAIN,service.example,DIRECT\nFINAL,PROXY\n',
                             '[Rule]\nIP-CIDR,192.0.2.0/24,PROXY,no-resolve\nDOMAIN,service.example,DIRECT\nFINAL,PROXY\n')
        self.assertEqual(rc, 1)
        self.assertTrue(any(c['host'].startswith('!precedence:ip-cidr,192.0.2.0/24|domain,service.example')
                            for c in rep['details']))

    def test_removed_ip_rule_above_domain_rule_detected(self):
        rc, rep = self._diff('[Rule]\nIP-CIDR,192.0.2.0/24,PROXY,no-resolve\nDOMAIN,service.example,DIRECT\nFINAL,PROXY\n',
                             '[Rule]\nDOMAIN,service.example,DIRECT\nFINAL,PROXY\n')
        self.assertEqual(rc, 1)

    def test_added_ip_rule_below_domain_rules_is_neutral(self):
        rc, _ = self._diff('[Rule]\nDOMAIN,service.example,DIRECT\nFINAL,PROXY\n',
                           '[Rule]\nDOMAIN,service.example,DIRECT\nIP-CIDR,192.0.2.0/24,PROXY,no-resolve\nFINAL,PROXY\n')
        self.assertEqual(rc, 0)

    def test_approval_is_per_domain_pair(self):
        old = '[Rule]\nDOMAIN,a.example,DIRECT\nDOMAIN,b.example,DIRECT\nIP-CIDR,192.0.2.0/24,PROXY,no-resolve\nFINAL,REJECT\n'
        new = '[Rule]\nIP-CIDR,192.0.2.0/24,PROXY,no-resolve\nDOMAIN,a.example,DIRECT\nDOMAIN,b.example,DIRECT\nFINAL,REJECT\n'
        one = '!precedence:ip-cidr,192.0.2.0/24|domain,a.example\tDIRECT\tPROXY\tsynthetic\n'
        rc, rep = self._diff(old, new, one)
        self.assertEqual(rc, 1)  # b.example is still unapproved
        self.assertEqual([c['host'] for c in rep['details'] if not c['approved']],
                         ['!precedence:ip-cidr,192.0.2.0/24|domain,b.example'])
        rc, _ = self._diff(old, new, one + one.replace('a.example', 'b.example'))
        self.assertEqual(rc, 0)


class ReviewFixTests10(unittest.TestCase):
    """Ninth Codex round on PR #1: keyword vs IP/GEOIP, and suffixes whose apex is masked."""
    _diff = ReviewFixTests5._diff

    def test_keyword_ip_reorder_detected(self):
        rc, rep = self._diff('[Rule]\nDOMAIN-KEYWORD,service,DIRECT\nIP-CIDR,192.0.2.0/24,PROXY,no-resolve\nFINAL,REJECT\n',
                             '[Rule]\nIP-CIDR,192.0.2.0/24,PROXY,no-resolve\nDOMAIN-KEYWORD,service,DIRECT\nFINAL,REJECT\n')
        self.assertEqual(rc, 1)
        self.assertIn('!precedence:ip-cidr,192.0.2.0/24|domain-keyword,service',
                      [c['host'] for c in rep['details']])

    def test_keyword_geoip_reorder_detected(self):
        rc, _ = self._diff('[Rule]\nDOMAIN-KEYWORD,service,DIRECT\nGEOIP,US,PROXY\nFINAL,REJECT\n',
                           '[Rule]\nGEOIP,US,PROXY\nDOMAIN-KEYWORD,service,DIRECT\nFINAL,REJECT\n')
        self.assertEqual(rc, 1)

    def test_suffix_with_masked_apex_reorder_detected(self):
        rc, rep = self._diff('[Rule]\nDOMAIN,example.com,DIRECT\nDOMAIN-SUFFIX,example.com,DIRECT\n'
                             'IP-CIDR,192.0.2.0/24,PROXY,no-resolve\nFINAL,REJECT\n',
                             '[Rule]\nDOMAIN,example.com,DIRECT\nIP-CIDR,192.0.2.0/24,PROXY,no-resolve\n'
                             'DOMAIN-SUFFIX,example.com,DIRECT\nFINAL,REJECT\n')
        self.assertEqual(rc, 1)
        self.assertIn('!precedence:ip-cidr,192.0.2.0/24|domain-suffix,example.com',
                      [c['host'] for c in rep['details']])

    def test_keyword_pairs_not_double_reported(self):
        rc, _ = self._diff('[Rule]\nDOMAIN-KEYWORD,alpha,DIRECT\nDOMAIN-KEYWORD,beta,DIRECT\nFINAL,PROXY\n',
                           '[Rule]\nDOMAIN-KEYWORD,beta,DIRECT\nDOMAIN-KEYWORD,alpha,DIRECT\nFINAL,PROXY\n')
        self.assertEqual(rc, 0)
