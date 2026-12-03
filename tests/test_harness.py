"""Offline unit tests for tools.harness. Uses only local fixtures; no network."""
import io
import json
import tempfile
import unittest
from pathlib import Path
from contextlib import redirect_stdout

from tools.harness.engine import Rule, Engine, parse_conf, parse_remote, parse_net
from tools.harness import checks, cli

FIX = Path(__file__).resolve().parent / 'fixtures' / 'harness'


class EngineTests(unittest.TestCase):
    def _eng(self, text):
        items, errs = parse_conf(text)
        self.assertEqual(errs, [])
        rules = [Rule(i, it['kind'], it['value'], it['policy'], 'L%d' % it['line'], it['line'])
                 for i, it in enumerate(items) if it['kind'] not in ('RULE-SET', 'DOMAIN-SET')]
        return Engine(rules), items

    def test_first_match_order(self):
        eng, _ = self._eng(FIX.joinpath('clean.conf').read_text())
        self.assertEqual(eng.match('metrics.mzstatic.com')['policy'], 'REJECT')
        self.assertEqual(eng.match('a1.mzstatic.com')['policy'], 'DIRECT')
        self.assertEqual(eng.match('www.qq.com')['policy'], 'DIRECT')
        self.assertEqual(eng.match('www.google.com')['policy'], 'PROXY')
        self.assertEqual(eng.match('unknown.example')['policy'], 'PROXY')  # FINAL

    def test_keyword_and_exact(self):
        text = '[Rule]\nDOMAIN-KEYWORD,adservice,REJECT\nDOMAIN,adservice.google.com,PROXY\nFINAL,PROXY\n'
        eng, _ = self._eng(text)
        # keyword sits first, so it wins even if an exact PROXY follows
        self.assertEqual(eng.match('adservice.google.com')['policy'], 'REJECT')

    def test_ip_and_geoip(self):
        eng, _ = self._eng(FIX.joinpath('clean.conf').read_text())
        m = eng.match('only-ip.example', ip='10.1.2.3')
        self.assertEqual(m['policy'], 'DIRECT')
        m = eng.match('only-ip.example', country='CN')
        self.assertEqual(m['policy'], 'DIRECT')
        m = eng.match('only-ip.example')
        self.assertEqual(m['policy'], 'PROXY')
        self.assertTrue(m['pending'])

    def test_parse_net_host_bits(self):
        n, err = parse_net('117.139.18.141/22')
        self.assertIsNotNone(n)
        self.assertIsNotNone(err)
        self.assertEqual(str(n), '117.139.16.0/22')
        n, err = parse_net('117.139.16.0/22')
        self.assertIsNone(err)


class CheckTests(unittest.TestCase):
    def _rules(self, path):
        items, _ = parse_conf(Path(path).read_text())
        # expand local remote sets the same way the CLI does
        findings, info = [], []
        _, rules = cli.build(str(path), cache=tempfile.mkdtemp(), offline=True,
                             max_age=0, findings=findings, remote_info=info)
        return items, rules, findings

    def test_cidr_host_bits_on_sample(self):
        items, rules, findings = self._rules(FIX / 'sample.conf')
        cidr = [f for f in checks.check_cidr(items) if f['code'] == 'cidr-host-bits']
        self.assertEqual(len(cidr), 1)
        self.assertEqual(cidr[0]['fix'], '117.139.16.0/22')
        self.assertIn('117.139.18.141/22', cidr[0]['msg'])

    def test_shadow_and_dupes_on_sample(self):
        items, rules, findings = self._rules(FIX / 'sample.conf')
        pairs, _ = checks.check_shadow(rules)
        fl = checks.shadow_findings(pairs)
        shadows = [f for f in fl if f['code'] == 'shadow-local']
        # aax-eu-dub.amazon.com REJECT is behind amazon.com PROXY
        self.assertTrue(any('aax-eu-dub.amazon.com' in f['msg'] for f in shadows), shadows)
        # metrics.mzstatic.com is listed BEFORE mzstatic.com, so it is not shadowed
        self.assertFalse(any('metrics.mzstatic.com' in f['msg'] for f in shadows), shadows)
        dups = checks.check_dupes(rules)
        self.assertTrue(any('ac.dun.163yun.com' in f['msg'] and f['code'] == 'dup-conflict' for f in dups))

    def test_remote_domain_set_expanded(self):
        items, rules, findings = self._rules(FIX / 'sample.conf')
        # DOMAIN-SET ads-domain.set contributes .tracker.example as suffix REJECT
        hit = [r for r in rules if r.value == 'tracker.example' and r.kind == 'DOMAIN-SUFFIX']
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0].policy, 'REJECT')
        self.assertEqual(hit[0].origin, 'ads-domain.set')
        steam = [r for r in rules if r.value == 'steamchina.com']
        self.assertEqual(steam[0].policy, 'DIRECT')


class CliTests(unittest.TestCase):
    def test_check_sample_exits_nonzero_and_flags_known_issues(self):
        buf = io.StringIO()
        with tempfile.TemporaryDirectory() as d:
            with redirect_stdout(buf):
                code = cli.main(['check', str(FIX / 'sample.conf'), '--cache', d,
                                 '--expect', str(FIX / 'clean.expect.tsv')])
        out = buf.getvalue()
        self.assertEqual(code, 1)
        self.assertIn('cidr-host-bits', out)
        self.assertIn('117.139.18.141/22', out)
        self.assertIn('shadow-local', out)
        self.assertIn('aax-eu-dub.amazon.com', out)
        self.assertIn('SUMMARY:', out)

    def test_check_clean_passes(self):
        buf = io.StringIO()
        with tempfile.TemporaryDirectory() as d:
            json_path = Path(d) / 'r.json'
            with redirect_stdout(buf):
                code = cli.main(['check', str(FIX / 'clean.conf'), '--cache', d,
                                 '--expect', str(FIX / 'clean.expect.tsv'),
                                 '--json', str(json_path)])
            self.assertEqual(code, 0, buf.getvalue())
            self.assertIn('0 fail', buf.getvalue())
            rep = json.loads(json_path.read_text())
        self.assertEqual(rep['counts']['fail'], 0)
        self.assertEqual(rep['expectations']['failed'], 0)
        self.assertEqual(rep['expectations']['passed'], 6)

    def test_match_explains_host(self):
        buf = io.StringIO()
        with tempfile.TemporaryDirectory() as d:
            with redirect_stdout(buf):
                code = cli.main(['match', str(FIX / 'clean.conf'), 'metrics.mzstatic.com', '--cache', d])
        self.assertEqual(code, 0)
        self.assertIn('REJECT', buf.getvalue())
        self.assertIn('metrics.mzstatic.com', buf.getvalue())

    def test_parse_remote_domain_set_and_ruleset(self):
        ents, bad = parse_remote(FIX.joinpath('ads-domain.set').read_text(), 'DOMAIN-SET')
        self.assertEqual(bad, [])
        kinds = {e[0] for e in ents}
        self.assertIn('DOMAIN-SUFFIX', kinds)
        self.assertIn('DOMAIN', kinds)  # ad.example.org has no leading dot
        ents, bad = parse_remote(FIX.joinpath('steam.list').read_text(), 'RULE-SET')
        self.assertEqual(bad, [])
        self.assertTrue(any(e[1] == 'steamchina.com' for e in ents))


if __name__ == '__main__':
    unittest.main()
