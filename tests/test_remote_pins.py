"""Offline tests for SHA-pinned third-party remotes and bump_remote_pins.py."""
import json, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))
import bump_remote_pins as B  # noqa: E402

SRC_LISTS = [
    ROOT / 'src/rules/09-steam-cn.list',
    ROOT / 'src/rules/10-ads-remote.list',
    ROOT / 'src/rules/16-remote-routing.list',
]


class RepoPinTests(unittest.TestCase):
    def test_pins_json_matches_src_and_uses_shas(self):
        data = B.load_pins()
        self.assertFalse(B.local_errors(data), B.local_errors(data))
        bumpable = [p for p in data['pins'] if p.get('bump')]
        self.assertEqual([p['id'] for p in bumpable], ['china-v2fly'])
        archived = [p for p in data['pins'] if not p.get('bump')]
        self.assertTrue(all(p['status'] == 'archived' for p in archived))
        self.assertTrue(all(p['repo'] == 'blackmatrix7/ios_rule_script' for p in archived))

    def test_src_has_no_branch_refs_for_known_remotes(self):
        text = '\n'.join(p.read_text(encoding='utf-8') for p in SRC_LISTS)
        self.assertNotIn('/master/', text)
        self.assertNotIn('/main/', text)
        for p in B.load_pins()['pins']:
            self.assertIn(B.pin_url(p), text)

    def test_cli_requires_one_mode(self):
        r = subprocess.run([sys.executable, 'scripts/bump_remote_pins.py', '--check', '--bump'],
                           cwd=ROOT, capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        r = subprocess.run([sys.executable, 'scripts/bump_remote_pins.py', '--check', '--offline'],
                           cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)


class SyncAndCheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / 'src' / 'rules').mkdir(parents=True)
        self.pin = {
            'id': 'demo', 'kind': 'RULE-SET', 'policy': 'DIRECT',
            'repo': 'example/rules', 'branch': 'main',
            'path': 'a.list', 'commit': 'a' * 40, 'license': 'MIT',
            'status': 'active', 'bump': True, 'sha256': '0' * 64,
            'bytes': 1, 'used_in': ['src/rules/demo.list'],
        }
        self.list = self.tmp / 'src' / 'rules' / 'demo.list'
        self.list.write_text(
            'RULE-SET,https://raw.githubusercontent.com/example/rules/main/a.list,DIRECT\n',
            encoding='utf-8')
        self.data = {'pins': [self.pin]}

    def test_apply_pin_rewrites_branch_url(self):
        n = B.apply_pin(self.pin, root=self.tmp)
        self.assertEqual(n, 1)
        self.assertIn('example/rules/' + 'a' * 40 + '/a.list', self.list.read_text())
        self.assertFalse(B.local_errors(self.data, root=self.tmp))

    def test_local_errors_on_branch_leftover(self):
        # pin json already has a SHA, but the file still points at main
        errs = B.local_errors(self.data, root=self.tmp)
        self.assertTrue(any('does not contain the pinned URL' in e or 'branch' in e for e in errs))

    def test_refuses_non_sha_commit(self):
        self.pin['commit'] = 'main'
        self.list.write_text('RULE-SET,https://raw.githubusercontent.com/example/rules/main/a.list,DIRECT\n')
        errs = B.local_errors(self.data, root=self.tmp)
        self.assertTrue(any('40-hex' in e for e in errs))


if __name__ == '__main__':
    unittest.main()


class ValidateBodyTests(unittest.TestCase):
    def test_rejects_empty_and_comments_only(self):
        self.assertEqual(B.validate_remote_body('RULE-SET', b''), 'empty body')
        self.assertEqual(B.validate_remote_body('RULE-SET', b'  \n# just a comment\n'),
                         'no usable RULE-SET entries')

    def test_rejects_malformed_majority(self):
        body = b'\n'.join([b'NOT-A-RULE oops'] * 10 + [b'DOMAIN,ok.example,DIRECT'])
        err = B.validate_remote_body('RULE-SET', body)
        self.assertIsNotNone(err)
        self.assertIn('unparseable', err)

    def test_accepts_usable_rule_set_and_domain_set(self):
        self.assertIsNone(B.validate_remote_body('RULE-SET', b'DOMAIN-SUFFIX,example.com,DIRECT\n'))
        self.assertIsNone(B.validate_remote_body('DOMAIN-SET', b'example.com\n.foo.com\n'))

    def test_unusable_tip_is_an_error_not_a_move(self):
        # a bumpable pin whose pinned body is fine but whose tip is empty must not
        # be listed in `moved` (that would let --bump rewrite the pin).
        pin = {
            'id': 'demo', 'kind': 'RULE-SET', 'policy': 'DIRECT',
            'repo': 'example/rules', 'branch': 'main', 'path': 'a.list',
            'commit': 'a' * 40, 'sha256': None, 'bump': True,
        }
        good = b'DOMAIN,ok.example,DIRECT\n'
        pin_url = B.pin_url(pin)

        def fake_fetch(url):
            if url == pin_url:
                return good
            return b''  # tip or anything else

        real_fetch, real_latest = B.fetch_bytes, B.latest_commit
        B.fetch_bytes = fake_fetch
        B.latest_commit = lambda p: ('b' * 40, '2026-12-04T00:00:00Z')
        try:
            errs, moved = B.check_network({'pins': [pin]}, offline=False)
        finally:
            B.fetch_bytes, B.latest_commit = real_fetch, real_latest
        self.assertEqual(moved, [])
        self.assertTrue(any('unusable' in e and 'empty' in e for e in errs), errs)


class RewriteConfTests(unittest.TestCase):
    MAN = ROOT / 'baseline' / 'v3.2.9' / 'manifest.json'
    PINNED = 'https://raw.githubusercontent.com/poohyeban/shadowrocket-rules/19e4bdad1caefe503c1bf247e44723f104ccf41f/rules/China/Sources/China-v2fly-Domain.list'
    BRANCH = 'RULE-SET,https://raw.githubusercontent.com/poohyeban/shadowrocket-rules/main/rules/China/Sources/China-v2fly-Domain.list,DIRECT\n'
    ALREADY = 'RULE-SET,https://raw.githubusercontent.com/poohyeban/shadowrocket-rules/' + ('b'*40) + '/rules/China/Sources/China-v2fly-Domain.list,DIRECT\n'

    def test_rewrite_conf_pins_branch_urls_from_manifest(self):
        out = B.rewrite_conf_text(self.BRANCH, B.replacements_from_manifest(self.MAN))
        self.assertIn(self.PINNED, out)
        self.assertNotIn('/main/', out)

    def test_rewrite_conf_preserves_existing_sha(self):
        out = B.rewrite_conf_text(self.ALREADY, B.replacements_from_manifest(self.MAN))
        self.assertEqual(out, self.ALREADY)
        self.assertNotIn('19e4bdad', out)

    def test_rewrite_conf_ignores_pr_pin_bump_when_using_manifest(self):
        # a candidate remote-pins.json with a different SHA must not be used for the baseline
        data = B.load_pins()
        for p in data['pins']:
            if p['id'] == 'china-v2fly':
                p['commit'] = 'c' * 40
        from_pins = B.rewrite_conf_text(self.BRANCH, B.replacements_from_pins(data))
        from_man = B.rewrite_conf_text(self.BRANCH, B.replacements_from_manifest(self.MAN))
        self.assertIn('c' * 40, from_pins)
        self.assertIn('19e4bdad1caefe503c1bf247e44723f104ccf41f', from_man)
        self.assertNotIn('c' * 40, from_man)
