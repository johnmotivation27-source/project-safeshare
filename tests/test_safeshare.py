import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from project_safeshare.scanner import Policy, PolicyError, scan, load_policy


@unittest.skipUnless(os.name == 'posix', 'scanner requires POSIX descriptor support')
class ScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def write(self, name, data=b'hello\n'):
        f = self.root / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(data)
        return f

    def codes(self, report):
        return {code for entry in report['entries'] for code in entry['codes']}

    def cli(self, *args):
        return subprocess.run([sys.executable, '-m', 'project_safeshare', *map(str,args)], capture_output=True, text=True)

    def test_clean(self):
        self.write('README.md')
        report = scan(self.root, Policy())
        self.assertEqual(report['status'], 'no-findings')
        self.assertEqual(report['bytes_read'], 6)
        self.assertEqual(report['entries'][0]['status'], 'scanned')
        self.assertNotIn('README.md', json.dumps(report))

    def test_redaction(self):
        value = 'invented-local-example-7a2c'
        self.write('notes.txt', f'password = "{value}"\n'.encode())
        self.write('.env', b'inaccessible-fake')
        report = scan(self.root, Policy(), show_paths=True)
        raw = json.dumps(report)
        self.assertIn('credential-assignment', self.codes(report))
        self.assertIn('risky-name', self.codes(report))
        self.assertNotIn(value, raw)
        self.assertNotIn('inaccessible-fake', raw)
        self.assertEqual(report['status'], 'review')
        self.assertEqual(next(e for e in report['entries'] if 'risky-name' in e['codes'])['bytes_read'], 0)

    def test_github_token_patterns_in_unlabelled_text(self):
        for index, prefix in enumerate(('ghp_', 'github_pat_', 'gho_', 'ghu_', 'ghs_', 'ghr_')):
            # Deliberately invented repeated characters, never live credentials.
            value = prefix + 'FAKE' * 12
            self.write(f'text-{index}.txt', ('plain content: ' + value).encode())
        stateless = 'ghs_' + '123456_' + '.'.join(['FAKE' * 8] * 3)
        self.write('stateless.txt', stateless.encode())
        report = scan(self.root, Policy())
        self.assertEqual(report['review_count'], 7)
        self.assertTrue(all('github-token-like' in entry['codes'] for entry in report['entries']))
        self.assertNotIn('FAKE', json.dumps(report))

    def test_github_token_like_path_remains_redacted(self):
        value = 'ghp_' + 'FAKE' * 12
        self.write('project_' + value + '.txt', b'not to be read')
        result = self.cli(self.root, '--json', '--show-paths')
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertIn('risky-name', self.codes(report))
        self.assertEqual(report['bytes_read'], 0)
        self.assertNotIn(value, result.stdout)
        self.assertNotIn('path', report['entries'][0])

    def test_github_token_like_path_concatenated_with_a_label(self):
        value = 'ghp_' + 'FAKE' * 12
        self.write('backup' + value + '.txt', b'not to be read')
        result = self.cli(self.root, '--json', '--show-paths')
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertIn('risky-name', self.codes(report))
        self.assertNotIn(value, result.stdout)
        self.assertEqual(report['bytes_read'], 0)

    def test_github_token_like_prefix_concatenated_in_content(self):
        value = 'gho_' + 'FAKE' * 12
        self.write('notes.txt', ('label' + value).encode())
        report = scan(self.root, Policy())
        self.assertEqual(report['status'], 'review')
        self.assertIn('github-token-like', self.codes(report))

    def test_github_configuration_and_separators_remain_clean(self):
        self.write('README.md', b'github_pat_configuration_example\n'
                   b'ghp_--------------------\n'
                   b'ghs_--------------------\n')
        report = scan(self.root, Policy())
        self.assertEqual(report['status'], 'no-findings')

    def test_github_prefix_documentation_remains_clean(self):
        self.write('README.md', b'GitHub prefixes: ghp_, github_pat_, gho_, ghu_, ghs_, ghr_.')
        report = scan(self.root, Policy())
        self.assertEqual(report['status'], 'no-findings')

    def test_symlink_refused(self):
        target = self.write('normal.txt')
        (self.root / 'pointer').symlink_to(target)
        (self.root / 'folderlink').symlink_to(self.root, target_is_directory=True)
        report = scan(self.root, Policy())
        self.assertIn('symlink', self.codes(report))
        self.assertEqual(report['bytes_read'], target.stat().st_size)
        with self.assertRaises(PolicyError):
            scan(self.root / 'folderlink', Policy())
        with self.assertRaises(PolicyError):
            scan(self.root / '..', Policy())

    def test_bounds(self):
        self.write('long.txt', b'X'*1000)
        self.write('next.txt')
        report = scan(self.root, Policy(max_file_bytes=30, max_total_bytes=32))
        self.assertLessEqual(report['bytes_read'], 32)
        self.assertIn('file-limit', self.codes(report))
        self.assertIn('total-limit', self.codes(report))

    def test_ignore_and_deny(self):
        self.write('.git/hidden.txt', b'secret')
        self.write('vendor/block.txt', b'dontread')
        self.write('misc.log')
        self.write('src/ok.py')
        report = scan(self.root, Policy(allow=('src/*',), deny=('vendor',)))
        self.assertIn('ignored-dir', self.codes(report))
        self.assertIn('policy-deny', self.codes(report))
        self.assertIn('outside-allow', self.codes(report))
        self.assertEqual(report['bytes_read'], 6)
        self.assertEqual(report['status'], 'review')

    def test_malformed_policy(self):
        for data in (b'{', b'[]', b'{"allow":"foo"}', b'{"max_file_bytes":true}', b'{"deny":["../private"]}', b'{"other":1}', b'{"deny":[],"deny":[]}', b'{"ignore_dirs":["a/b"]}'):
            with self.subTest(data=data):
                f = self.write('policy.json', data)
                with self.assertRaises(PolicyError):
                    load_policy(f)

    def test_cli_exit_codes_json(self):
        self.write('normal.txt')
        result = self.cli(self.root, '--json')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['status'], 'no-findings')
        self.write('id_rsa')
        result = self.cli(self.root, '--json')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)['status'], 'review')
        result = self.cli(self.root / 'not-there', '--json')
        self.assertEqual(result.returncode, 2)
        self.assertFalse(result.stdout)
        self.assertNotIn(str(self.root), result.stderr)

    def test_no_modification(self):
        f = self.write('test.py', b'example')
        before = f.stat()
        scan(self.root, Policy())
        self.assertEqual(f.read_bytes(), b'example')
        self.assertEqual(f.stat().st_mtime_ns, before.st_mtime_ns)

    def test_special_and_hardlink_refused(self):
        f = self.write('original.txt')
        os.link(f, self.root / 'duplicate.txt')
        os.mkfifo(self.root / 'named-pipe')
        report = scan(self.root, Policy())
        self.assertEqual(report['bytes_read'], 0)
        self.assertIn('special-file', self.codes(report))
        self.assertIn('hardlink', self.codes(report))

    def test_directory_entry_budget(self):
        for i in range(10):
            self.write(f'{i}.txt')
        report = scan(self.root, Policy(max_entries=3))
        self.assertIn('entry-limit', report['summary_codes'])
        self.assertLessEqual(len(report['entries']), 3)

    def test_binary_and_hidden(self):
        self.write('archive.zip', b'PK\0fiction')
        self.write('.local/cache.txt', b'not read')
        report = scan(self.root, Policy())
        self.assertIn('binary-or-nonutf8', self.codes(report))
        self.assertIn('hidden-path', self.codes(report))
        self.assertEqual(report['bytes_read'], 10)

    def test_policy_file_link_rejected(self):
        target = self.write('actual.json', b'{}')
        link = self.root / 'policy.json'
        link.symlink_to(target)
        with self.assertRaises(PolicyError):
            load_policy(link)

    def test_depth_budget(self):
        self.write('a/b/c/inside.txt')
        report = scan(self.root, Policy(max_depth=2))
        self.assertIn('depth-limit', self.codes(report))
        self.assertEqual(report['bytes_read'], 0)

    def test_policy_valid(self):
        f = self.write('policy.json', b'{"allow":["src/*"],"max_file_bytes":20}')
        self.assertEqual(load_policy(f), Policy(allow=('src/*',), max_file_bytes=20))

    def test_allow_paths_nonleak(self):
        self.write('README.md')
        self.write('api_key=synthetic-local-value.txt')
        report = scan(self.root, Policy(), show_paths=True)
        raw = json.dumps(report)
        self.assertIn('README.md', raw)
        self.assertNotIn('synthetic-local-value', raw)


if __name__ == '__main__':
    unittest.main()
