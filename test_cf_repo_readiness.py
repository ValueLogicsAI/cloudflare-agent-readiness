import base64
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import cf_repo_readiness as s

class Tests(unittest.TestCase):
    def test_url(self):
        self.assertEqual(s.repo_name('https://github.com/example/agent.git'), 'example/agent')
        for bad in ('http://github.com/a/b', 'https://github.com.evil/a/b', 'https://github.com/a/..', 'https://github.com/a/b/issues/1', 'https://x@github.com/a/b'):
            with self.assertRaises(s.ScanError): s.repo_name(bad)

    def test_jsonc(self):
        self.assertEqual(s.parse('{// hi\n"url":"https://x/a,}","a":[1,],}', 'wrangler.jsonc')['url'], 'https://x/a,}')

    def test_duplicate_json(self):
        with self.assertRaises(s.ScanError): s.parse('{"a":1,"a":2}', 'wrangler.json')

    def test_toml_and_environment(self):
        data = 'compatibility_date="2026-01-01"\n[[d1_databases]]\nbinding="DB"\n[env.staging]\n[[env.staging.r2_buckets]]\nbinding="BUCKET"\n'
        r = s.inspect({'wrangler.toml': None}, lambda p: data)
        self.assertEqual(r['configurations'][0]['declared_bindings']['d1_databases'], 1)
        self.assertEqual(r['configurations'][1]['declared_bindings']['r2_buckets'], 1)
        self.assertEqual(r['configurations'][1]['declared_bindings']['d1_databases'], 0)

    def test_redaction(self):
        r = s.inspect({'private/wrangler.json':None}, lambda p: '{"vars":{"API_TOKEN":"fake-secret-value"},"name":"private-agent"}')
        t = json.dumps(r)
        for v in ('fake-secret-value', 'private-agent', 'API_TOKEN', 'private/wrangler.json'):
            self.assertNotIn(v, t)
        self.assertIn('PLAINTEXT-VAR-REVIEW', t)
        self.assertFalse(r['recovery_certified'])

    def test_package_counts(self):
        files = {'package.json':None, 'wrangler.json':None, 'pnpm-lock.yaml':None}
        r = s.inspect(files, lambda p: '{"dependencies":{"example":"1"}}' if p == 'package.json' else '{}')
        self.assertEqual(r['packages'][0]['dependency_count'], 1)
        self.assertTrue(r['file_name_hints']['lockfile'])

    def test_incomplete_and_invalid(self):
        for r in (s.inspect({}, lambda p: ''), s.inspect({'wrangler.toml':None}, lambda p: 'broken'), s.inspect({'wrangler.json':None}, lambda p: '{}', True)):
            self.assertEqual(r['status'], 'INCOMPLETE')

    def test_remote_pin_and_blob(self):
        raw = b'{}'
        digest = hashlib.sha1(b'blob 2\0'+raw).hexdigest()
        pin, tree = 'a'*40, 'b'*40
        base = '/repos/example/agent'
        data = {base:{'private':False,'default_branch':'main'}, base+'/commits/main':{'sha':pin,'commit':{'tree':{'sha':tree}}},
                base+'/git/trees/'+tree+'?recursive=1':{'truncated':False,'tree':[{'type':'blob','mode':'100644','path':'wrangler.json','size':2,'sha':digest},{'type':'blob','mode':'120000','path':'linked/wrangler.toml'}]},
                base+'/git/blobs/'+digest:{'encoding':'base64','content':base64.b64encode(raw).decode()}}
        files, read, limited, actual = s.remote_inventory('https://github.com/example/agent', data.__getitem__)
        self.assertEqual(actual, pin)
        self.assertFalse(limited)
        self.assertEqual(list(files), ['wrangler.json'])
        self.assertEqual(read('wrangler.json'), '{}')
        data[base+'/git/blobs/'+digest]['content'] = base64.b64encode(b'[]').decode()
        with self.assertRaises(s.ScanError): read('wrangler.json')

    def test_private_repo_refused(self):
        with self.assertRaises(s.ScanError): s.remote_inventory('https://github.com/example/agent', lambda p: {'private':True,'default_branch':'main'})

    def test_local_symlink_and_no_secret_reads(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)/'repo'; root.mkdir()
            outside = Path(d)/'outside'; outside.write_text('SECRET')
            (root/'wrangler.toml').symlink_to(outside)
            (root/'wrangler.json').write_text('{}')
            (root/'.env').write_text('SECRET')
            (root/'node_modules').mkdir(); (root/'node_modules'/'wrangler.json').write_text('{}')
            files, read, limited, pin = s.local_inventory(root)
            self.assertNotIn('wrangler.toml', files)
            self.assertNotIn('node_modules/wrangler.json', files)
            with patch.object(s, 'get_json', side_effect=AssertionError('network')):
                r = s.inspect(files, read, limited, pin)
            self.assertNotIn('SECRET', json.dumps(r))
            self.assertEqual(len(r['configurations']), 1)

    def test_output_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); (root/'wrangler.json').write_text('{}'); out = root/'report.json'
            self.assertEqual(s.main(['--local',d,'--out',str(out)]), 0)
            before = out.read_bytes()
            self.assertEqual(s.main(['--local',d,'--out',str(out)]), 2)
            self.assertEqual(out.read_bytes(), before)
            self.assertEqual(out.stat().st_mode & 0o777, 0o600)

    def test_get_and_no_redirect(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self,*args): pass
            def read(self,n): return b'{}'
        with patch.object(s,'build_opener') as opener:
            opener.return_value.open.return_value = Response()
            s.get_json('/repos/example/agent')
            req = opener.return_value.open.call_args.args[0]
            self.assertEqual(req.get_method(),'GET')
            self.assertEqual(req.full_url,'https://api.github.com/repos/example/agent')
            self.assertIsNone(req.get_header('Authorization'))
        self.assertIsNone(s.NoRedirect().redirect_request(None,None,None,None,None,None))

if __name__ == '__main__': unittest.main()
