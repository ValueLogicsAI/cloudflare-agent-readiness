"""Offline synthetic tests only; no Cloudflare requests or credentials."""
import importlib.util, io, json, tempfile, unittest
from pathlib import Path
from types import SimpleNamespace
from urllib.error import HTTPError

spec = importlib.util.spec_from_file_location('audit',Path(__file__).with_name('cf_security_readiness_v0_2.py'))
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
ACCOUNT='a'*32
OTHER='b'*32
TOKEN_ID='c'*32
SECRET='synthetic-confidential-value-DO-NOT-EXPORT'

class Response(io.BytesIO):
    status=200

def envelope(result, **kw): return {'success':True,'result':result,**kw}

class FakeOpener:
    def __init__(self, result): self.result=result; self.requests=[]
    def open(self,request,timeout):
        self.requests.append(request)
        if isinstance(self.result,Exception): raise self.result
        return Response(json.dumps(self.result).encode())

class FakeAudit(m.Audit):
    def __init__(self, responses):
        super().__init__('synthetic-test-input',ACCOUNT)
        self.responses=responses; self.calls=[]
    def get(self,path,label,params=None):
        self.calls.append((path,params))
        value=self.responses.get(path,envelope([]))
        if callable(value): value=value(params or {})
        if value is not None: self.checks.append({'check':label,'status':'READ_OK','http':200})
        return value

def args(**kw): return SimpleNamespace(**dict({'token_type':'account','worker':[],'zone':[],'inspect_token_policy':False},**kw))

class Tests(unittest.TestCase):
    def test_get_only(self):
        a=m.Audit('synthetic-test-input',ACCOUNT); a.opener=FakeOpener(envelope([]))
        a.get('/accounts/'+ACCOUNT,'sample')
        req=a.opener.requests[0]; self.assertEqual(req.get_method(),'GET'); self.assertTrue(req.full_url.startswith(m.BASE+'/'))
        self.assertNotIn('synthetic-test-input',json.dumps(a.checks))
    def test_http_403_codes_only(self):
        a=m.Audit('synthetic-test-input',ACCOUNT)
        a.opener=FakeOpener(HTTPError(m.BASE,403,'Denied',{},io.BytesIO(json.dumps({'errors':[{'code':9109,'message':SECRET}]}).encode())))
        self.assertIsNone(a.get('/accounts/'+ACCOUNT,'sample'))
        self.assertEqual(a.checks[0]['cloudflare_codes'],[9109]); self.assertEqual(a.checks[0]['status'],'BLOCKED')
        self.assertNotIn(SECRET,json.dumps(a.checks+a.findings))
    def test_no_redirect(self): self.assertIsNone(m.NoRedirect().redirect_request(None,None,302,'',{},'https://example.com'))
    def test_wrong_account_stops(self):
        a=FakeAudit({'/accounts/'+ACCOUNT+'/tokens/verify':envelope({'status':'active','id':TOKEN_ID}),'/accounts/'+ACCOUNT:envelope({'id':OTHER})})
        self.assertEqual(m.run(a,args()),{}); self.assertEqual(len(a.calls),2)
    def test_inactive_token_stops(self):
        a=FakeAudit({'/accounts/'+ACCOUNT+'/tokens/verify':envelope({'status':'expired'})})
        self.assertEqual(m.run(a,args()),{}); self.assertEqual(len(a.calls),1)
    def test_policy_review(self):
        a=FakeAudit({'/accounts/'+ACCOUNT+'/tokens/'+TOKEN_ID:envelope({'id':TOKEN_ID,'policies':[{'effect':'allow','permission_groups':[{'name':'Workers Scripts Write'}],'resources':{'com.cloudflare.api.account.*':'*'}}]})})
        a.inspect_token_policy({'id':TOKEN_ID},'account'); codes={f['code'] for f in a.findings}
        self.assertIn('CF-TOKEN-WRITE-GRANT',codes); self.assertIn('CF-TOKEN-WILDCARD',codes); self.assertNotIn(TOKEN_ID,json.dumps(a.findings))
    def test_page_pagination(self):
        a=FakeAudit({'/list':lambda p:envelope([{'id':str(p['page'])}],result_info={'total_pages':2,'total_count':2})})
        self.assertEqual(len(a.listing('/list','list')),2)
    def test_cursor_pagination(self):
        a=FakeAudit({'/list':lambda p:envelope([{'id':'2'}] if p.get('cursor') else [{'id':'1'}],result_info={} if p.get('cursor') else {'cursors':{'after':'second'}})})
        self.assertEqual(len(a.listing('/list','list',mode='cursor')),2); self.assertNotIn('page',a.calls[0][1])
    def test_repeated_page_is_not_complete(self):
        a=FakeAudit({'/list':envelope([{'id':'same'}],result_info={'total_count':2})})
        self.assertIsNone(a.listing('/list','list'))
    def test_secret_redaction_and_missing_binding(self):
        root='/accounts/'+ACCOUNT; worker=root+'/workers/scripts/example-worker'
        a=FakeAudit({root+'/tokens/verify':envelope({'status':'active','id':TOKEN_ID}),root:envelope({'id':ACCOUNT}),root+'/workers/scripts':envelope([{'id':'example-worker'}]),worker+'/settings':envelope({'bindings':[{'type':'plain_text','name':'API_KEY','text':SECRET},{'type':'d1','id':'not-listed'}]}),worker+'/secrets':envelope([{'name':'PRIVATE_SECRET_NAME','type':'secret_text'}]),root+'/r2/buckets':envelope({'buckets':[]})})
        inv=m.run(a,args()); codes={f['code'] for f in a.findings}
        self.assertIn('CF-PLAINTEXT-CREDENTIAL-NAME',codes); self.assertIn('CF-BINDING-UNRESOLVED',codes)
        report={'status':'READ_ONLY_INVENTORY_NOT_CERTIFIED','findings':a.findings,'checks':a.checks,'inventory':inv,'local_resource_map':a.local_resource_map}
        self.assertNotIn(SECRET,json.dumps(report)); self.assertNotIn('PRIVATE_SECRET_NAME',json.dumps(report))
        redacted=json.dumps(m.trainer_export(report)); self.assertNotIn('example-worker',redacted); self.assertNotIn(ACCOUNT,redacted)
    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'result.json'; m.write_private(p,{'a':1})
            with self.assertRaises(FileExistsError): m.write_private(p,{'a':2})
            self.assertEqual(json.loads(p.read_text()),{'a':1}); self.assertEqual(p.stat().st_mode&0o777,0o600)

if __name__=='__main__': unittest.main(verbosity=2)
