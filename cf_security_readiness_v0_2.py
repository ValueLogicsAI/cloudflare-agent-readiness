#!/usr/bin/env python3
"""ValueVault internal Cloudflare security readiness audit v0.2. GET-only.
No external dependencies. No raw API bodies, secret values or token IDs in reports. Internal resource aliases are excluded from the optional trainer export.
"""
import argparse, datetime as dt, getpass, json, os, re, sys
from pathlib import Path
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode

BASE = 'https://api.cloudflare.com/client/v4'
DOC = 'https://developers.cloudflare.com/'
PERMS = DOC + 'fundamentals/api/reference/permissions/'
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs): return None

class Audit:
    def __init__(self, token, account):
        self.token, self.account = token, account
        self.opener = build_opener(NoRedirect())
        self.checks, self.findings = [], []
        self.local_resource_map = {}
    def finding(self, code, status, area, action, doc=PERMS):
        self.findings.append(dict(code=code,status=status,area=area,recommendation=action,documentation=doc))
    def get(self, path, label, params=None):
        url=BASE+path+('?' + urlencode(params) if params else '')
        req=Request(url, headers={'Authorization':'Bearer '+self.token,'Accept':'application/json'},method='GET')
        status=None; errors=[]
        try:
            with self.opener.open(req,timeout=25) as res:
                status=res.status; raw=res.read(8*1024*1024+1)
            if len(raw)>8*1024*1024: raise ValueError('response too large')
            body=json.loads(raw)
            if not isinstance(body,dict) or body.get('success') is not True or 'result' not in body:
                errors=[e.get('code') for e in (body.get('errors') or []) if isinstance(e,dict) and isinstance(e.get('code'),int)] if isinstance(body,dict) else []
                raise ValueError('invalid envelope')
            self.checks.append(dict(check=label,status='READ_OK',http=status))
            return body
        except HTTPError as exc:
            status=exc.code
            try:
                b=json.loads(exc.read(65536)); errors=[e['code'] for e in (b.get('errors') or []) if isinstance(e,dict) and isinstance(e.get('code'),int)]
            except Exception: pass
        except (URLError,TimeoutError,ValueError,OSError,TypeError,AttributeError): pass
        state='BLOCKED' if status in (401,403) else 'UNVERIFIED'
        self.checks.append(dict(check=label,status=state,http=status,cloudflare_codes=errors))
        self.finding('CF-READ-'+str(len(self.checks)),state,label,'Check the exact endpoint, token type, account scope and required read permission. Preserve HTTP and Cloudflare error codes. Do not add write permissions to resolve a read failure.' if status in (401,403) else 'Inspect connectivity, endpoint support, rate limits or API response format; retry only under authorization.')
        return None
    def listing(self,path,label,params=None,wrapper=None,mode='page'):
        # Endpoint-specific pagination. Never treat an incomplete list as absence.
        rows=[]; cursor=None; seen=set(); page=1; previous_page=None
        for _ in range(100):
            p=dict(params or {})
            if mode!='single': p['per_page']=50
            if mode=='page': p['page']=page
            if cursor: p['cursor']=cursor
            body=self.get(path,label,p)
            if body is None: return None
            result=body['result']; info=body.get('result_info') or {}
            if not isinstance(info,dict): break
            if wrapper and isinstance(result,dict): result=result.get(wrapper)
            if not isinstance(result,list) or not all(isinstance(x,dict) for x in result): break
            # Detect an endpoint ignoring pagination rather than count duplicate pages.
            fingerprint=json.dumps(result,sort_keys=True)
            if result and fingerprint==previous_page: break
            previous_page=fingerprint
            rows.extend(result)
            cursors=info.get('cursors') or {}
            nxt=info.get('cursor') or info.get('next_cursor') or (cursors.get('after') if isinstance(cursors,dict) else None)
            if nxt:
                if mode!='cursor' or not isinstance(nxt,str) or nxt in seen: break
                seen.add(nxt); cursor=nxt; continue
            if info.get('is_truncated'): break
            total=info.get('total_pages'); count=info.get('total_count')
            if mode=='page':
                if (isinstance(total,int) and page<total) or (isinstance(count,int) and len(rows)<count):
                    if not result: break
                    page+=1; continue
                if total is None and count is None and len(result)>=50:
                    page+=1; continue
            elif isinstance(count,int) and len(rows)<count: break
            return rows
        self.finding('CF-PAGINATION','UNVERIFIED',label,'Inventory completeness not established; reconcile pagination before relying on absence.')
        return None

    def inspect_token_policy(self, verify, token_type):
        ident=verify.get('id')
        if not isinstance(ident,str) or not re.fullmatch(r'[0-9a-fA-F]{32}',ident):
            self.finding('CF-TOKEN-ID','UNVERIFIED','Token policy','Token identifier not available from verification; inspect policy in the dashboard.'); return
        prefix='/accounts/'+self.account+'/tokens/' if token_type=='account' else '/user/tokens/'
        body=self.get(prefix+ident,'current token policy metadata')
        if not body or not isinstance(body['result'],dict): return
        token=body['result']; policies=token.get('policies')
        if token.get('id')!=ident or not isinstance(policies,list) or not policies:
            self.finding('CF-TOKEN-POLICY-SHAPE','UNVERIFIED','Token policy','Token policy identity or policy list could not be established.'); return
        for policy in policies:
            if not isinstance(policy,dict) or policy.get('effect')!='allow': continue
            groups=policy.get('permission_groups') or []
            if not isinstance(groups,list): continue
            names=[str(g.get('name','')) for g in groups if isinstance(g,dict)]
            if any(re.search(r'\b(write|edit|admin|editor|revoke|provisioning|run)\b',n,re.I) for n in names):
                self.finding('CF-TOKEN-WRITE-GRANT','REVIEW','Token policy','An allow policy includes a permission name suggesting mutation or elevated access. Compare to intended read-only role; deny rules and resource restrictions must also be evaluated.')
            if any(not n for n in names):
                self.finding('CF-TOKEN-GROUP-UNKNOWN','UNVERIFIED','Token policy','One or more permission group names were unavailable; resolve IDs against the official permission catalog privately.')
            resources=policy.get('resources')
            if isinstance(resources,dict) and any(str(k).endswith('.*') for k in resources):
                self.finding('CF-TOKEN-WILDCARD','REVIEW','Token policy','A resource selector contains a wildcard. Review whether the token is restricted to the intended account and zones; a wildcard can be valid for some account-scoped policies.')
        if not token.get('expires_on'):
            self.finding('CF-TOKEN-EXPIRY','REVIEW','Token policy','No expiry was returned. Confirm whether a bounded lifetime or governed rotation policy is appropriate.')
        condition=token.get('condition') or {}
        if not isinstance(condition,dict) or not condition.get('request_ip'):
            self.finding('CF-TOKEN-IP','REVIEW','Token policy','No IP restriction was returned. Consider fixed-source restrictions where operationally appropriate; do not disrupt dynamic clients.')
        self.finding('CF-TOKEN-POLICY-BASELINE','UNVERIFIED','Token policy','Policy metadata was read; compare effective grants, denies, resources and expiry against the owner-approved permission baseline. Metadata inspection alone does not prove least privilege.')

def run(a, args):
    root='/accounts/'+a.account
    verify=a.get(root+'/tokens/verify' if args.token_type=='account' else '/user/tokens/verify','token verification')
    if not verify or not isinstance(verify['result'],dict) or verify['result'].get('status')!='active':
        a.finding('CF-TOKEN-ACTIVE','BLOCKED','Token','Verify token type, validity and account identity in the dashboard before continuing.'); return {}
    account=a.get(root,'account identity')
    if not account or not isinstance(account['result'],dict) or str(account['result'].get('id','')).lower()!=a.account.lower():
        a.finding('CF-ACCOUNT-IDENTITY','BLOCKED','Account','Returned account identity does not match the selected account. Stop without inspecting resources.'); return {}
    if getattr(args,'inspect_token_policy',False): a.inspect_token_policy(verify['result'],args.token_type)
    else: a.finding('CF-TOKEN-SCOPE','UNVERIFIED','Token policy','Successful reads do not prove least privilege. Review effective policy in the dashboard; optional current-token metadata review requires a separately authorized token-read permission.')
    inv={}; lists={}
    for name,path,wrapper,mode in [('workers','/workers/scripts',None,'single'),('d1','/d1/database',None,'page'),('kv','/storage/kv/namespaces',None,'page'),('r2','/r2/buckets','buckets','cursor'),('pages','/pages/projects',None,'page'),('access','/access/apps',None,'page'),('account_rulesets','/rulesets',None,'cursor')]:
        rows=a.listing(root+path,name,wrapper=wrapper,mode=mode); lists[name]=rows; inv[name]={'count':len(rows) if rows is not None else None,'status':'DISCOVERED' if rows is not None else 'UNVERIFIED'}
    workers=lists['workers']; names={x.get('id') for x in workers or [] if isinstance(x.get('id'),str)}
    targets=args.worker or sorted(names)
    inv['workers_inspected']=[]
    for i,name in enumerate(targets,1):
        label=f'worker {i}' # avoid leaking private script names in shareable findings
        if workers is not None and name not in names:
            a.finding('CF-WORKER-NOT-LISTED','UNVERIFIED',label,'Requested Worker not found in accessible inventory; confirm scope and name.'); continue
        if not re.fullmatch(r'[A-Za-z0-9_-]+',name):
            a.finding('CF-WORKER-NAME','UNVERIFIED',label,'Worker name cannot be safely used as a path segment.'); continue
        a.local_resource_map[label]={'worker_name':name}
        path=root+'/workers/scripts/'+quote(name,safe='')
        settings=a.get(path+'/settings',label+' settings'); secrets=a.get(path+'/secrets',label+' secret metadata'); deployments=a.get(path+'/deployments',label+' deployments')
        item={'worker':label,'settings_read':settings is not None,'secret_metadata_read':secrets is not None,'deployments_read':deployments is not None}
        if settings and isinstance(settings['result'],dict):
            b=settings['result'].get('bindings'); item['binding_count']=len(b) if isinstance(b,list) else None
            if isinstance(b,list):
                item['binding_types']=sorted({v['type'] for v in b if isinstance(v,dict) and isinstance(v.get('type'),str) and re.fullmatch(r'[a-zA-Z0-9_]{1,64}',v['type'])})
                for binding in b:
                    if not isinstance(binding,dict): continue
                    kind=binding.get('type')
                    match={'d1':('d1','id','uuid'),'kv_namespace':('kv','namespace_id','id'),'r2_bucket':('r2','bucket_name','name'),'service':('workers','service','id')}.get(kind)
                    if match:
                        resource,field,key=match; value=binding.get(field)
                        if lists[resource] is not None and isinstance(value,str) and not any(x.get(key)==value for x in lists[resource]):
                            a.finding('CF-BINDING-UNRESOLVED','REVIEW',label+' '+kind,'Binding target not present in accessible inventory. Check environment, account and dependency mapping; absence is not proof of deletion.')
                    if kind=='plain_text' and re.search(r'(secret|password|token|api.?key|credential)',str(binding.get('name','')),re.I):
                        a.finding('CF-PLAINTEXT-CREDENTIAL-NAME','REVIEW',label,'A plain-text binding has a credential-like name. Inspect privately; if sensitive, move to managed secrets through an approved change. Do not print its value.',DOC+'workers/configuration/secrets/')
            else: a.finding('CF-BINDINGS-UNKNOWN','UNVERIFIED',label,'Binding metadata unavailable; verify dependencies in deployment manifest.')
        if secrets and isinstance(secrets['result'],list): item['secret_count']=len(secrets['result'])
        inv['workers_inspected'].append(item)
    for i,app in enumerate(lists['access'] or [],1):
        ident=app.get('id')
        if not isinstance(ident,str) or not re.fullmatch(r'[A-Za-z0-9_-]+',ident):
            a.finding('CF-ACCESS-ID','UNVERIFIED',f'access app {i}','Application identity unavailable.'); continue
        a.local_resource_map[f'access app {i}']={'access_application_id':ident}
        rows=a.listing(root+'/access/apps/'+quote(ident,safe='')+'/policies',f'access app {i} policies')
        if rows==[]: a.finding('CF-ACCESS-NO-POLICIES','REVIEW',f'access app {i}','No application policies returned. Verify intended access restrictions and reusable policies.')
        for policy in rows or []:
            if policy.get('decision')=='bypass': a.finding('CF-ACCESS-BYPASS','REVIEW',f'access app {i}','Review bypass policy against approved public/private route intent. Do not change it automatically.',DOC+'cloudflare-one/access-controls/policies/')
    if not args.zone: a.finding('CF-ZONES-NOT-SCANNED','UNVERIFIED','Zone security','No zone IDs supplied. DNS, zone rulesets, routes and SSL were not assessed.')
    for i,zone in enumerate(args.zone,1):
        z='/zones/'+zone; label=f'zone {i}'
        zone_data=a.get(z,label+' identity')
        if not zone_data or not isinstance(zone_data['result'],dict) or (zone_data['result'].get('account') or {}).get('id')!=a.account:
            a.finding('CF-ZONE-SCOPE','BLOCKED',label,'Zone ownership not established for selected account; no zone checks performed.'); continue
        a.local_resource_map[label]={'zone_id':zone}
        for area,path,mode in [('WAF rulesets','/rulesets','cursor'),('DNS records','/dns_records','page'),('Worker routes','/workers/routes','single')]:
            rows=a.listing(z+path,label+' '+area,mode=mode); inv[label+' '+area]={'count':len(rows) if rows is not None else None,'status':'DISCOVERED' if rows is not None else 'UNVERIFIED'}
        ssl=a.get(z+'/settings/ssl',label+' SSL mode')
        if ssl and isinstance(ssl['result'],dict) and ssl['result'].get('value') in ('off','flexible'):
            a.finding('CF-SSL-MODE','REVIEW',label,'Review origin TLS and certificate readiness; prefer Full (strict) where supported. Do not change automatically.',DOC+'ssl/origin-configuration/ssl-modes/')
    a.finding('CF-WAF-POLICY','UNVERIFIED','WAF','Ruleset inventory is not a policy effectiveness test. Review enabled rules, exceptions and public/private routes against the approved security baseline.')
    for code,area,action in [('CF-RECOVERY','Recovery','Compare resources, secret references and runtime bindings to sealed backup manifests; require an isolated restore test.'),('CF-CLONE','Cloning','Map destination IDs, service dependencies and credential re-provisioning; test isolated clone.'),('CF-MIGRATE','Migration','Reconcile destination runtime support, dependencies and authorized credentials; prove functional parity.'),('CF-403','Preview authorization','Read-only checks do not prove preview-session write authorization. Compare OAuth versus token policy, account and endpoint; no preview upload attempted.'),('CF-EXTERNAL','External security','Review external OAuth/MCP/API credentials, encryption key recovery, tenant isolation and intended public routes separately.')]:
        a.finding(code,'UNVERIFIED',area,action)
    return inv

def write_private(path,report):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
    with os.fdopen(fd,'w') as f: json.dump(report,f,indent=2); f.write('\n')

def trainer_export(report):
    # Deliberately excludes account ID, alias map, counts and runtime resource names.
    # No transmission. Human reviews and supplies this file to approved knowledge tool.
    return {'schema':'valuevault.security.findings.v0.2','assessment_status':report['status'],
            'findings':report['findings'],
            'failed_reads':[c for c in report['checks'] if c['status']!='READ_OK'],
            'instruction':'Explain each finding using current official Cloudflare documentation and approved ValueLogics guidance. Cite sources. Distinguish observed facts from unverified items. Suggest read-only verification first; never change configuration or request secrets.'}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--account',required=True); p.add_argument('--token-type',choices=['user','account'],required=True)
    p.add_argument('--worker',action='append',default=[]); p.add_argument('--zone',action='append',default=[])
    p.add_argument('--out',type=Path,required=True); p.add_argument('--trainer-out',type=Path)
    p.add_argument('--inspect-token-policy',action='store_true',help='Optional current-token details read; requires separately approved read permission')
    args=p.parse_args()
    if not all(re.fullmatch(r'[0-9a-fA-F]{32}',v) for v in [args.account,*args.zone]): p.error('account and zone IDs must be 32 hex characters')
    if any(not re.fullmatch(r'[A-Za-z0-9_-]+',v) for v in args.worker): p.error('invalid Worker name')
    for path in (args.out,args.trainer_out):
        if path is not None and (not path.is_absolute() or not path.parent.is_dir() or path.exists() or path.is_symlink()): p.error('use new absolute output paths in existing authorized directories')
    if args.trainer_out==args.out: p.error('use distinct report paths')
    token=os.environ.get('CLOUDFLARE_API_TOKEN')
    if not token:
        if not sys.stdin.isatty(): p.error('interactive terminal or securely injected CLOUDFLARE_API_TOKEN required')
        token=getpass.getpass('Read-only Cloudflare API token: ')
    if not token or any(c.isspace() for c in token): p.error('invalid token input')
    a=Audit(token,args.account); inv=run(a,args)
    incomplete=not inv or any(c['status']!='READ_OK' for c in a.checks) or any(f['status']=='BLOCKED' or f['code']=='CF-PAGINATION' for f in a.findings)
    report={'version':'0.2.0','generated_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
            'status':'INCOMPLETE' if incomplete else 'READ_ONLY_INVENTORY_NOT_CERTIFIED',
            'account_suffix':args.account[-4:],'local_resource_map':a.local_resource_map,
            'inventory':inv,'checks':a.checks,'findings':a.findings,
            'recovery_certified':False,'clone_certified':False,'migration_certified':False}
    write_private(args.out,report)
    if args.trainer_out: write_private(args.trainer_out,trainer_export(report))
    print('Report written:',args.out,'|',report['status']); return 2 if incomplete else 0
if __name__=='__main__': sys.exit(main())
