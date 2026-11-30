#!/usr/bin/env python3
"""Static Cloudflare repository readiness preview. Python 3.11+, standard library."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tomllib
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, ProxyHandler, build_opener

MAX_ENTRIES, MAX_FILES, MAX_FILE, MAX_RESPONSE = 20000, 30, 256 * 1024, 8 * 1024 * 1024
CONFIGS = {'wrangler.toml', 'wrangler.json', 'wrangler.jsonc'}
SKIP = {'.git', 'node_modules', '.venv', 'vendor', 'dist', 'build', '__pycache__'}
CF = 'https://developers.cloudflare.com/workers/wrangler/configuration/'
GH = 'https://docs.github.com/en/rest/git/trees'
SECRET = re.compile(r'password|secret|token|api[_-]?key|private[_-]?key', re.I)
STRING = r'("(?:\\.|[^"\\])*")'

class ScanError(Exception):
    pass

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def get_json(path):
    req = Request('https://api.github.com' + path, method='GET', headers={
        'Accept': 'application/vnd.github+json', 'User-Agent': 'ValueLogics-Agent-Readiness/0.1'})
    try:
        with build_opener(ProxyHandler({}), NoRedirect()).open(req, timeout=15) as res:
            raw = res.read(MAX_RESPONSE + 1)
        if len(raw) > MAX_RESPONSE:
            raise ScanError('GITHUB_RESPONSE_LIMIT')
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ScanError('GITHUB_RESPONSE_FORMAT')
        return data
    except HTTPError as exc:
        raise ScanError(f'GITHUB_HTTP_{exc.code}') from None
    except (URLError, OSError, ValueError, RecursionError):
        raise ScanError('GITHUB_CONNECTION_OR_FORMAT') from None

def repo_name(url):
    m = re.fullmatch(r'https://github\.com/([A-Za-z0-9-]{1,39})/([A-Za-z0-9_.-]{1,100})/?', url)
    if not m:
        raise ScanError('INVALID_GITHUB_URL')
    owner, name = m.groups()
    name = name.removesuffix('.git')
    if name in ('', '.', '..'):
        raise ScanError('INVALID_GITHUB_URL')
    return owner + '/' + name

def sha(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{40}', value):
        raise ScanError('INVALID_GIT_ID')
    return value

def eligible(path):
    p = PurePosixPath(path)
    return not p.is_absolute() and '..' not in p.parts and not SKIP.intersection(p.parts)

def remote_inventory(url, fetch=get_json):
    base = '/repos/' + repo_name(url)
    meta = fetch(base)
    if meta.get('private') is not False or not isinstance(meta.get('default_branch'), str):
        raise ScanError('PUBLIC_REPOSITORY_REQUIRED')
    commit = fetch(base + '/commits/' + quote(meta['default_branch'], safe=''))
    pin = sha(commit['sha'])
    tree_id = sha(commit['commit']['tree']['sha'])
    tree = fetch(base + '/git/trees/' + tree_id + '?recursive=1')
    entries = tree['tree']
    limited = tree.get('truncated') is not False or len(entries) > MAX_ENTRIES
    files = {e['path']: e for e in entries[:MAX_ENTRIES] if e.get('type') == 'blob'
             and e.get('mode') in ('100644', '100755') and eligible(e['path'])}
    def read(path):
        e = files[path]
        size = e.get('size')
        if type(size) is not int or not 0 <= size <= MAX_FILE:
            raise ScanError('FILE_SIZE_LIMIT')
        digest = sha(e['sha'])
        blob = fetch(base + '/git/blobs/' + digest)
        if blob.get('encoding') != 'base64':
            raise ScanError('BLOB_FORMAT')
        raw = base64.b64decode(''.join(blob['content'].split()), validate=True)
        if len(raw) != size or hashlib.sha1(b'blob ' + str(size).encode() + b'\0' + raw).hexdigest() != digest:
            raise ScanError('BLOB_INTEGRITY')
        return raw.decode('utf-8')
    return files, read, limited, pin

def local_inventory(path):
    root = Path(path).resolve(strict=True)
    if not root.is_dir():
        raise ScanError('LOCAL_DIRECTORY_REQUIRED')
    files, limited, count = {}, False, 0
    errors = []
    for folder, dirs, names in os.walk(root, followlinks=False, onerror=errors.append):
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not (Path(folder)/d).is_symlink())
        count += len(dirs) + len(names)
        if count > MAX_ENTRIES:
            limited = True
            break
        for name in sorted(names):
            p = Path(folder)/name
            if not p.is_symlink() and p.is_file():
                files[p.relative_to(root).as_posix()] = p
    def read(path):
        p = files[path]
        if any(q.is_symlink() for q in (p, *p.parents) if q != root and root in q.parents):
            raise ScanError('SYMLINK_REFUSED')
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE:
                raise ScanError('FILE_SIZE_OR_TYPE_LIMIT')
            raw = f.read(MAX_FILE + 1)
        if len(raw) > MAX_FILE:
            raise ScanError('FILE_SIZE_LIMIT')
        return raw.decode('utf-8')
    return files, read, limited or bool(errors), None

def unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ScanError('DUPLICATE_JSON_KEY')
        result[k] = v
    return result

def parse(text, name):
    if name.endswith('.toml'):
        obj = tomllib.loads(text)
    else:
        if name.endswith('.jsonc'):
            text = re.sub(STRING + r'|//[^\r\n]*|/\*[\s\S]*?\*/', lambda m: m.group(1) or ' ', text)
            text = re.sub(STRING + r'|,(?=\s*[}\]])', lambda m: m.group(1) or '', text)
        obj = json.loads(text, object_pairs_hook=unique)
    if not isinstance(obj, dict):
        raise ScanError('OBJECT_REQUIRED')
    return obj

def inspect(files, read, limited=False, commit=None):
    report = {'schema': 'valuevault.repo_readiness.v0.1', 'status': 'STATIC_INVENTORY_NOT_CERTIFIED',
              'commit': commit, 'configurations': [], 'findings': [], 'packages': [],
              'runtime_verified': False, 'recovery_certified': False, 'clone_certified': False,
              'migration_certified': False}
    def finding(code, status, advice, alias=None, docs=CF):
        report['findings'].append({'code': code, 'status': status, 'scope': alias,
                                   'recommendation': advice, 'documentation': docs})
        if status == 'UNVERIFIED':
            report['status'] = 'INCOMPLETE'
    paths = sorted(files)
    config = [p for p in paths if PurePosixPath(p).name in CONFIGS]
    package = [p for p in paths if PurePosixPath(p).name == 'package.json']
    candidates = config + package
    if limited or len(candidates) > MAX_FILES:
        finding('SCAN-LIMIT', 'UNVERIFIED', 'Inventory limits reached; narrow the scope or inspect locally.', docs=GH)
    if not config:
        finding('CONFIG-NOT-LOCATED', 'UNVERIFIED', 'No standard Wrangler configuration located; check custom configuration paths.')
    for i, p in enumerate(candidates[:MAX_FILES], 1):
        alias = 'file ' + str(i)
        try:
            obj = parse(read(p), p)
            if p in package:
                deps = obj.get('dependencies', {})
                dev = obj.get('devDependencies', {})
                if not isinstance(deps, dict) or not isinstance(dev, dict):
                    raise ScanError('PACKAGE_FORMAT')
                report['packages'].append({'alias': alias, 'dependency_count': len(deps), 'dev_dependency_count': len(dev)})
                continue
            env = obj.get('env', {})
            if not isinstance(env, dict) or any(not isinstance(v, dict) for v in env.values()):
                raise ScanError('ENV_FORMAT')
            contexts = [('root', obj)] + [('environment '+str(j), v) for j, v in enumerate(env.values(), 1)]
            for scope, v in contexts:
                counts = {}
                for key in ('d1_databases', 'kv_namespaces', 'r2_buckets', 'services', 'vectorize', 'workflows', 'hyperdrive', 'containers'):
                    value = v.get(key, [])
                    if not isinstance(value, list) or any(not isinstance(x, dict) for x in value):
                        raise ScanError('BINDING_FORMAT')
                    counts[key] = len(value)
                for key, subkeys in (('durable_objects', ('bindings',)), ('queues', ('producers', 'consumers'))):
                    value = v.get(key, {})
                    if not isinstance(value, dict):
                        raise ScanError('BINDING_FORMAT')
                    for sub in subkeys:
                        entries = value.get(sub, [])
                        if not isinstance(entries, list) or any(not isinstance(x, dict) for x in entries):
                            raise ScanError('BINDING_FORMAT')
                        counts[key+'.'+sub] = len(entries)
                variables = v.get('vars', {})
                if not isinstance(variables, dict):
                    raise ScanError('VARS_FORMAT')
                entry = {'alias': alias, 'scope': scope, 'declared_bindings': counts,
                         'variable_count': len(variables), 'lifecycle_declaration': bool(v.get('migrations') or v.get('exports'))}
                report['configurations'].append(entry)
                if any(SECRET.search(k) for k in variables):
                    finding('PLAINTEXT-VAR-REVIEW', 'REVIEW', 'Inspect credential-like variable names privately; use managed secrets where appropriate.', alias,
                            'https://developers.cloudflare.com/workers/configuration/secrets/')
                if counts['durable_objects.bindings']:
                    finding('STATE-PORTABILITY', 'REVIEW', 'Verify state capture and destination lifecycle separately; declarations do not prove portability.', alias)
                if scope == 'root' and not v.get('compatibility_date'):
                    finding('COMPATIBILITY-DATE', 'REVIEW', 'Check effective compatibility date in deployment configuration.', alias)
        except (ScanError, OSError, ValueError, KeyError, TypeError, RecursionError):
            finding('FILE-UNVERIFIED', 'UNVERIFIED', 'A selected configuration or package could not be safely read or parsed; inspect it locally.', alias)
    report['file_name_hints'] = {'lockfile': any(PurePosixPath(p).name in ('package-lock.json','pnpm-lock.yaml','yarn.lock','bun.lock','bun.lockb') for p in paths),
        'migration_sql': any('migration' in p.lower() and p.endswith('.sql') for p in paths),
        'backup_or_recovery': any(re.search(r'backup|restore|recovery', PurePosixPath(p).name, re.I) for p in paths)}
    if not report['file_name_hints']['backup_or_recovery']:
        finding('RECOVERY-EVIDENCE-NOT-LOCATED', 'REVIEW', 'No backup/recovery filename hint found; locate actual procedures and verify isolated restore.')
    finding('RUNTIME-NOT-ASSESSED', 'REVIEW', 'Connect the authorized live Cloudflare assessment to verify deployed resources, credentials and policies.')
    return report

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--repo', help='Public https://github.com/OWNER/REPO URL; no credentials')
    source.add_argument('--local', help='Local checkout you are authorized to inspect; no network')
    parser.add_argument('--out', required=True, type=Path, help='New JSON output file')
    args = parser.parse_args(argv)
    try:
        files, read, limited, pin = remote_inventory(args.repo) if args.repo else local_inventory(args.local)
        report = inspect(files, read, limited, pin)
    except (ScanError, OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        code = str(exc) if isinstance(exc, ScanError) else 'SOURCE_UNVERIFIED'
        report = {'schema': 'valuevault.repo_readiness.v0.1', 'status': 'INCOMPLETE', 'runtime_verified': False,
                  'recovery_certified': False, 'clone_certified': False, 'migration_certified': False,
                  'findings': [{'code': code, 'status': 'UNVERIFIED', 'recommendation': 'Check source URL, access and API limits; use authorized local mode if appropriate.', 'documentation': GH}]}
    try:
        fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2)
            f.write('\n')
    except OSError:
        print('OUTPUT_REFUSED: choose a new writable output file', file=sys.stderr)
        return 2
    print(report['status'])
    return 2 if report['status'] == 'INCOMPLETE' else 0

if __name__ == '__main__':
    sys.exit(main())
