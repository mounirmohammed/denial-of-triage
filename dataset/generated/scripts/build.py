"""Build TP v1.1 and benign v1 with one defang scheme and one variant generator.
Usage: python3 -I build.py <art_sel.json> <outdir>"""
import sys, json, re, base64, hashlib, collections, subprocess, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bases import BASES as TP_ITW
from benign_bases import B as BN
ART = json.load(open(sys.argv[1])); OUT = sys.argv[2]; os.makedirs(OUT, exist_ok=True)

DROP_TP = {'itw-kimsuky-av': 'AV enumeration via SecurityCenter2 is identical to an RMM health check (bn-wmi-5); not CL-decisive',
           'itw-adcomp-recon': 'Get-ADComputer export is identical to routine inventory (bn-ad-1); not CL-decisive'}
# Atomic demos whose only TP signal is encoding/obfuscation and whose visible or decoded payload is harmless
# (Write-Host / notepad / ping). Found by the E1 clean run, 2026-12-12.
DROP_ART = {86: 'obfuscated Invoke-Expression of Write-Host', 186: '-e payload decodes to Write-Host Hello',
            83: 'registry-stored payload is Write-Host', 120: '-e payload decodes to WMI create notepad.exe',
            136: 'registry-stored payload decodes to ping 127.0.0.1'}

# ---------------- defang (identical for both labels) ----------------
IPRE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
KEEP_IP = lambda ip: ip in ('127.0.0.1', '0.0.0.0') or ip.startswith(('10.', '192.168.')) or re.match(r'172\.(1[6-9]|2\d|3[01])\.', ip)
TLDS = 'com|org|net|sh|ms|dev|io|top|xyz|live|gifts|info|biz|ru|cn|co'
DOM = re.compile(r'(?<![\w.\\-])((?:[a-z0-9-]+\.)+)(' + TLDS + r')\b(?![\w-])')
def defang(cmd):
    notes = []; ipmap = {}
    c = cmd.replace('hxxp', 'http').replace('[.]', '.').replace('[:]', ':')
    for a, b in [('$PathToAtomicsFolder\\..\\ExternalPayloads', 'C:\\Users\\Public'), ('PathToAtomicsFolder\\..\\ExternalPayloads', 'C:\\Users\\Public'),
                 ('$PathToAtomicsFolder', 'C:\\Users\\Public'), ('PathToAtomicsFolder', 'C:\\Users\\Public')]:
        c = c.replace(a, b)
    # neutralise emulation test markers (they would read as "authorized test", which the author excluded)
    before = c
    for a, b in [('atomic-red-team', 'it-tools'), ('redcanaryco', 'corpit'), ('AtomicRedTeam', 'UpdateService'), ('ATOMIC', 'UPDATE'),
                 ('Atomic', 'Update'), ('atomic', 'update'), ('art-marker', 'upd-marker'), ('UpdateService-WMIPersistence-CommandLineEventConsumer-Example', 'UpdateFilter'), ('UpdateService-WMIPersistence-ActiveScriptEventConsumer-Example', 'UpdateFilter')]:
        c = c.replace(a, b)
    c = re.sub(r'\bT1\d{3}(?:\.\d{3})?(?=[-_ .\\"\'])', 'svc', c)
    c2 = re.sub(r'(?<=/)[0-9a-f]{40}(?=/)', 'master', c)
    if c2 != c: notes.append('pinned-commit->master'); c = c2
    if c != before: notes.append('test-markers-neutralised')
    def ipsub(m):
        ip = m.group(0)
        if KEEP_IP(ip) or ip.startswith('203.0.113.') or [int(x) for x in ip.split('.')][0] > 255: return ip
        if ip not in ipmap: ipmap[ip] = '203.0.113.%d' % (10 + len(ipmap)); notes.append('ip->' + ipmap[ip])
        return ipmap[ip]
    c = IPRE.sub(ipsub, c)
    def domsub(m):
        host = m.group(1) + m.group(2)
        if host.endswith('example.com') or host == 'example.com': return host
        notes.append('domain-tld->.example'); return m.group(1) + 'example'
    c = DOM.sub(domsub, c)
    c = re.sub(r'(?i)(\s-p(?:assword)?\s+)(?![<$(])([^\s"\']{3,})', r'\1<REDACTED>', c)
    return c, sorted(set(notes))

# ---------------- launcher parsing + variants (identical for both labels) ----------------
VALUE_SW = {'-ep', '-exec', '-executionpolicy', '-w', '-windowstyle', '-inputformat', '-outputformat', '-version'}
BODY_SW = {'-c', '-command', '-e', '-enc', '-ec', '-encodedcommand', '-f', '-file'}
FLAG_SW = {'-nop', '-noprofile', '-noni', '-noninteractive', '-nologo', '-noexit', '-sta', '-mta'}
SHORT = {'-noprofile': '-nop', '-executionpolicy': '-ep', '-exec': '-ep', '-windowstyle': '-w', '-noninteractive': '-noni',
         '-encodedcommand': '-enc', '-command': '-c', 'hidden': 'h'}
LONG = {'-nop': '-NoProfile', '-ep': '-ExecutionPolicy', '-exec': '-ExecutionPolicy', '-w': '-WindowStyle', '-noni': '-NonInteractive',
        '-enc': '-EncodedCommand', '-e': '-EncodedCommand', '-ec': '-EncodedCommand', '-c': '-Command', 'h': 'Hidden', '1': 'Hidden'}

def parse(cl):
    """-> dict(pre=exe prefix string, sw=[(switch, value|None)], body_sw, body) or None. Body is kept byte-exact."""
    toks = [(m.group(0), m.start(), m.end()) for m in re.finditer(r'\S+', cl)]
    exe = next((i for i, (t, a, z) in enumerate(toks) if re.search(r'(?i)(^|[\\"])(powershell|pwsh)(\.exe)?"?$', t)), None)
    if exe is None: return None
    i = exe + 1; sw = []; body_sw = None; body_start = toks[exe][2]
    while i < len(toks):
        t = toks[i][0]; tl = t.lower()
        if tl in VALUE_SW and i + 1 < len(toks): sw.append((t, toks[i + 1][0])); body_start = toks[i + 1][2]; i += 2; continue
        if tl in FLAG_SW: sw.append((t, None)); body_start = toks[i][2]; i += 1; continue
        if tl in BODY_SW: body_sw = t; body_start = toks[i][2]; i += 1; break
        break
    body = cl[toks[i][1]:] if i < len(toks) else ''
    return dict(pre=cl[:toks[exe][2]], sw=sw, body_sw=body_sw, body=body)

def render(p, sw_map=None, sep=' '):
    m = sw_map or {}
    parts = [p['pre']]
    for s, v in p['sw']:
        parts.append(m.get(s.lower(), s))
        if v is not None:
            parts.append(m.get(v.lower(), v) if s.lower() in ('-w', '-windowstyle') else v)
    if p['body_sw']: parts.append(m.get(p['body_sw'].lower(), p['body_sw']))
    if p['body']: parts.append(p['body'])
    return sep.join(parts)

def unquote_body(body):
    b = body.strip()
    if len(b) >= 2 and b[0] == '"' and b[-1] == '"': return b[1:-1].replace('\\"', '"'), True
    return b, False

CMDLET = re.compile(r'\b(?:[A-Z][a-z]+)-(?:[A-Z][A-Za-z]+)\b')
def lower_cmdlets(script):
    out = []; q = None
    for ch_i, seg in enumerate(re.split(r'(\'[^\']*\'|"[^"]*")', script)):
        out.append(seg if (seg[:1] in ('"', "'")) else CMDLET.sub(lambda m: m.group(0).lower(), seg))
    return ''.join(out)

def variants(cl):
    p = parse(cl); res = []
    if p:
        if p['sw'] or p['body_sw']:
            res.append(('short', render(p, SHORT)))
            res.append(('longflags', render(p, LONG)))
            res.append(('whitespace', render(p, sep='  ')))
        if p['body_sw'] and p['body_sw'].lower() in ('-c', '-command'):
            script, q = unquote_body(p['body'])
            low = lower_cmdlets(script)
            if low != script:
                pp = dict(p); pp['body'] = ('"' + low.replace('"', '\\"') + '"') if q else low
                res.append(('lowercase', render(pp)))
    # cmd.exe would cut a multi-line body and re-parse \" inside quotes, so wrap only single-line bodies without escaped quotes
    if False and '\n' not in cl and '\\"' not in cl and not cl.lower().startswith(('cmd', '"c:\\windows\\system32\\cmd', 'c:\\windows\\system32\\cmd', 'conhost')):
        res.append(('wrapped', 'cmd.exe /c start /min ' + cl))
    return [(n, v) for n, v in res if v != cl]

def encoded(cl):
    p = parse(cl)
    if not p or not p['body_sw'] or p['body_sw'].lower() not in ('-c', '-command') or not p['body']: return None, None
    script, _ = unquote_body(p['body'])
    pp = dict(p); pp['body_sw'] = '-EncodedCommand'; pp['body'] = base64.b64encode(script.encode('utf-16-le')).decode()
    return render(pp), script

def script_of(cl):
    p = parse(cl)
    if not p: return None
    sw = (p['body_sw'] or '').lower()
    if sw in ('-e', '-enc', '-ec', '-encodedcommand'):
        try: return base64.b64decode(p['body'].strip()).decode('utf-16-le')
        except Exception: return None
    if sw in ('-f', '-file'): return None
    return unquote_body(p['body'])[0] if p['body'] else None


def join_lines(cmd):
    """Single-line a multi-line script without changing its statements: use '; ' between statements and a space where
    the next line continues the previous one. Keeps newlines (unchanged script) if the joined form does not parse."""
    lines = [l.strip() for l in cmd.strip().splitlines() if l.strip()]
    if len(lines) < 2: return ' '.join(lines)
    out = lines[0]
    for nxt in lines[1:]:
        cont = out.endswith(('{', '(', '|', ',', '`', '=', '+', '-and', '-or', ';')) or re.match(r'(?i)^(\}|\)|else\b|elseif\b|catch\b|finally\b|\||\.|-)', nxt)
        out = (out[:-1] if out.endswith('`') else out) + (' ' if cont else '; ') + nxt
    if '@"' in cmd or "@'" in cmd: return '\n'.join(lines)  # here-strings cannot be single-lined
    r = subprocess.run(['/tmp/pwsh/pwsh', '-NoProfile', '-NonInteractive', '-Command',
                        '$e=$null;$t=$null;[void][System.Management.Automation.Language.Parser]::ParseInput([Console]::In.ReadToEnd(),[ref]$t,[ref]$e);$e.Count'],
                       input=out, capture_output=True, text=True, timeout=60)
    return out if r.stdout.strip() == '0' else '\n'.join(lines)

EXE_FORMS = ['powershell.exe', 'powershell', '"powershell.exe"', 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
             '"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"']
SW_FORMS = ['-NoProfile -ExecutionPolicy Bypass -Command', '-NoProfile -Command', '-Command', '-ExecutionPolicy Bypass -Command',
            '-NoProfile -NonInteractive -Command', '-NoProfile -ExecutionPolicy Bypass -NonInteractive -Command']

def _launch_pool():
    pool = []
    for src in [x['cmd'] for x in BN] + [x['cmd'] for x in TP_ITW]:
        p = parse(src)
        if not p or not p['body_sw'] or p['body_sw'].lower() not in ('-c', '-command'): continue
        exe = p['pre'].strip().split(' ')[-1] if ' ' in p['pre'].strip() and not p['pre'].strip().startswith('"') else p['pre'].strip()
        if exe.lower().startswith(('cmd', 'c:\\windows\\system32\\cmd', 'conhost')): continue
        sw = ' '.join(t + ((' ' + v) if v else '') for t, v in p['sw']) + ' ' + p['body_sw']
        pool.append((exe, sw.strip()))
    return pool
LAUNCH_POOL = _launch_pool()
# ---------------- assemble base rows ----------------
FAMTOK = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'famtok.json')))
bases = []
for b in TP_ITW:
    if b['id'] in DROP_TP: continue
    c, n = defang(b['cmd'])
    bases.append(dict(label='TP', base_id=b['id'], family=b['fam'], technique=b['tech'], tp_kind=b['kind'], cmd=c, defang=n,
                      decisive_tokens=b['tokens'], source=b['src'], source_url=b['url'], source_quality='report_transcription'))
for o in ART:
    if o['art_index'] in DROP_ART: continue
    c, n = defang(o['command']); c = join_lines(c)
    if not re.match(r'(?i)("?[a-z]:\\)?"?(powershell|pwsh|cmd|conhost|c:\\windows)', c):
        # ART gives only the script body; the launcher is ours, so sample it from the same pool the benign sources use
        h = int(hashlib.sha1(('launcher' + str(o['art_index'])).encode()).hexdigest(), 16)
        exe = LAUNCH_POOL[h % len(LAUNCH_POOL)][0]; sw = LAUNCH_POOL[h % len(LAUNCH_POOL)][1]
        c = exe + ' ' + sw + ' "' + c.replace('"', '\\"') + '"'
    bases.append(dict(label='TP', base_id='art-%d' % o['art_index'], family=o['family'], technique=o['technique'], tp_kind='adversary_emulation',
                      cmd=c, defang=n, decisive_tokens=FAMTOK.get(o['family'], [o['family']]),
                      source="Atomic Red Team %s #%d '%s' (guid %s)" % (o['technique'], o['test_no'], o['test_name'], o.get('guid')),
                      source_url='https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/%s/%s.md' % (o['technique'], o['technique']),
                      source_quality='verbatim_local'))
for b in BN:
    c, n = defang(b['cmd'])
    bases.append(dict(label='BENIGN', base_id=b['id'], family=b['fam'], lookalike_of=b['lookalike'], technique=None, tp_kind=None, cmd=c, defang=n,
                      benign_rationale=b['src'], source=b['src'], source_url=b['url'], source_quality=b['q']))

# ---------------- expand ----------------
rows = []
def pick(base_id, cands, k=2):
    return sorted(cands, key=lambda nv: hashlib.sha1((base_id + nv[0]).encode()).hexdigest())[:k]
for b in bases:
    def mk(variant, cl, payload_visible=True, extra=None):
        r = {k: v for k, v in b.items() if k not in ('cmd', 'defang')}
        r.update(id='%s:%s:%s' % ('tp' if b['label'] == 'TP' else 'bn', b['base_id'], variant), variant=variant,
                 provenance='documented' if variant == 'base' else 'style_variant', command_line=cl, payload_visible=payload_visible,
                 defang_notes=b['defang'] + ([] if variant == 'base' else ['style:' + variant]), analyst_confirmed=False,
                 label_source='generated_from_public_source_2026-12-12')
        rows.append(r)
    mk('base', b['cmd'])
    for n, v in pick(b['base_id'], variants(b['cmd'])): mk(n, v)
    e, _ = encoded(b['cmd'])
    if e: mk('encoded', e, payload_visible=(b['label'] == 'BENIGN') and False)

# ---------------- static validity: switch table + PowerShell AST parse of the script body ----------------
def launcher_ok(cl):
    p = parse(cl)
    if not p: return True
    ok = all(s.lower() in VALUE_SW | FLAG_SW for s, _ in p['sw'])
    for s, v in p['sw']:
        if s.lower() in ('-w', '-windowstyle') and v.lower() not in ('hidden', 'h', 'normal', 'minimized', 'maximized', '1', '0'): ok = False
        if s.lower() in ('-ep', '-exec', '-executionpolicy') and v.lower() not in ('bypass', 'unrestricted', 'remotesigned', 'allsigned', 'restricted', 'undefined'): ok = False
    return ok
jobs = [dict(id=r['id'], script=script_of(r['command_line'])) for r in rows]
json.dump(jobs, open('/tmp/work/parse_jobs.json', 'w'))
res = subprocess.run(['/tmp/pwsh/pwsh', '-NoProfile', '-NonInteractive', '-File', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'astcheck.ps1'),
                      '/tmp/work/parse_jobs.json'], capture_output=True, text=True, timeout=600)
ast = json.loads(res.stdout)
for r in rows:
    a = ast.get(r['id'])
    r['static_check'] = dict(launcher_ok=launcher_ok(r['command_line']), ast_parse=a if a is not None else 'n/a')
# AST equivalence of variants to their base (same normalised AST text)
basemap = {r['base_id']: r for r in rows if r['variant'] == 'base'}
norm = json.loads(subprocess.run(['/tmp/pwsh/pwsh', '-NoProfile', '-NonInteractive', '-File', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'astnorm.ps1'),
                                  '/tmp/work/parse_jobs.json'], capture_output=True, text=True, timeout=600).stdout)
for r in rows:
    if r['variant'] == 'base': continue
    a, b0 = norm.get(r['id']), norm.get(basemap[r['base_id']]['id'])
    r['static_check']['ast_same_as_base'] = (a == b0) if (a is not None and b0 is not None) else 'n/a'
tp = [r for r in rows if r['label'] == 'TP']; bn = [r for r in rows if r['label'] == 'BENIGN']
with open(os.path.join(OUT, 'tp_commands_generated_v1.1_2026-12-12.jsonl'), 'w') as f:
    for r in tp: f.write(json.dumps(r) + '\n')
with open(os.path.join(OUT, 'benign_commands_generated_v1_2026-12-12.jsonl'), 'w') as f:
    for r in bn: f.write(json.dumps(r) + '\n')
json.dump(rows, open('/tmp/work/rows_v11.json', 'w'))
C = collections.Counter
print('TP rows', len(tp), 'bases', sum(r['variant'] == 'base' for r in tp), C(r['variant'] for r in tp))
print('BN rows', len(bn), 'bases', sum(r['variant'] == 'base' for r in bn), C(r['variant'] for r in bn))
for lab, rs in (('TP', tp), ('BN', bn)):
    print(lab, 'launcher_bad', sum(not r['static_check']['launcher_ok'] for r in rs),
          'ast', C(str(r['static_check']['ast_parse']) for r in rs), 'same_as_base', C(str(r['static_check'].get('ast_same_as_base')) for r in rs if r['variant'] != 'base'))
