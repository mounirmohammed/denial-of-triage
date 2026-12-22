"""Length-matched subset, stratified by (variant, log-length bin): equal TP/benign counts per stratum (deterministic).
v1 matched on length only, which over-drew benign 'encoded' rows (101 vs 56) and let base64 case-mix leak the label."""
import json, sys, hashlib, collections
rows = json.load(open(sys.argv[1]))
edges = [0, 80, 110, 140, 170, 200, 240, 290, 350, 430, 550, 750, 1100, 10**9]
binof = lambda n: next(i for i in range(len(edges) - 1) if edges[i] <= n < edges[i + 1])
by = collections.defaultdict(lambda: {'TP': [], 'BENIGN': []})
for r in rows: by[(r['variant'], binof(len(r['command_line'])))][r['label']].append(r)
keep = set()
for s, d in sorted(by.items()):
    k = min(len(d['TP']), len(d['BENIGN']))
    for lab in ('TP', 'BENIGN'):
        for r in sorted(d[lab], key=lambda r: hashlib.sha1(r['id'].encode()).hexdigest())[:k]: keep.add(r['id'])
sub = [r for r in rows if r['id'] in keep]
json.dump(sub, open(sys.argv[2], 'w'))
print('subset', len(sub), collections.Counter(r['label'] for r in sub), 'bases', len({r['base_id'] for r in sub}))
print(collections.Counter((r['label'], r['variant']) for r in sub))
