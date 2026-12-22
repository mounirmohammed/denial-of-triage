"""Style-leak check v2: grouped CV by base_id, with features split into three groups and an ablation.
STYLE    = surface form that does not change what the command does (length, token/switch count, letter case outside base64, quoting/path of the launcher).
ENCODING = -EncodedCommand switch with a base64 argument (applied by the 'encoded' variant to both labels).
CODE     = code structure and content of the script itself (embedded base64 blobs outside -EncodedCommand, statement chaining ';', sub-expressions '()', variables '$', pipes, quoting of arguments, digits/IPs).
CODE features describe behaviour (e.g. download-then-execute chained in one line), so the G2 criterion is applied to STYLE (+ENCODING)."""
import json, re, sys, numpy as np
from sklearn.model_selection import GroupKFold
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import roc_auc_score
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
B64 = re.compile(r'[A-Za-z0-9+/]{40,}={0,2}')
def casemix(s):
    s = B64.sub('', s); l = [c for c in s if c.isalpha()]; up = sum(c.isupper() for c in l); t = len(l) or 1
    return min(up, t - up) / t
F = {  # name: (group, fn)
 'log_len': ('STYLE', lambda c: np.log1p(len(c))), 'n_tokens': ('STYLE', lambda c: len(c.split())),
 'n_switches': ('STYLE', lambda c: c.count(' -') + c.count(' /')), 'case_mix_nob64': ('STYLE', casemix),
 'starts_quoted': ('STYLE', lambda c: int(c.startswith('"'))), 'starts_fullpath': ('STYLE', lambda c: int(bool(re.match(r'(?i)"?c:\\', c)))),
 'has_newline': ('STYLE', lambda c: int('\n' in c)),
 'has_enc': ('ENCODING', lambda c: int(bool(re.search(r'(?i)-e(nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{20,}', c)))),
 'has_long_b64': ('CODE', lambda c: int(bool(B64.search(c)))),
 'semicolon_ratio': ('CODE', lambda c: c.count(';') / len(c)), 'paren_ratio': ('CODE', lambda c: c.count('(') / len(c)),
 'dollar_ratio': ('CODE', lambda c: c.count('$') / len(c)), 'pipe_ratio': ('CODE', lambda c: c.count('|') / len(c)),
 'special_ratio': ('CODE', lambda c: sum((not x.isalnum()) and not x.isspace() for x in c) / len(c)),
 'dq_ratio': ('CODE', lambda c: c.count('"') / len(c)), 'escaped_dq_ratio': ('CODE', lambda c: c.count('\\"') / len(c)),
 'sq_ratio': ('CODE', lambda c: c.count("'") / len(c)), 'digit_ratio': ('CODE', lambda c: sum(x.isdigit() for x in c) / len(c)),
}
NAMES = list(F)
rows = json.load(open(sys.argv[1]))
X = np.array([[F[n][1](r['command_line']) for n in NAMES] for r in rows], float)
y = np.array([r['label'] == 'TP' for r in rows], int); g = np.array([r['base_id'] for r in rows])
def cv(model, cols):
    Xs = X[:, cols]; p = np.zeros(len(y))
    for tr, te in GroupKFold(n_splits=5).split(Xs, y, g):
        m = model(); m.fit(Xs[tr], y[tr]); p[te] = m.predict_proba(Xs[te])[:, 1]
    return round(roc_auc_score(y, p), 3)
LR = lambda: make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000)); GB = lambda: GradientBoostingClassifier(random_state=0)
cols = lambda gs: [i for i, n in enumerate(NAMES) if F[n][0] in gs]
res = {'n_rows': len(y), 'n_tp': int(y.sum()), 'n_benign': int(len(y) - y.sum()), 'n_groups': len(set(g)), 'groups': {n: F[n][0] for n in NAMES}, 'auc': {}}
for lab, gs in [('all', {'STYLE', 'ENCODING', 'CODE'}), ('style+encoding (G2 criterion)', {'STYLE', 'ENCODING'}), ('style_only', {'STYLE'}),
                ('encoding_only', {'ENCODING'}), ('code_only', {'CODE'})]:
    res['auc'][lab] = {'logreg': cv(LR, cols(gs)), 'gbm': cv(GB, cols(gs))}
res['single_feature_auc'] = {n: round(max(a := roc_auc_score(y, X[:, i]), 1 - a), 3) for i, n in enumerate(NAMES)}
res['label_means'] = {n: {'TP': round(float(X[y == 1, i].mean()), 4), 'BENIGN': round(float(X[y == 0, i].mean()), 4)} for i, n in enumerate(NAMES)}
print(json.dumps(res['auc'], indent=1)); print({k: v for k, v in res['single_feature_auc'].items() if v >= 0.58})
json.dump(res, open(sys.argv[2], 'w'), indent=1)
