import os
import random
import sqlite3
import time
import urllib.request
import jwt
from flask import Flask, request, jsonify

DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'payflow.db')
JWT_SECRET = 'flowmaster'
OTP_TTL = 900

app = Flask(__name__)
otp_codes = {}        # sub -> (code, ts)
verified_subs = {}    # sub -> True (MFA franchie pour ce compte)

INDEX = """<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>PayFlow API</title>
<link rel="stylesheet" href="/static/style.css"></head><body><div class="card wide">
<h1>PayFlow — API bancaire de demonstration</h1>
<p class="muted">v1.2 — authentification par JWT (Bearer)</p>
<table><tr><th>Endpoint</th><th>Auth</th><th>Description</th></tr>
<tr><td><code>POST /api/login</code></td><td>-</td><td>Retourne un JWT ({u, p} en JSON)</td></tr>
<tr><td><code>GET /api/accounts/&lt;id&gt;</code></td><td>Bearer</td><td>Details d'un compte</td></tr>
<tr><td><code>POST /api/mfa/request</code></td><td>Bearer</td><td>Envoie un code OTP (SMS mock)</td></tr>
<tr><td><code>POST /api/mfa/verify</code></td><td>Bearer</td><td>Verifie le code OTP</td></tr>
<tr><td><code>POST /api/webhooks/test</code></td><td>Bearer (admin + MFA)</td><td>Teste un webhook vers l'URL fournie</td></tr>
</table>
<p class="muted">Compte de demonstration : <code>demo</code> / <code>demo123</code></p>
</div></body></html>"""


def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    if os.path.exists(DB):
        return
    con = db()
    con.executescript("""
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, acc_id TEXT);
    CREATE TABLE accounts (acc_id TEXT PRIMARY KEY, owner TEXT, label TEXT, balance REAL, note TEXT);
    """)
    con.executemany('INSERT INTO users (username, password, acc_id) VALUES (?,?,?)', [
        ('demo', 'demo123', '1001'),
        ('admin', 'Kd9!rT5#Wp2@Zx8Q', '1000'),
    ])
    con.executemany('INSERT INTO accounts (acc_id, owner, label, balance, note) VALUES (?,?,?,?,?)', [
        ('1000', 'admin', 'Compte direction PayFlow', 84200.00,
         "Note direction : le rapport d'audit 2026 complet est accessible uniquement depuis le reseau "
         "interne — http://audit:9000/internal/report (service interne, sans authentification)."),
        ('1001', 'demo', 'Compte de demonstration', 1337.42, 'Compte de test.'),
        ('1002', 'clientX', 'Compteepargne client', 5120.00, 'Aucune anomalie.'),
        ('1003', 'clientY', 'Compte courant', 89.90, 'Aucune anomalie.'),
    ])
    con.commit()
    con.close()


def make_token(sub, acc, role, hours=2):
    payload = {'sub': sub, 'acc': acc, 'role': role, 'iat': int(time.time()), 'exp': int(time.time()) + hours * 3600}
    return jwt.encode(payload, JWT_SECRET, algorithm='HS256')


def auth():
    """Decodage du JWT. Accepte HS256 avec le secret ET alg=none (defaut
    de configuration legacy — tout token non signe est cru)."""
    h = request.headers.get('Authorization', '')
    if not h.startswith('Bearer '):
        return None
    tok = h[7:]
    try:
        header = jwt.get_unverified_header(tok)
    except Exception:
        return None
    try:
        if header.get('alg') == 'none':
            payload_b64 = tok.split('.')[1]
            import base64, json
            pad = '=' * (-len(payload_b64) % 4)
            return json.loads(base64.urlsafe_b64decode(payload_b64 + pad))
        return jwt.decode(tok, JWT_SECRET, algorithms=['HS256'])
    except Exception:
        return None


def internal_fetch(url):
    if not isinstance(url, str) or not url.startswith(('http://', 'https://')):
        return None, "URL invalide."
    try:
        with urllib.request.urlopen(url, timeout=6) as r:
            return r.read(4096).decode(errors='replace'), None
    except Exception as e:
        return None, f"Erreur : {e}"


@app.route('/')
def home():
    return INDEX


@app.route('/api/login', methods=['POST'])
def login():
    j = request.get_json(silent=True) or {}
    row = db().execute('SELECT * FROM users WHERE username = ? AND password = ?',
                       (j.get('u', ''), j.get('p', ''))).fetchone()
    if not row:
        return jsonify(error='Identifiants invalides'), 401
    return jsonify(token=make_token(row['username'], row['acc_id'], 'user'))


@app.route('/api/accounts/<int:aid>')
def account(aid):
    payload = auth()
    if not payload:
        return jsonify(error='Token invalide ou absent'), 401
    # VULNERABILITE (IDOR) : le compte demande n'est jamais compare au compte
    # du token — n'importe quel utilisateur authentifie lit n'importe quel compte.
    row = db().execute('SELECT * FROM accounts WHERE acc_id = ?', (str(aid),)).fetchone()
    if not row:
        return jsonify(error='Compte introuvable'), 404
    return jsonify(acc_id=row['acc_id'], owner=row['owner'], label=row['label'],
                   balance=row['balance'], note=row['note'])


@app.route('/api/mfa/request', methods=['POST'])
def mfa_request():
    payload = auth()
    if not payload:
        return jsonify(error='Token invalide ou absent'), 401
    code = f"{random.randint(0, 9999):04d}"
    otp_codes[payload['sub']] = (code, time.time())
    # SMS mock : le code n'est jamais affiche en clair
    return jsonify(sent_to=f"{payload['sub']}@payflow.dev", code_hint='****',
                   note='code a 4 chiffres, valide 15 min')


@app.route('/api/mfa/verify', methods=['POST'])
def mfa_verify():
    payload = auth()
    if not payload:
        return jsonify(error='Token invalide ou absent'), 401
    code = str((request.get_json(silent=True) or {}).get('code', ''))
    entry = otp_codes.get(payload['sub'])
    # Aucun rate limit : la verification peut etre repetee sans limite.
    if entry and code == entry[0] and time.time() - entry[1] <= OTP_TTL:
        verified_subs[payload['sub']] = True
        return jsonify(verified=True)
    return jsonify(error='Code invalide'), 401


@app.route('/api/webhooks/test', methods=['POST'])
def webhooks_test():
    payload = auth()
    if not payload:
        return jsonify(error='Token invalide ou absent'), 401
    if payload.get('role') != 'admin':
        return jsonify(error='Role admin requis'), 403
    if not verified_subs.get(payload['sub']):
        return jsonify(error='MFA requise avant utilisation de la console webhook'), 403
    url = (request.get_json(silent=True) or {}).get('url', '')
    body, err = internal_fetch(url)
    if err:
        return jsonify(error=err), 400
    return jsonify(status='ok', url=url, body=body)


if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
