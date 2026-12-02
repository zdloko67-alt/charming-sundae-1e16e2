import os, sqlite3, secrets, hashlib, base64, json, time
from datetime import datetime, timedelta, timezone
from functools import wraps
from contextlib import contextmanager

from flask import Flask, request, redirect, url_for, session, render_template, flash, jsonify
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from waitress import serve

APP = Flask(__name__)
APP.secret_key = os.environ.get("VANIALOCK_FLASK_SECRET", "")
APP.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") == "1",
)
ADMIN_EMAIL = os.environ.get("VANIALOCK_ADMIN_EMAIL", "").strip().lower()
ADMIN_PASSWORD = os.environ.get("VANIALOCK_ADMIN_PASSWORD", "")
DB_PATH = os.environ.get("VANIALOCK_DB", "/var/lib/vanialock/licenses.db")
PRIVATE_KEY_PATH = os.environ.get("VANIALOCK_SIGNING_KEY", "/etc/vanialock/signing.key")
LOGIN_TRIES = {}
RATE = {}

def utcnow():
    return datetime.now(timezone.utc)

@contextmanager
def db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()

def init_db():
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS licenses (
            key_hash TEXT PRIMARY KEY, key_hint TEXT NOT NULL, hwid TEXT,
            created_at TEXT NOT NULL, expires_at TEXT, revoked INTEGER NOT NULL DEFAULT 0
        )""")

def hash_key(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

def load_private_key():
    with open(PRIVATE_KEY_PATH, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)

def admin_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("admin"):
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]

APP.jinja_env.globals["csrf_token"] = csrf_token

@APP.before_request
def csrf_check():
    if request.method == "POST" and request.endpoint not in ("api_verify",):
        if not session.get("admin") or request.form.get("csrf") != session.get("csrf"):
            return "Requête refusée (CSRF). Recharge la page et réessaie.", 400

@APP.get("/")
def home():
    return redirect(url_for("admin") if session.get("admin") else url_for("login"))

@APP.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        now = time.time()
        ip = request.remote_addr or "unknown"
        attempts = [t for t in LOGIN_TRIES.get(ip, []) if now - t < 900]
        if len(attempts) >= 8:
            flash("Trop de tentatives. Réessaie dans 15 minutes.", "error")
            return render_template("login.html")
        LOGIN_TRIES[ip] = attempts + [now]
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if ADMIN_EMAIL and ADMIN_PASSWORD and secrets.compare_digest(email, ADMIN_EMAIL) and secrets.compare_digest(password, ADMIN_PASSWORD):
            session.clear()
            session["admin"] = True
            session["csrf"] = secrets.token_urlsafe(32)
            return redirect(url_for("admin"))
        flash("Adresse e-mail ou mot de passe incorrect.", "error")
    return render_template("login.html")

@APP.post("/logout")
@admin_required
def logout():
    session.clear()
    return redirect(url_for("login"))

@APP.get("/admin")
@admin_required
def admin():
    with db() as c:
        rows = c.execute("SELECT key_hint, hwid, created_at, expires_at, revoked FROM licenses ORDER BY created_at DESC").fetchall()
    return render_template("admin.html", licenses=rows)

@APP.post("/licenses/create")
@admin_required
def create_license():
    try:
        days = int(request.form.get("days", "30"))
        if days < 1 or days > 3650:
            raise ValueError()
    except ValueError:
        flash("Durée invalide (1 à 3650 jours).", "error")
        return redirect(url_for("admin"))
    raw = "VANIA-" + secrets.token_urlsafe(24).replace("-", "").replace("_", "")
    expires = (utcnow() + timedelta(days=days)).isoformat()
    with db() as c:
        c.execute("INSERT INTO licenses(key_hash,key_hint,created_at,expires_at) VALUES(?,?,?,?)",
                  (hash_key(raw), raw[:10] + "…" + raw[-4:], utcnow().isoformat(), expires))
    session["new_license"] = raw
    flash("Licence créée. Copie-la maintenant : elle ne sera plus affichée.", "success")
    return redirect(url_for("admin"))

@APP.post("/licenses/action")
@admin_required
def license_action():
    key = request.form.get("key", "").strip()
    action = request.form.get("action", "")
    if not key:
        flash("Colle la clé complète.", "error")
        return redirect(url_for("admin"))
    with db() as c:
        if action == "revoke":
            cur = c.execute("UPDATE licenses SET revoked=1 WHERE key_hash=?", (hash_key(key),))
        elif action == "reset_hwid":
            cur = c.execute("UPDATE licenses SET hwid=NULL WHERE key_hash=?", (hash_key(key),))
        else:
            flash("Action inconnue.", "error")
            return redirect(url_for("admin"))
    flash("Action effectuée." if cur.rowcount else "Clé introuvable.", "success" if cur.rowcount else "error")
    return redirect(url_for("admin"))

@APP.get("/api/public-key")
def public_key():
    try:
        key = load_private_key().public_key()
        raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return jsonify({"public_key": base64.b64encode(raw).decode("ascii")})
    except Exception:
        return jsonify({"ok": False, "code": "server_not_initialized"}), 503

@APP.post("/api/verify")
def api_verify():
    now = time.time()
    ip = request.remote_addr or "unknown"
    recent = [t for t in RATE.get(ip, []) if now - t < 60]
    if len(recent) >= 30:
        return jsonify({"ok": False, "code": "rate_limited"}), 429
    RATE[ip] = recent + [now]
    data = request.get_json(silent=True) or {}
    key = str(data.get("key", "")).strip()
    hwid = str(data.get("hwid", "")).strip()
    nonce = str(data.get("nonce", "")).strip()
    if not key or not hwid or not nonce:
        return jsonify({"ok": False, "code": "missing_fields"}), 400
    with db() as c:
        row = c.execute("SELECT * FROM licenses WHERE key_hash=?", (hash_key(key),)).fetchone()
        if not row:
            result = {"ok": False, "code": "invalid_license"}
        elif row["revoked"]:
            result = {"ok": False, "code": "revoked"}
        elif row["expires_at"] and datetime.fromisoformat(row["expires_at"]) <= utcnow():
            result = {"ok": False, "code": "expired"}
        elif row["hwid"] and not secrets.compare_digest(row["hwid"], hwid):
            result = {"ok": False, "code": "hwid_mismatch"}
        else:
            if not row["hwid"]:
                c.execute("UPDATE licenses SET hwid=? WHERE key_hash=?", (hwid, hash_key(key)))
            result = {"ok": True, "code": "valid"}
    result["nonce"] = nonce
    try:
        signature = load_private_key().sign(json.dumps(result, sort_keys=True, separators=(",", ":")).encode())
        result["signature"] = base64.b64encode(signature).decode("ascii")
    except Exception:
        return jsonify({"ok": False, "code": "server_not_initialized"}), 503
    return jsonify(result)

def cli():
    import sys
    command = sys.argv[1] if len(sys.argv) > 1 else "serve"
    if command == "init":
        os.makedirs(os.path.dirname(PRIVATE_KEY_PATH), exist_ok=True)
        if not os.path.exists(PRIVATE_KEY_PATH):
            key = Ed25519PrivateKey.generate()
            pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            with open(PRIVATE_KEY_PATH, "wb") as f:
                f.write(pem)
            os.chmod(PRIVATE_KEY_PATH, 0o640)
            print("Clé de signature créée.")
        else:
            print("La clé existe déjà : aucune modification.")
        init_db()
    elif command == "serve":
        if not APP.secret_key or not ADMIN_EMAIL or not ADMIN_PASSWORD:
            raise SystemExit("Configure VANIALOCK_FLASK_SECRET, VANIALOCK_ADMIN_EMAIL et VANIALOCK_ADMIN_PASSWORD.")
        init_db()
        serve(APP, host="127.0.0.1", port=8000)
    else:
        raise SystemExit("Commande : init | serve")

if __name__ == "__main__":
    cli()
