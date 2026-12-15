"""Sistem Inventaris Barang - Secure Containerized Application.

Fitur: login, dashboard, lihat/tambah/ubah/hapus barang, panel admin.
Keamanan: hash password, RBAC (admin/user), secret dari environment variable,
CSRF token, query berparameter, audit log.
"""
import logging
import os
import secrets
import sqlite3
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)

# ---------- SECRET MANAGEMENT: semua dibaca dari environment variable ----------
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY")
if not app.config["SECRET_KEY"]:
    raise RuntimeError("SECRET_KEY belum di-set (gunakan --env-file .env)")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)
DB_PATH = os.environ.get("DB_PATH", "/data/inventaris.db")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")
USER_PASSWORD = os.environ.get("USER_PASSWORD")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("inventaris")


# ---------------------------- Database ----------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin','user')));
        CREATE TABLE IF NOT EXISTS items(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nama TEXT NOT NULL,
            kategori TEXT NOT NULL,
            stok INTEGER NOT NULL CHECK(stok >= 0),
            harga INTEGER NOT NULL CHECK(harga >= 0));
        CREATE TABLE IF NOT EXISTS audit_log(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            waktu TEXT DEFAULT CURRENT_TIMESTAMP,
            username TEXT, aksi TEXT);
        """
    )
    # Seed akun dari environment variable (password TIDAK ditulis di source code)
    if ADMIN_PASSWORD and USER_PASSWORD:
        for uname, pw, role in (("admin", ADMIN_PASSWORD, "admin"),
                                ("staff", USER_PASSWORD, "user")):
            db.execute(
                "INSERT OR IGNORE INTO users(username,password_hash,role) VALUES(?,?,?)",
                (uname, generate_password_hash(pw), role))
    if db.execute("SELECT COUNT(*) FROM items").fetchone()[0] == 0:
        db.executemany(
            "INSERT INTO items(nama,kategori,stok,harga) VALUES(?,?,?,?)",
            [("Laptop Asus", "Elektronik", 10, 8500000),
             ("Mouse Wireless", "Aksesoris", 40, 120000),
             ("Kertas A4", "ATK", 100, 55000)])
    db.commit()
    db.close()


def audit(aksi):
    user = session.get("username", "anonymous")
    get_db().execute("INSERT INTO audit_log(username,aksi) VALUES(?,?)", (user, aksi))
    get_db().commit()
    log.info("AUDIT user=%s aksi=%s ip=%s", user, aksi, request.remote_addr)


# ------------------- Authentication & Authorization -------------------
def login_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return f(*a, **kw)
    return wrapper


def role_required(role):
    """RBAC: verifikasi role di SERVER setiap request (Zero Trust)."""
    def deco(f):
        @wraps(f)
        @login_required
        def wrapper(*a, **kw):
            if session.get("role") != role:
                audit(f"ACCESS DENIED {request.path}")
                abort(403)
            return f(*a, **kw)
        return wrapper
    return deco


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token

@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf")
        if not sent or sent != session.get("csrf"):
            abort(400)


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'"
    return resp


@app.errorhandler(403)
def forbidden(_e):
    return render_template("403.html"), 403


# ------------------------------ Routes ------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")
        row = get_db().execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        if row and check_password_hash(row["password_hash"], p):
            session.clear()
            session.update(user_id=row["id"], username=row["username"], role=row["role"])
            audit("LOGIN SUCCESS")
            return redirect(url_for("dashboard"))
        session["username"] = u or "anonymous"
        audit("LOGIN FAILED")
        session.pop("username", None)
        flash("Username atau password salah.", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    audit("LOGOUT")
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def dashboard():
    db = get_db()
    stat = db.execute(
        "SELECT COUNT(*) n, COALESCE(SUM(stok),0) total_stok,"
        " COALESCE(SUM(stok*harga),0) nilai FROM items").fetchone()
    menipis = db.execute("SELECT * FROM items WHERE stok < 10 ORDER BY stok").fetchall()
    return render_template("dashboard.html", stat=stat, menipis=menipis)


@app.route("/items")
@login_required
def items():
    q = request.args.get("q", "").strip()
    rows = get_db().execute(
        "SELECT * FROM items WHERE nama LIKE ? OR kategori LIKE ? ORDER BY id",
        (f"%{q}%", f"%{q}%")).fetchall()
    return render_template("items.html", rows=rows, q=q)


def _form_item():
    try:
        nama = request.form["nama"].strip()
        kategori = request.form["kategori"].strip()
        stok = int(request.form["stok"])
        harga = int(request.form["harga"])
        if not nama or not kategori or stok < 0 or harga < 0:
            raise ValueError
        return nama, kategori, stok, harga
    except (KeyError, ValueError):
        return None


@app.route("/items/add", methods=["GET", "POST"])
@role_required("admin")
def item_add():
    if request.method == "POST":
        data = _form_item()
        if data:
            get_db().execute(
                "INSERT INTO items(nama,kategori,stok,harga) VALUES(?,?,?,?)", data)
            get_db().commit()
            audit(f"CREATE item '{data[0]}'")
            return redirect(url_for("items"))
        flash("Input tidak valid.", "error")
    return render_template("item_form.html", item=None)


@app.route("/items/<int:item_id>/edit", methods=["GET", "POST"])
@role_required("admin")
def item_edit(item_id):
    item = get_db().execute("SELECT * FROM items WHERE id=?", (item_id,)).fetchone()
    if not item:
        abort(404)
    if request.method == "POST":
        data = _form_item()
        if data:
            get_db().execute(
                "UPDATE items SET nama=?,kategori=?,stok=?,harga=? WHERE id=?",
                (*data, item_id))
            get_db().commit()
            audit(f"UPDATE item id={item_id}")
            return redirect(url_for("items"))
        flash("Input tidak valid.", "error")
    return render_template("item_form.html", item=item)


@app.route("/items/<int:item_id>/delete", methods=["POST"])
@role_required("admin")
def item_delete(item_id):
    get_db().execute("DELETE FROM items WHERE id=?", (item_id,))
    get_db().commit()
    audit(f"DELETE item id={item_id}")
    return redirect(url_for("items"))


@app.route("/admin")
@role_required("admin")
def admin():
    db = get_db()
    users = db.execute("SELECT id,username,role FROM users").fetchall()
    logs = db.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 30").fetchall()
    return render_template("admin.html", users=users, logs=logs)


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
