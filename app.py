"""Campus Complaint & Maintenance Management System (CCMS)
Flask + SQLite. 3 modules: Auth, Complaints (student), Administration.
2 roles: student, admin. 4 tables. No external APIs / cloud / AI."""
import os, sqlite3
from datetime import datetime
from functools import wraps
from flask import (Flask, g, request, redirect, url_for, session,
                   render_template_string, flash, abort)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "ccms-dev-key"
app.config["DB"] = os.environ.get("CCMS_DB", "ccms.db")
STATUSES = ["Pending", "In Progress", "Resolved"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('student','admin')));
CREATE TABLE IF NOT EXISTS categories(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS complaints(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  category_id INTEGER NOT NULL REFERENCES categories(id),
  title TEXT NOT NULL, description TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'Pending'
    CHECK(status IN ('Pending','In Progress','Resolved')),
  created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS status_history(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  complaint_id INTEGER NOT NULL REFERENCES complaints(id),
  old_status TEXT NOT NULL, new_status TEXT NOT NULL,
  remark TEXT, changed_at TEXT NOT NULL);
"""

def db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DB"])
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d: d.close()

def init_db():
    c = sqlite3.connect(app.config["DB"])
    c.executescript(SCHEMA)
    for n in ["Classroom", "Laboratory", "Furniture", "Electricity", "Internet"]:
        c.execute("INSERT OR IGNORE INTO categories(name) VALUES(?)", (n,))
    c.execute("INSERT OR IGNORE INTO users(name,email,password_hash,role) VALUES(?,?,?,'admin')",
              ("Administrator", "admin@campus.edu", generate_password_hash("admin123")))
    c.commit(); c.close()

def now(): return datetime.now().strftime("%Y-%m-%d %H:%M")

def login_required(role=None):
    def deco(f):
        @wraps(f)
        def w(*a, **k):
            if "uid" not in session:
                return redirect(url_for("login"))
            if role and session["role"] != role:
                abort(403)
            return f(*a, **k)
        return w
    return deco

# ---------- Module 1: Authentication ----------
@app.route("/")
def home():
    if "uid" not in session: return redirect(url_for("login"))
    return redirect(url_for("admin" if session["role"] == "admin" else "my_complaints"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        pw = request.form.get("password", "")
        if not name or "@" not in email or len(pw) < 6:
            flash("Enter your name, a valid email, and a password of at least 6 characters.", "err")
        elif db().execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
            flash("That email is already registered.", "err")
        else:
            db().execute("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,'student')",
                         (name, email, generate_password_hash(pw)))
            db().commit()
            flash("Account created. Please log in.", "ok")
            return redirect(url_for("login"))
    return render_template_string(PAGE, body=REGISTER, title="Register")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = db().execute("SELECT * FROM users WHERE email=?",
                         (request.form.get("email", "").strip().lower(),)).fetchone()
        if u and check_password_hash(u["password_hash"], request.form.get("password", "")):
            session.update(uid=u["id"], role=u["role"], name=u["name"])
            return redirect(url_for("home"))
        flash("Incorrect email or password.", "err")
    return render_template_string(PAGE, body=LOGIN, title="Log in")

@app.route("/logout")
def logout():
    session.clear(); return redirect(url_for("login"))

# ---------- Module 2: Complaints (student) ----------
@app.route("/submit", methods=["GET", "POST"])
@login_required("student")
def submit():
    cats = db().execute("SELECT * FROM categories").fetchall()
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        desc = request.form.get("description", "").strip()
        cat = request.form.get("category_id", "")
        valid = db().execute("SELECT 1 FROM categories WHERE id=?", (cat,)).fetchone()
        if len(title) < 5 or len(desc) < 10 or not valid:
            flash("Title needs 5+ characters, description 10+, and a category must be chosen.", "err")
        else:
            db().execute("INSERT INTO complaints(user_id,category_id,title,description,created_at) VALUES(?,?,?,?,?)",
                         (session["uid"], cat, title, desc, now()))
            db().commit()
            flash("Complaint submitted.", "ok")
            return redirect(url_for("my_complaints"))
    return render_template_string(PAGE, body=SUBMIT, title="New complaint", cats=cats)

@app.route("/my")
@login_required("student")
def my_complaints():
    rows = db().execute("""SELECT c.*, k.name AS cat FROM complaints c
        JOIN categories k ON k.id=c.category_id WHERE c.user_id=? ORDER BY c.id DESC""",
        (session["uid"],)).fetchall()
    return render_template_string(PAGE, body=MY, title="My complaints", rows=rows)

# ---------- Module 3: Administration ----------
@app.route("/admin")
@login_required("admin")
def admin():
    status = request.args.get("status", ""); cat = request.args.get("category", "")
    q = """SELECT c.*, k.name AS cat, u.name AS student FROM complaints c
           JOIN categories k ON k.id=c.category_id JOIN users u ON u.id=c.user_id WHERE 1=1"""
    args = []
    if status in STATUSES: q += " AND c.status=?"; args.append(status)
    if cat.isdigit(): q += " AND c.category_id=?"; args.append(cat)
    rows = db().execute(q + " ORDER BY c.id DESC", args).fetchall()
    cats = db().execute("SELECT * FROM categories").fetchall()
    return render_template_string(PAGE, body=ADMIN, title="All complaints",
                                  rows=rows, cats=cats, statuses=STATUSES)

@app.route("/admin/update/<int:cid>", methods=["POST"])
@login_required("admin")
def update(cid):
    new = request.form.get("status", ""); remark = request.form.get("remark", "").strip()
    c = db().execute("SELECT * FROM complaints WHERE id=?", (cid,)).fetchone()
    if not c: abort(404)
    if new not in STATUSES:
        flash("Invalid status.", "err")
    elif new != c["status"]:
        db().execute("UPDATE complaints SET status=? WHERE id=?", (new, cid))
        db().execute("INSERT INTO status_history(complaint_id,old_status,new_status,remark,changed_at) VALUES(?,?,?,?,?)",
                     (cid, c["status"], new, remark, now()))
        db().commit(); flash(f"Complaint #{cid} set to {new}.", "ok")
    return redirect(url_for("admin"))

@app.route("/admin/summary")
@login_required("admin")
def summary():
    total = db().execute("SELECT COUNT(*) n FROM complaints").fetchone()["n"]
    by_status = {s: 0 for s in STATUSES}
    for r in db().execute("SELECT status, COUNT(*) n FROM complaints GROUP BY status"):
        by_status[r["status"]] = r["n"]
    by_cat = db().execute("""SELECT k.name, COUNT(c.id) n FROM categories k
        LEFT JOIN complaints c ON c.category_id=k.id GROUP BY k.id""").fetchall()
    history = db().execute("""SELECT h.*, c.title FROM status_history h
        JOIN complaints c ON c.id=h.complaint_id ORDER BY h.id DESC LIMIT 10""").fetchall()
    rate = round(100 * by_status["Resolved"] / total, 1) if total else 0
    return render_template_string(PAGE, body=SUMMARY, title="Complaint summary", total=total,
                                  by_status=by_status, by_cat=by_cat, history=history, rate=rate)

# ---------- Templates ----------
PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" href="{{ url_for('static', filename='favicon.ico') }}" sizes="any">
<link rel="icon" type="image/png" href="{{ url_for('static', filename='favicon.png') }}" sizes="512x512">
<link rel="apple-touch-icon" href="{{ url_for('static', filename='favicon.png') }}">
<title>{{ title }} - CCMS</title>
<style>
:root{--navy:#13243a;--navy-2:#1b304b;--emerald:#16866f;--emerald-dark:#106e5b;--bg:#f3f6f8;--card:#fff;--text:#1c2b3a;--muted:#697789;--line:#e3e9ef;--amber:#c48735;--red:#b84b4b;--blue:#477ca9}
*{box-sizing:border-box}body{margin:0;font-family:Inter,"Segoe UI",Arial,sans-serif;color:var(--text);background:var(--bg);font-size:15px}
a{color:var(--emerald);text-decoration:none}a:hover{color:var(--emerald-dark)}
.auth-page{min-height:100vh;display:grid;grid-template-columns:minmax(320px,44%) 1fr;background:#fff}
.auth-brand{position:relative;display:flex;flex-direction:column;justify-content:flex-end;padding:56px;background:linear-gradient(180deg,rgba(19,36,58,.16) 0%,rgba(19,36,58,.82) 100%),url("{{ url_for('static', filename='login-background.jpg') }}") center center/cover no-repeat;color:#fff;overflow:hidden}
.auth-brand:before{content:"";position:absolute;width:420px;height:420px;border:1px solid rgba(255,255,255,.09);border-radius:50%;right:-220px;top:-100px}
.auth-brand:after{content:"";position:absolute;width:260px;height:260px;border:1px solid rgba(255,255,255,.07);border-radius:50%;right:-90px;top:-20px}
.brand-mark{position:absolute;top:42px;left:56px;display:flex;align-items:center;gap:12px;font-weight:700;font-size:20px;letter-spacing:.2px}
.brand-icon{width:42px;height:42px;border-radius:10px;background:var(--emerald);display:grid;place-items:center;font-size:22px}
.auth-brand h2{font-size:38px;line-height:1.15;margin:0 0 16px;max-width:460px;position:relative}.auth-brand p{max-width:430px;color:#c8d3df;line-height:1.7;margin:0;position:relative}
.auth-content{display:grid;place-items:center;padding:48px}.auth-card{width:min(430px,100%)}.auth-card h1{font-size:30px;margin:0 0 8px}.auth-subtitle{color:var(--muted);margin:0 0 28px}
.form-group{margin-bottom:18px}.form-group label,.field-label{display:block;font-weight:650;margin-bottom:8px;font-size:13px}
input,select,textarea{width:100%;border:1px solid var(--line);border-radius:8px;background:#fff;color:var(--text);font:inherit;padding:12px 13px;transition:.15s}
textarea{resize:vertical}.form-group input:focus,select:focus,textarea:focus{outline:none;border-color:#72af9f;box-shadow:0 0 0 3px rgba(22,134,111,.10)}
.primary-btn,.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;border:0;border-radius:8px;background:var(--emerald);color:#fff;font-weight:700;padding:11px 18px;cursor:pointer;transition:.15s}.primary-btn{width:100%;padding:13px}.primary-btn:hover,.btn:hover{background:var(--emerald-dark);color:#fff}
:focus-visible{outline:3px solid #e8b760;outline-offset:2px}.auth-switch{text-align:center;color:var(--muted);margin-top:22px}
.msg{border-radius:8px;padding:12px 14px;margin-bottom:18px;border:1px solid}.ok{background:#edf8f4;border-color:#b9ded3;color:#176451}.err{background:#fff1ef;border-color:#e9c2bc;color:#9a3c32}
.shell{display:grid;grid-template-columns:240px minmax(0,1fr);min-height:100vh}
.sidebar{background:var(--navy);color:#fff;padding:24px 18px;display:flex;flex-direction:column;position:sticky;top:0;height:100vh}
.side-brand{display:flex;align-items:center;gap:11px;padding:0 8px 26px;font-size:18px;font-weight:750;border-bottom:1px solid rgba(255,255,255,.08)}
.side-brand .brand-icon{width:38px;height:38px;border-radius:9px;font-size:18px}
.nav{display:flex;flex-direction:column;gap:6px;margin-top:24px}.nav a{display:flex;align-items:center;gap:11px;color:#bfcbd8;padding:11px 12px;border-radius:8px;font-weight:600}.nav a:hover,.nav a.active{background:rgba(255,255,255,.09);color:#fff}
.nav-dot{width:7px;height:7px;border-radius:50%;background:currentColor;opacity:.75}.side-user{margin-top:auto;border-top:1px solid rgba(255,255,255,.08);padding:18px 8px 2px}.side-user strong{display:block;font-size:13px}.side-user span{display:block;color:#94a6ba;font-size:12px;margin:3px 0 12px}.side-user a{color:#d1dae4;font-size:13px}
.workspace{min-width:0}.topbar{height:72px;background:#fff;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;padding:0 34px}.topbar h1{font-size:20px;margin:0}.topbar-meta{color:var(--muted);font-size:13px}
.content{max-width:1180px;margin:0 auto;padding:32px 34px}.page-head{display:flex;align-items:flex-end;justify-content:space-between;margin-bottom:24px}.page-head h1{font-size:26px;margin:0 0 5px}.page-head p{color:var(--muted);margin:0}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;box-shadow:0 3px 14px rgba(27,48,75,.035)}.card-pad{padding:22px}
.stats-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px;margin-bottom:20px}.stat{padding:20px}.stat-label{color:var(--muted);font-size:13px;font-weight:650}.stat-value{display:block;font-size:30px;font-weight:800;margin-top:7px}
.table-card{overflow:hidden}.table-wrap{overflow-x:auto}table{width:100%;border-collapse:collapse}th{background:#f8fafb;color:#657386;font-size:12px;text-transform:uppercase;letter-spacing:.055em;text-align:left;padding:13px 16px;border-bottom:1px solid var(--line)}td{padding:15px 16px;border-bottom:1px solid var(--line);vertical-align:middle}tr:last-child td{border-bottom:0}tbody tr:hover{background:#fbfcfd}.complaint-title{font-weight:700;display:block;margin-bottom:4px}.complaint-desc,.small{color:var(--muted);font-size:12px}
.tag{display:inline-flex;border-radius:999px;padding:5px 9px;font-size:12px;font-weight:750;white-space:nowrap}.pending{background:#fff4df;color:#98702c}.in-progress{background:#edf3fa;color:#477ca9}.resolved{background:#eaf6f2;color:#16866f}
.filters{display:flex;gap:10px;align-items:center;margin-bottom:16px}.filters select{width:auto;min-width:170px;padding:9px 12px}.filters .btn{padding:9px 16px}
.inline-form{display:flex;gap:7px;align-items:center}.inline-form select{width:145px;padding:8px}.inline-form input{width:150px;padding:8px}.inline-form .btn{padding:8px 12px}
.empty{text-align:center;padding:48px 20px;color:var(--muted)}.empty-icon{width:48px;height:48px;border-radius:12px;background:#edf3f1;color:var(--emerald);display:grid;place-items:center;margin:0 auto 12px;font-size:22px}
.summary-table+.summary-table{margin-top:20px}.section-title{font-size:16px;margin:0 0 12px}.category-count{font-weight:750}
@media(max-width:900px){.shell{grid-template-columns:82px minmax(0,1fr)}.sidebar{padding:20px 12px}.side-brand{justify-content:center;padding-inline:0}.side-brand span:last-child,.nav a span:last-child,.side-user strong,.side-user span{display:none}.nav a{justify-content:center}.side-user{text-align:center}.stats-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.auth-brand{display:none}.auth-page{grid-template-columns:1fr}}
@media(max-width:600px){.shell{display:block}.sidebar{position:relative;width:100%;height:auto;padding:12px 16px}.side-brand{border:0;padding:0}.side-brand span:last-child,.side-user{display:none}.nav{position:absolute;right:12px;top:10px;flex-direction:row;margin:0}.nav a{padding:9px}.nav a span:last-child{display:none}.workspace{min-height:calc(100vh - 64px)}.topbar{height:58px;padding:0 18px}.topbar-meta{display:none}.content{padding:22px 16px}.stats-grid{grid-template-columns:1fr 1fr}.page-head{align-items:flex-start}.filters{flex-wrap:wrap}.filters select{flex:1}.inline-form{flex-wrap:wrap}.auth-content{padding:28px 20px}.auth-card h1{font-size:26px}}
</style></head><body>
{% if session.uid %}
<div class="shell"><aside class="sidebar">
<div class="side-brand"><div class="brand-icon">&#10003;</div><span>CCMS</span></div>
<nav class="nav">
{% if session.role=='admin' %}
<a href="{{ url_for('admin') }}" class="{{ 'active' if title=='All complaints' }}"><span class="nav-dot"></span><span>Complaints</span></a>
<a href="{{ url_for('summary') }}" class="{{ 'active' if title=='Complaint summary' }}"><span class="nav-dot"></span><span>Summary</span></a>
{% else %}
<a href="{{ url_for('submit') }}" class="{{ 'active' if title=='New complaint' }}"><span class="nav-dot"></span><span>Submit complaint</span></a>
<a href="{{ url_for('my_complaints') }}" class="{{ 'active' if title=='My complaints' }}"><span class="nav-dot"></span><span>My complaints</span></a>
{% endif %}
</nav>
<div class="side-user"><strong>{{ session.name }}</strong><span>{{ session.role|title }}</span><a href="{{ url_for('logout') }}">Log out</a></div>
</aside><div class="workspace"><header class="topbar"><h1>Campus Services</h1><div class="topbar-meta">Maintenance management system</div></header>
<main class="content">{% for cat,m in get_flashed_messages(with_categories=true) %}<div class="msg {{ cat }}" role="alert">{{ m }}</div>{% endfor %}{{ body|safe }}</main></div></div>
{% else %}
<div class="auth-page"><section class="auth-brand"><div class="brand-mark"><div class="brand-icon">&#10003;</div><span>CCMS</span></div>
<h2>Campus services,<br>made simpler.</h2><p>Submit maintenance concerns, track progress, and keep campus operations moving.</p></section>
<main class="auth-content"><div class="auth-card">{% for cat,m in get_flashed_messages(with_categories=true) %}<div class="msg {{ cat }}" role="alert">{{ m }}</div>{% endfor %}{{ body|safe }}</div></main></div>
{% endif %}
</body></html>"""

# body templates are rendered first, then injected into PAGE
REGISTER = """<h1>Create your account</h1><p class="auth-subtitle">Register as a student to submit campus complaints.</p>
<form method="post"><div class="form-group"><label>Full name</label><input name="name" placeholder="Enter your full name" required></div>
<div class="form-group"><label>Email address</label><input name="email" type="email" placeholder="you@campus.edu" required></div>
<div class="form-group"><label>Password</label><input name="password" type="password" placeholder="At least 6 characters" required minlength="6"></div>
<button class="primary-btn">Create account</button></form><p class="auth-switch">Already have an account? <a href="/login">Sign in</a></p>"""
LOGIN = """<h1>Welcome back</h1><p class="auth-subtitle">Sign in to continue to Campus Services.</p>
<form method="post"><div class="form-group"><label>Email address</label><input name="email" type="email" placeholder="you@campus.edu" required></div>
<div class="form-group"><label>Password</label><input name="password" type="password" placeholder="Enter your password" required></div>
<button class="primary-btn">Sign in</button></form><p class="auth-switch">New student? <a href="/register">Create an account</a></p>"""
SUBMIT = """<div class="page-head"><div><h1>Submit a complaint</h1><p>Tell us what needs attention and where.</p></div></div>
<div class="card card-pad" style="max-width:760px"><form method="post"><div class="form-group"><label>Category</label><select name="category_id" required>
<option value="">Choose a category</option>{% for c in cats %}<option value="{{ c.id }}">{{ c.name }}</option>{% endfor %}</select></div>
<div class="form-group"><label>Title</label><input name="title" placeholder="A short, clear summary" required minlength="5"></div>
<div class="form-group"><label>Details</label><textarea name="description" rows="7" placeholder="Describe the issue, location, and any useful context." required minlength="10"></textarea></div>
<button class="primary-btn" style="width:auto">Submit complaint</button></form></div>"""
MY = """<div class="page-head"><div><h1>My complaints</h1><p>Review submissions and their current status.</p></div><a class="btn" href="/submit">+ New complaint</a></div>
{% if not rows %}<div class="card empty"><div class="empty-icon">&#43;</div><strong>No complaints submitted</strong><p>Create your first complaint when a campus service needs attention.</p><a class="btn" href="/submit">Submit complaint</a></div>{% else %}
<div class="card table-card"><div class="table-wrap"><table><thead><tr><th>#</th><th>Category</th><th>Complaint</th><th>Status</th><th>Submitted</th></tr></thead><tbody>
{% for r in rows %}<tr><td>#{{ r.id }}</td><td>{{ r.cat }}</td><td><span class="complaint-title">{{ r.title }}</span><span class="complaint-desc">{{ r.description }}</span></td><td><span class="tag {{ r.status.lower().replace(' ', '-') }}">{{ r.status }}</span></td><td class="small">{{ r.created_at }}</td></tr>{% endfor %}</tbody></table></div></div>{% endif %}"""
ADMIN = """<div class="page-head"><div><h1>All complaints</h1><p>Review and update campus maintenance requests.</p></div></div>
<form class="filters" method="get"><select name="status"><option value="">Any status</option>{% for s in statuses %}<option {{ 'selected' if s==request.args.get('status') }}>{{ s }}</option>{% endfor %}</select>
<select name="category"><option value="">Any category</option>{% for c in cats %}<option value="{{ c.id }}" {{ 'selected' if c.id|string==request.args.get('category') }}>{{ c.name }}</option>{% endfor %}</select><button class="btn">Filter</button></form>
{% if not rows %}<div class="card empty"><div class="empty-icon">&#9737;</div><strong>No complaints found</strong><p>No requests match the selected filters.</p></div>{% else %}<div class="card table-card"><div class="table-wrap"><table><thead><tr><th>#</th><th>Student</th><th>Category</th><th>Complaint</th><th>Status</th><th>Update</th></tr></thead><tbody>
{% for r in rows %}<tr><td>#{{ r.id }}</td><td><strong>{{ r.student }}</strong></td><td>{{ r.cat }}</td><td><span class="complaint-title">{{ r.title }}</span><span class="complaint-desc">{{ r.description }}</span></td><td><span class="tag {{ r.status.lower().replace(' ', '-') }}">{{ r.status }}</span></td>
<td><form class="inline-form" method="post" action="/admin/update/{{ r.id }}"><select name="status">{% for s in statuses %}<option {{ 'selected' if s==r.status }}>{{ s }}</option>{% endfor %}</select>
<input name="remark" placeholder="Remark"><button class="btn">Save</button></form></td></tr>{% endfor %}</tbody></table></div></div>{% endif %}"""
SUMMARY = """<div class="page-head"><div><h1>Complaint summary</h1><p>Operational overview and recent activity.</p></div></div>
<div class="stats-grid"><div class="card stat"><span class="stat-label">Total complaints</span><strong class="stat-value">{{ total }}</strong></div>{% for s,n in by_status.items() %}<div class="card stat"><span class="stat-label">{{ s }}</span><strong class="stat-value">{{ n }}</strong></div>{% endfor %}<div class="card stat"><span class="stat-label">Resolution rate</span><strong class="stat-value">{{ rate }}%</strong></div></div>
<div class="card card-pad summary-table"><h2 class="section-title">Complaints by category</h2><div class="table-wrap"><table><thead><tr><th>Category</th><th>Complaints</th></tr></thead><tbody>{% for c in by_cat %}<tr><td>{{ c.name }}</td><td class="category-count">{{ c.n }}</td></tr>{% endfor %}</tbody></table></div></div>
<div class="card card-pad summary-table" style="margin-top:20px"><h2 class="section-title">Recent status changes</h2>{% if not history %}<p class="small">No status changes yet.</p>{% else %}<div class="table-wrap"><table><thead><tr><th>Complaint</th><th>Change</th><th>Remark</th><th>When</th></tr></thead><tbody>
{% for h in history %}<tr><td><strong>{{ h.title }}</strong></td><td>{{ h.old_status }} &rarr; {{ h.new_status }}</td><td>{{ h.remark or '-' }}</td><td class="small">{{ h.changed_at }}</td></tr>{% endfor %}</tbody></table></div>{% endif %}</div>"""

# render body templates with context, then place into the page
_orig = render_template_string
def render_template_string(page, body=None, **ctx):  # noqa: F811
    inner = _orig(body, **ctx) if body else ""
    return _orig(page, body=inner, **ctx)

if __name__ == "__main__":
    init_db()
    app.run(debug=False)
