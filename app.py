import os, math, sqlite3, secrets
from datetime import date
from functools import wraps
from flask import Flask, g, render_template, request, redirect, url_for, session, flash, abort
from markupsafe import Markup
from werkzeug.security import generate_password_hash, check_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "db.sqlite")
MANAGER_CODE = os.environ.get("MANAGER_CODE", "MGR2026")
PER = 5
app = Flask(__name__)
app.secret_key = secrets.token_hex(16)

def hpw(p):
    return generate_password_hash(p, method="pbkdf2:sha256")

def init_db():
    if os.path.exists(DB):
        os.remove(DB)
    c = sqlite3.connect(DB)
    c.executescript("""
    CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT, name TEXT, email TEXT);
    CREATE TABLE events(id INTEGER PRIMARY KEY, guest_id INTEGER REFERENCES users(id), title TEXT, type TEXT,
      date TEXT, venue TEXT, guests INTEGER, budget REAL DEFAULT 0, status TEXT DEFAULT 'Pending');
    CREATE TABLE prices(id INTEGER PRIMARY KEY, item TEXT UNIQUE, price REAL);
    CREATE TABLE costs(id INTEGER PRIMARY KEY, event_id INTEGER REFERENCES events(id) ON DELETE CASCADE,
      item TEXT, qty INTEGER, unit_price REAL);
    CREATE VIEW v AS SELECT e.*, u.username owner,
      (SELECT COALESCE(SUM(qty*unit_price),0) FROM costs WHERE event_id=e.id) total
      FROM events e JOIN users u ON u.id=e.guest_id;
    INSERT INTO prices(item,price) VALUES('Venue hall',25000),('Catering per plate',350),('Decoration',8000),('Photography',12000);
    """)
    for u, p, r in [("manager", "manager123", "manager"), ("guest", "guest123", "guest")]:
        c.execute("INSERT INTO users(username,password,role,name,email) VALUES(?,?,?,?,'')", (u, hpw(p), r, u.title()))
    c.commit()
    c.close()

init_db()

def q(sql, args=(), one=False):
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    rows = g.db.execute(sql, args).fetchall()
    g.db.commit()
    return (rows[0] if rows else None) if one else rows

@app.teardown_appcontext
def close(_):
    if "db" in g:
        g.db.close()

@app.before_request
def csrf_check():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]:
        abort(400)

def login(role=None):
    def deco(f):
        @wraps(f)
        def wrap(*a, **k):
            if "uid" not in session:
                flash("Please log in first.")
                return redirect(url_for("sign_in", role=role or "guest"))
            if role and session["role"] != role:
                abort(403)
            return f(*a, **k)
        return wrap
    return deco

TOP = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>EventDesk</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
<link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;600;800&display=swap" rel="stylesheet">
<style>body{font-family:'Plus Jakarta Sans',sans-serif;background:#f5f6fa}.navbar{background:#2b2350}
h1{font-weight:800;color:#2b2350;font-size:1.8rem}.card{border:0;border-top:3px solid #2b2350}
.btn-primary{background:#2b2350;border-color:#2b2350}.btn-primary:hover{background:#44377a}</style></head><body>
<nav class="navbar navbar-expand-lg navbar-dark"><div class="container">
<a class="navbar-brand fw-bold" href="{{url_for('index')}}">EventDesk</a>
<button class="navbar-toggler" data-bs-toggle="collapse" data-bs-target="#n" aria-label="Menu"><span class="navbar-toggler-icon"></span></button>
<div class="collapse navbar-collapse" id="n"><ul class="navbar-nav me-auto">
{% set links=[('index','Home'),('about','About')] %}
{% if session.uid %}{% set links=links+[('dashboard','Dashboard'),('view_event','Events'),('view_budgets','Budgets'),('chatbot','Chatbot'),('profile','Profile')] %}{% endif %}
{% if session.role=='guest' %}{% set links=links+[('add_event','Add event'),('add_budget','Add budget')] %}{% endif %}
{% if session.role=='manager' %}{% set links=links+[('cost_management','Costs')] %}{% endif %}
{% for e,t in links %}<li class="nav-item"><a class="nav-link {{'active' if request.endpoint==e}}" href="{{url_for(e)}}">{{t}}</a></li>{% endfor %}</ul>
{% if session.uid %}<form method="post" action="{{url_for('logout')}}">{{csrf}}<button class="btn btn-outline-light btn-sm">Log out</button></form>
{% else %}<a class="nav-link text-white me-3" href="{{url_for('sign_in',role='guest')}}">Guest login</a>
<a class="nav-link text-white me-3" href="{{url_for('sign_in',role='manager')}}">Manager login</a>
<a class="btn btn-warning btn-sm" href="{{url_for('register')}}">Register</a>{% endif %}
</div></div></nav><main class="container py-4">
{% for m in get_flashed_messages() %}<div class="alert alert-info">{{m}}</div>{% endfor %}"""

BOTTOM = Markup('</main><script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script></body></html>')

PAGER = """<nav><ul class="pagination">{% for p in range(1,pages+1) %}<li class="page-item {{'active' if p==page}}">
<a class="page-link" href="{{url_for(request.endpoint,q=s,status=f,page=p)}}">{{p}}</a></li>{% endfor %}</ul></nav>"""

@app.context_processor
def layout():
    csrf = Markup('<input type="hidden" name="csrf" value="%s">') % session.get("csrf", "")
    top = app.jinja_env.from_string(TOP).render(session=session, request=request, csrf=csrf)
    return dict(csrf=csrf, top=Markup(top), bottom=BOTTOM)

def scope():
    return ("guest_id=?", [session["uid"]]) if session["role"] == "guest" else ("1=1", [])

def num(name, minimum=0):
    v = request.form.get(name, type=float)
    if v is None or not math.isfinite(v) or v < minimum:
        abort(400)
    return v

def own_event(eid):
    w, a = scope()
    return q(f"SELECT * FROM v WHERE id=? AND {w}", [eid] + a, True) or abort(404)

def refresh(eid):
    q("""UPDATE events SET status=CASE WHEN EXISTS(SELECT 1 FROM costs WHERE event_id=?)
         THEN 'Quoted' ELSE 'Pending' END WHERE id=?""", (eid, eid))

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/about")
def about():
    return render_template("about.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        f = request.form
        u, p, r = f["username"].strip(), f["password"], f["role"]
        if r not in ("guest", "manager") or not u or len(p) < 6:
            flash("Enter a username and a password of 6+ characters.")
        elif r == "manager" and f.get("code") != MANAGER_CODE:
            flash("Wrong manager code.")
        elif q("SELECT 1 FROM users WHERE username=?", (u,)):
            flash("That username is taken.")
        else:
            q("INSERT INTO users(username,password,role,name,email) VALUES(?,?,?,?,?)", (u, hpw(p), r, u, f["email"]))
            flash("Account created. Log in below.")
            return redirect(url_for("sign_in", role=r))
    return render_template("manager_guest_registration.html")

@app.route("/login/<any(guest,manager):role>", methods=["GET", "POST"])
def sign_in(role):
    if request.method == "POST":
        u = q("SELECT * FROM users WHERE username=? AND role=?", (request.form["username"], role), True)
        if u and check_password_hash(u["password"], request.form["password"]):
            session.clear()
            session.update(uid=u["id"], role=role)
            return redirect(url_for("dashboard"))
        flash("Incorrect username or password.")
    return render_template(f"{role}_login.html")

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("index"))

@app.route("/profile", methods=["GET", "POST"])
@login()
def profile():
    if request.method == "POST":
        q("UPDATE users SET name=?,email=? WHERE id=?", (request.form["name"], request.form["email"], session["uid"]))
        flash("Profile saved.")
    return render_template("profile.html", u=q("SELECT * FROM users WHERE id=?", (session["uid"],), True))

@app.route("/dashboard")
@login()
def dashboard():
    w, a = scope()
    rows = q(f"SELECT * FROM v WHERE {w}", a)
    status = {s: sum(r["status"] == s for r in rows) for s in ("Pending", "Quoted", "Approved", "Rejected")}
    return render_template("dashboard.html", status=status, names=[r["title"] for r in rows],
                           budgets=[r["budget"] for r in rows], totals=[r["total"] for r in rows])

def listing(template, filters):
    w, a = scope()
    s, f = request.args.get("q", ""), request.args.get("status", "")
    w += " AND (title LIKE ? OR venue LIKE ? OR type LIKE ?)"
    a += [f"%{s}%"] * 3
    if f in filters:
        w += " AND " + filters[f]
    count = q(f"SELECT COUNT(*) n FROM v WHERE {w}", a, True)["n"]
    pages = max(1, math.ceil(count / PER))
    page = min(max(request.args.get("page", 1, type=int), 1), pages)
    rows = q(f"SELECT * FROM v WHERE {w} ORDER BY date LIMIT ? OFFSET ?", a + [PER, (page - 1) * PER])
    pager = app.jinja_env.from_string(PAGER).render(request=request, pages=pages, page=page, s=s, f=f)
    return render_template(template, rows=rows, s=s, f=f, filters=filters, pager=Markup(pager))

@app.route("/events")
@login()
def view_event():
    return listing("view_event.html", {x: f"status='{x}'" for x in ("Pending", "Quoted", "Approved", "Rejected")})

@app.route("/budgets")
@login()
def view_budgets():
    return listing("view_budgets.html", {"Within budget": "total<=budget", "Over budget": "total>budget"})

@app.route("/event/new", methods=["GET", "POST"])
@app.route("/event/<int:eid>/edit", methods=["GET", "POST"])
@login("guest")
def add_event(eid=None):
    e = own_event(eid) if eid else None
    if request.method == "POST":
        f = request.form
        try:
            date.fromisoformat(f["date"])
        except ValueError:
            abort(400)
        vals = [f["title"], f["type"], f["date"], f["venue"], int(num("guests", 1))]
        if e:
            q("UPDATE events SET title=?,type=?,date=?,venue=?,guests=? WHERE id=?", vals + [eid])
            refresh(eid)
        else:
            q("INSERT INTO events(title,type,date,venue,guests,guest_id) VALUES(?,?,?,?,?,?)", vals + [session["uid"]])
        flash("Event saved.")
        return redirect(url_for("view_event"))
    return render_template("add_event.html", e=e)

@app.route("/event/<int:eid>/delete", methods=["POST"])
@login("guest")
def delete_event(eid):
    own_event(eid)
    q("DELETE FROM events WHERE id=?", (eid,))
    flash("Event deleted.")
    return redirect(url_for("view_event"))

@app.route("/event/<int:eid>/decide", methods=["POST"])
@login("guest")
def decide(eid):
    e = own_event(eid)
    if e["status"] != "Quoted" or request.form["total"] != f"{e['total']:.2f}":
        flash("The quote changed. Review it again.")
    else:
        status = "Approved" if request.form["decision"] == "approve" else "Rejected"
        q("UPDATE events SET status=? WHERE id=?", (status, eid))
        flash(f"Quote {status.lower()}.")
    return redirect(url_for("view_event"))

@app.route("/budget", methods=["GET", "POST"])
@login("guest")
def add_budget():
    if request.method == "POST":
        eid = int(num("event"))
        own_event(eid)
        q("UPDATE events SET budget=? WHERE id=?", (num("budget"), eid))
        flash("Budget saved.")
        return redirect(url_for("view_budgets"))
    return render_template("add_budget.html", events=q("SELECT * FROM v WHERE guest_id=?", (session["uid"],)))

@app.route("/costs", methods=["GET", "POST"])
@login("manager")
def cost_management():
    eid = request.args.get("event", type=int)
    if request.method == "POST":
        f = request.form
        action, rid = f["action"], f.get("id", type=int)
        if action == "price_delete":
            q("DELETE FROM prices WHERE id=?", (rid,))
        elif action == "price_save":
            item, price = f["item"].strip(), num("price")
            if q("SELECT 1 FROM prices WHERE item=? AND id IS NOT ?", (item, rid)):
                flash("That item already has a price.")
            elif rid:
                q("UPDATE prices SET item=?,price=? WHERE id=?", (item, price, rid))
            else:
                q("INSERT INTO prices(item,price) VALUES(?,?)", (item, price))
        else:
            own_event(eid)
            if action == "cost_delete":
                q("DELETE FROM costs WHERE id=? AND event_id=?", (rid, eid))
            else:
                item = f["item"].strip()
                known = q("SELECT price FROM prices WHERE item=?", (item,), True)
                price = num("price") if f["price"] or not known else known["price"]
                vals = (item, int(num("qty", 1)), price)
                if rid:
                    q("UPDATE costs SET item=?,qty=?,unit_price=? WHERE id=? AND event_id=?", vals + (rid, eid))
                else:
                    q("INSERT INTO costs(item,qty,unit_price,event_id) VALUES(?,?,?,?)", vals + (eid,))
            refresh(eid)
        return redirect(url_for("cost_management", event=eid))
    return render_template("cost_management.html", eid=eid,
        events=q("SELECT * FROM v ORDER BY date"), prices=q("SELECT * FROM prices"),
        costs=q("SELECT * FROM costs WHERE event_id=?", (eid,)),
        cost=q("SELECT * FROM costs WHERE id=? AND event_id=?", (request.args.get("edit"), eid), True),
        price=q("SELECT * FROM prices WHERE id=?", (request.args.get("price"),), True))

QUESTIONS = {"count": "How many events are there?", "waiting": "Which quotes await approval?",
             "upcoming": "What are the upcoming events?", "money": "Total budget and approved cost?",
             "prices": "What is the price list?", "event": "Status and budget of the selected event?",
             "breakdown": "Cost breakdown of the selected event?"}

@app.route("/chatbot")
@login()
def chatbot():
    key, eid = request.args.get("q"), request.args.get("event", type=int)
    w, a = scope()
    rows = q(f"SELECT * FROM v WHERE {w} ORDER BY date", a)
    e = next((r for r in rows if r["id"] == eid), None)
    ans = []
    if key == "count":
        ans = [f"{len(rows)} event(s)."]
    elif key in ("waiting", "upcoming"):
        ans = [f"{r['title']} on {r['date']}: ₹{r['total']:,.2f}" for r in rows
               if (r["status"] == "Quoted" if key == "waiting" else r["date"] >= date.today().isoformat())]
    elif key == "money":
        ans = [f"Total budget: ₹{sum(r['budget'] for r in rows):,.2f}",
               f"Approved cost: ₹{sum(r['total'] for r in rows if r['status'] == 'Approved'):,.2f}"]
    elif key == "prices":
        ans = [f"{p['item']}: ₹{p['price']:,.2f}" for p in q("SELECT * FROM prices")]
    elif key in ("event", "breakdown") and not e:
        ans = ["Select an event first."]
    elif key == "event":
        ans = [f"Status: {e['status']}", f"Budget: ₹{e['budget']:,.2f}", f"Cost: ₹{e['total']:,.2f}",
               f"Remaining: ₹{e['budget'] - e['total']:,.2f}"]
    elif key == "breakdown":
        ans = [f"{c['item']}: {c['qty']} × ₹{c['unit_price']:,.2f}" for c in q("SELECT * FROM costs WHERE event_id=?", (eid,))]
    if key in QUESTIONS and not ans:
        ans = ["No records found."]
    return render_template("chatbot.html", questions=QUESTIONS, events=rows, key=key, eid=eid, ans=ans)

if __name__ == "__main__":
    app.run()