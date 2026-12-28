"""WARNING: Intentionally vulnerable local demo target (Morrow Market).
Used solely for local passive SOC monitoring demos against 127.0.0.1.
Do NOT deploy publicly or use real user data / credentials / payments.
"""
import os, sqlite3
from datetime import datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, g, abort
from werkzeug.security import generate_password_hash, check_password_hash

ROOT = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(ROOT, "instance", "morrow.db")
os.makedirs(os.path.dirname(DB), exist_ok=True)

app = Flask(__name__)
app.config.update(SECRET_KEY=os.environ.get("SECRET_KEY", "change-this-secret-before-deployment"),
                  SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")

PRODUCTS = [
    ("Sculptural Ceramic Vase","Home objects","A softly sculpted stoneware vase made for everyday stems or quiet shelf moments.",42.00,"◒","#e9e2d7"),
    ("Linen Cushion Cover","Textiles","Relaxed European flax linen with a naturally lived-in texture.",34.00,"▧","#e5e9df"),
    ("Arc Table Lamp","Lighting","A warm, ambient glow with a clean architectural silhouette.",89.00,"◓","#e8e2d9"),
    ("Everyday Tote","Accessories","A durable, roomy cotton canvas carry-all for the everyday.",28.00,"▱","#e3e8e4"),
    ("Oak Catchall Tray","Home objects","A considered landing place for keys, jewellery and small essentials.",36.00,"▰","#e9e4d8"),
    ("Ribbed Glass Set","Dining","Four tactile glasses that make the daily ritual feel special.",31.00,"▥","#e1e8e7"),
    ("Woven Throw","Textiles","A soft, textured layer for slow mornings and relaxed evenings.",76.00,"▤","#e8e3dc"),
    ("Minimal Planter","Home objects","A clean-lined planter that gives your favourite greenery room to grow.",25.00,"◉","#e2e9df")
]

def connect():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def close_db(_):
    con = g.pop("db", None)
    if con: con.close()

def initialize():
    with sqlite3.connect(DB) as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,category TEXT NOT NULL,description TEXT NOT NULL,price REAL NOT NULL,glyph TEXT NOT NULL,tone TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,total REAL NOT NULL,status TEXT NOT NULL,created_at TEXT NOT NULL,FOREIGN KEY(user_id) REFERENCES users(id));
        CREATE TABLE IF NOT EXISTS order_items(id INTEGER PRIMARY KEY AUTOINCREMENT,order_id INTEGER NOT NULL,product_id INTEGER NOT NULL,quantity INTEGER NOT NULL,unit_price REAL NOT NULL,FOREIGN KEY(order_id) REFERENCES orders(id),FOREIGN KEY(product_id) REFERENCES products(id));
        """)
        if con.execute("SELECT COUNT(*) FROM products").fetchone()[0] == 0:
            con.executemany("INSERT INTO products(name,category,description,price,glyph,tone) VALUES(?,?,?,?,?,?)", PRODUCTS)
initialize()

def user():
    if session.get("uid"):
        return connect().execute("SELECT id,name,email,created_at FROM users WHERE id=?",(session["uid"],)).fetchone()
    return None

@app.context_processor
def common():
    cart = session.get("cart", {})
    return {"current_user": user(), "cart_count": sum(int(v) for v in cart.values()), "year": datetime.now().year}

def auth_required(fn):
    @wraps(fn)
    def inner(*a, **kw):
        if not session.get("uid"):
            flash("Sign in to continue to your account.", "warning")
            return redirect(url_for("login", next=request.path))
        return fn(*a, **kw)
    return inner

@app.route("/")
def home():
    featured=connect().execute("SELECT * FROM products ORDER BY id LIMIT 4").fetchall()
    return render_template("home.html", featured=featured)

@app.route("/shop")
def shop():
    category=request.args.get("category","All")
    search=request.args.get("q","").strip()
    sql="SELECT * FROM products WHERE 1=1"; args=[]
    if category!="All": sql+=" AND category=?"; args.append(category)
    if search: sql+=" AND (name LIKE ? OR description LIKE ?)"; args.extend([f"%{search}%",f"%{search}%"])
    rows=connect().execute(sql+" ORDER BY id",args).fetchall()
    categories=[r["category"] for r in connect().execute("SELECT DISTINCT category FROM products ORDER BY category")]
    return render_template("shop.html", products=rows, categories=categories, selected=category, q=search)

@app.route("/product/<int:pid>")
def product(pid):
    item=connect().execute("SELECT * FROM products WHERE id=?",(pid,)).fetchone()
    if not item: abort(404)
    return render_template("product.html", item=item)

@app.route("/cart")
def cart():
    cart=session.get("cart",{})
    items=[]; total=0
    for pid, qty in cart.items():
        p=connect().execute("SELECT * FROM products WHERE id=?",(int(pid),)).fetchone()
        if p:
            line=dict(p); line["qty"]=int(qty); line["line_total"]=p["price"]*int(qty)
            items.append(line); total+=line["line_total"]
    return render_template("cart.html", items=items,total=total)

@app.route("/cart/add/<int:pid>", methods=["POST"])
def add_cart(pid):
    if not connect().execute("SELECT id FROM products WHERE id=?",(pid,)).fetchone(): abort(404)
    cart=session.get("cart",{})
    cart[str(pid)]=min(20,int(cart.get(str(pid),0))+max(1,int(request.form.get("quantity",1))))
    session["cart"]=cart
    flash("Added to your bag.", "success")
    return redirect(request.referrer or url_for("shop"))

@app.route("/cart/update/<int:pid>", methods=["POST"])
def update_cart(pid):
    cart=session.get("cart",{})
    qty=int(request.form.get("quantity",1))
    if qty<=0: cart.pop(str(pid),None)
    else: cart[str(pid)]=min(20,qty)
    session["cart"]=cart
    return redirect(url_for("cart"))

@app.route("/register",methods=["GET","POST"])
def register():
    if request.method=="POST":
        name=request.form.get("name","").strip(); email=request.form.get("email","").strip().lower()
        pw=request.form.get("password",""); confirm=request.form.get("confirm_password","")
        if not name or not email or len(pw)<8: flash("Enter your name, email and a password of at least 8 characters.","danger")
        elif pw!=confirm: flash("Passwords do not match.","danger")
        else:
            try:
                cur=connect().execute("INSERT INTO users(name,email,password_hash,created_at) VALUES(?,?,?,?)",(name,email,generate_password_hash(pw),datetime.utcnow().isoformat(timespec="seconds")))
                connect().commit(); session.clear(); session["uid"]=cur.lastrowid
                flash("Your Morrow account is ready.","success"); return redirect(url_for("dashboard"))
            except sqlite3.IntegrityError: flash("That email already has an account. Sign in instead.","danger")
    return render_template("auth.html",mode="register")

@app.route("/login",methods=["GET","POST"])
def login():
    if request.method=="POST":
        email=request.form.get("email","").strip().lower(); pw=request.form.get("password","")
        row=connect().execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()
        if row and check_password_hash(row["password_hash"],pw):
            session.clear(); session["uid"]=row["id"]; flash("Welcome back.","success")
            return redirect(request.args.get("next") or url_for("dashboard"))
        flash("Email or password is incorrect.","danger")
    return render_template("auth.html",mode="login")

@app.route("/logout",methods=["POST"])
@auth_required
def logout():
    session.clear(); flash("You have signed out.","success"); return redirect(url_for("home"))

@app.route("/checkout",methods=["GET","POST"])
@auth_required
def checkout():
    cart=session.get("cart",{})
    lines=[]; total=0
    for pid,qty in cart.items():
        p=connect().execute("SELECT * FROM products WHERE id=?",(int(pid),)).fetchone()
        if p:
            q=int(qty); lines.append((p,q)); total+=p["price"]*q
    if not lines:
        flash("Your bag is empty.","warning"); return redirect(url_for("shop"))
    if request.method=="POST":
        required=["address","city","postal"]
        if any(not request.form.get(k,"").strip() for k in required):
            flash("Complete all delivery address fields.","danger")
        else:
            cur=connect().execute("INSERT INTO orders(user_id,total,status,created_at) VALUES(?,?,?,?)",(session["uid"],total,"Confirmed",datetime.utcnow().isoformat(timespec="seconds")))
            oid=cur.lastrowid
            for p,q in lines:
                connect().execute("INSERT INTO order_items(order_id,product_id,quantity,unit_price) VALUES(?,?,?,?)",(oid,p["id"],q,p["price"]))
            connect().commit(); session["cart"]={}; session["last_order"]=oid
            return redirect(url_for("order_success",oid=oid))
    return render_template("checkout.html",lines=lines,total=total)

@app.route("/order-success/<int:oid>")
@auth_required
def order_success(oid):
    order=connect().execute("SELECT * FROM orders WHERE id=? AND user_id=?",(oid,session["uid"])).fetchone()
    if not order: abort(404)
    return render_template("success.html",order=order)

@app.route("/orders")
@auth_required
def orders():
    rows=connect().execute("SELECT * FROM orders WHERE user_id=? ORDER BY id DESC",(session["uid"],)).fetchall()
    return render_template("orders.html",orders=rows)

@app.route("/dashboard")
@auth_required
def dashboard():
    uid=session["uid"]
    count=connect().execute("SELECT COUNT(*) n FROM orders WHERE user_id=?",(uid,)).fetchone()["n"]
    spent=connect().execute("SELECT COALESCE(SUM(total),0) n FROM orders WHERE user_id=?",(uid,)).fetchone()["n"]
    recent=connect().execute("SELECT * FROM orders WHERE user_id=? ORDER BY id DESC LIMIT 3",(uid,)).fetchall()
    return render_template("dashboard.html",order_count=count,spent=spent,recent=recent)

@app.route("/health")
def health(): return {"status":"ok","service":"Morrow Market"}

if __name__=="__main__":
    app.run(host="127.0.0.1",port=8080,debug=False)
