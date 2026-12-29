import os, io, sqlite3, hmac, secrets, re, hashlib, base64
from datetime import datetime, timedelta
from email.message import EmailMessage
from google.oauth2.credentials import Credentials
from google.auth.transport.requests import Request
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError
import httplib2
from google_auth_httplib2 import AuthorizedHttp
from functools import wraps
import qrcode
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, send_file, abort
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
from markupsafe import Markup
from email_validator import validate_email, EmailNotValidError
BASE_DIR=os.path.abspath(os.path.dirname(__file__))
# Always load this project's own .env, even if Python is launched from another folder.
load_dotenv(dotenv_path=os.path.join(BASE_DIR, '.env'), override=False)
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

DB_PATH=os.environ.get('DATABASE_PATH', os.path.join(BASE_DIR,'smartqr.db'))
os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
_secret=os.environ.get('SECRET_KEY','').strip() or secrets.token_hex(32)
app=Flask(__name__); app.config.update(SECRET_KEY=_secret,DATABASE=DB_PATH,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Lax',SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE','0')=='1',MAX_CONTENT_LENGTH=2*1024*1024)
def send_password_reset_email(recipient_email, reset_link):
    """Send a password-reset email through the Gmail API using environment variables."""
    required = (
        "GMAIL_CLIENT_ID",
        "GMAIL_CLIENT_SECRET",
        "GMAIL_REFRESH_TOKEN",
        "GMAIL_SENDER_EMAIL",
    )
    missing = [name for name in required if not os.getenv(name, "").strip()]
    if missing:
        print(
            "Password reset email not sent: missing Gmail configuration:",
            ", ".join(missing),
            flush=True,
        )
        return False

    msg = EmailMessage()
    msg["Subject"] = "SmartQR - Password Reset"
    msg["From"] = os.environ["GMAIL_SENDER_EMAIL"].strip()
    msg["To"] = recipient_email
    msg.set_content(f"""Hello,

We received a request to reset your SmartQR account password.

Click the link below to reset your password:

{reset_link}

This link is valid for 30 minutes and can only be used once.

If you did not request this password reset, please ignore this email.

Regards,
SmartQR Restaurant System
""")

    try:
        credentials = Credentials(
            token=None,
            refresh_token=os.environ["GMAIL_REFRESH_TOKEN"].strip(),
            token_uri=os.getenv(
                "GMAIL_TOKEN_URI", "https://oauth2.googleapis.com/token"
            ),
            client_id=os.environ["GMAIL_CLIENT_ID"].strip(),
            client_secret=os.environ["GMAIL_CLIENT_SECRET"].strip(),
            scopes=["https://www.googleapis.com/auth/gmail.send"],
        )
        credentials.refresh(Request())

        # Bound the HTTP request so an email-provider delay does not hang a worker indefinitely.
        http = AuthorizedHttp(credentials, http=httplib2.Http(timeout=20))
        service = build("gmail", "v1", http=http, cache_discovery=False)
        raw_message = base64.urlsafe_b64encode(msg.as_bytes()).decode("utf-8")
        service.users().messages().send(
            userId="me",
            body={"raw": raw_message},
        ).execute()
        return True

    except HttpError as exc:
        status = getattr(getattr(exc, "resp", None), "status", "unknown")
        print(f"Password reset Gmail API error: HTTP {status}", flush=True)
        return False
    except Exception as exc:
        # Do not print credentials, refresh tokens, or the reset link to application logs.
        print("Password reset Gmail API error:", type(exc).__name__, flush=True)
        return False

def create_password_reset_token(role, email):
    print("DEBUG: create_password_reset_token CALLED")
    email = (email or '').strip().lower()

    with db_conn() as db:
        if role == 'customer':
            user = db.execute(
                'SELECT id, email FROM customers WHERE lower(email)=?',
                (email,)
            ).fetchone()

        elif role in ('Staff', 'Manager'):
            user = db.execute(
                'SELECT id, email FROM staff WHERE lower(email)=? AND role=?',
                (email, role)
            ).fetchone()

        else:
            return False

        if not user or not user['email']:
            print(f"PASSWORD RESET: Account not found for role={role}", flush=True)
            return False

        print(f"PASSWORD RESET: Account found for role={role}", flush=True)

        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()

        now = datetime.utcnow()
        expires_at = (now + timedelta(minutes=30)).isoformat()

        # Invalidate older unused reset links for this account.
        db.execute(
            '''UPDATE password_reset_tokens
               SET used_at=?
               WHERE role=? AND user_id=? AND used_at IS NULL''',
            (now.isoformat(), role, user['id'])
        )

        db.execute(
            '''INSERT INTO password_reset_tokens
               (role, user_id, token_hash, expires_at, created_at)
               VALUES (?, ?, ?, ?, ?)''',
            (role, user['id'], token_hash, expires_at, now.isoformat())
        )

        public_base_url = os.getenv(
        'PUBLIC_BASE_URL',
        'https://smartqr-restaurant-system-b6q1.onrender.com'
    ).rstrip('/')
        print("DEBUG - RESET BASE URL:", public_base_url)

    reset_link = (
        f"{public_base_url}"
        f"{url_for('reset_password', token=token)}"
    )

    email_sent = send_password_reset_email(user['email'], reset_link)
    print(f"PASSWORD RESET: Email send result={email_sent}", flush=True)
    return email_sent
def handle_forgot_password(role):
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()

        reset_result = create_password_reset_token(role, email)
        print(f"PASSWORD RESET: Route completed for role={role}; result={reset_result}", flush=True)

        flash(
            'If an account exists with that email, '
            'a password reset link will be sent.',
            'success'
        )

        return redirect(url_for(request.endpoint))

    return render_template('forgot_password.html', role=role)


@app.route('/customer/forgot-password', methods=['GET', 'POST'])
def customer_forgot_password():
    return handle_forgot_password('customer')


@app.route('/staff/forgot-password', methods=['GET', 'POST'])
def staff_forgot_password():
    return handle_forgot_password('Staff')


@app.route('/manager/forgot-password', methods=['GET', 'POST'])
def manager_forgot_password():
    return handle_forgot_password('Manager')
@app.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    now = datetime.utcnow().isoformat()

    with db_conn() as db:
        reset_data = db.execute(
            '''SELECT * FROM password_reset_tokens
               WHERE token_hash = ?
               AND used_at IS NULL
               AND expires_at > ?''',
            (token_hash, now)
        ).fetchone()

        if not reset_data:
            flash('This password reset link is invalid or expired.', 'danger')
            return redirect(url_for('customer_login'))

        if request.method == 'POST':
            password = request.form.get('password', '')
            confirm_password = request.form.get('confirm_password', '')

            if len(password) < 8:
                flash('Password must contain at least 8 characters.', 'danger')
                return render_template('reset_password.html')

            if password != confirm_password:
                flash('Passwords do not match.', 'danger')
                return render_template('reset_password.html')

            new_hash = generate_password_hash(password)

            if reset_data['role'] == 'customer':
                db.execute(
                    'UPDATE customers SET password_hash=? WHERE id=?',
                    (new_hash, reset_data['user_id'])
                )
            else:
                db.execute(
                    'UPDATE staff SET password_hash=? WHERE id=? AND role=?',
                    (new_hash, reset_data['user_id'], reset_data['role'])
                )

            db.execute(
                'UPDATE password_reset_tokens SET used_at=? WHERE id=?',
                (now, reset_data['id'])
            )

            flash('Password reset successful. Please login.', 'success')

            if reset_data['role'] == 'customer':
                return redirect(url_for('customer_login'))
            elif reset_data['role'] == 'Staff':
                return redirect(url_for('staff_login'))
            else:
                return redirect(url_for('manager_login'))

    return render_template('reset_password.html')
STATUSES=['Pending Confirmation','Confirmed','Preparing','Ready','Served','Cancelled']

# Session-bound CSRF protection for every state-changing request.
_AUTH_ATTEMPTS = {}
_AUTH_WINDOW_SECONDS = 900
_AUTH_MAX_ATTEMPTS = 8

def csrf_token():
    token = session.get('_csrf_token')
    if not token:
        token = secrets.token_urlsafe(32)
        session['_csrf_token'] = token
    return token

app.jinja_env.globals['csrf_token'] = csrf_token

def csrf_field():
    """Render an explicit CSRF field in every state-changing HTML form."""
    return Markup('<input type="hidden" name="_csrf_token" value="{}">'.format(csrf_token()))

app.jinja_env.globals['csrf_field'] = csrf_field

@app.before_request
def protect_state_changing_requests():
    if request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
        expected = session.get('_csrf_token')
        supplied = request.headers.get('X-CSRF-Token') or request.form.get('_csrf_token')
        if not expected or not supplied or not hmac.compare_digest(str(expected), str(supplied)):
            abort(400, 'The security token is missing or expired. Refresh the page and try again.')

    # Lightweight per-process throttling for authentication endpoints. For a
    # multi-worker production deployment, configure a shared rate-limit store.
    auth_paths = {'/customer/login', '/customer/register', '/staff/login',
                  '/staff/register', '/manager/login', '/manager/register'}
    if request.method == 'POST' and request.path in auth_paths:
        now = datetime.utcnow().timestamp()
        key = (request.remote_addr or 'unknown', request.path)
        attempts = [t for t in _AUTH_ATTEMPTS.get(key, []) if now - t < _AUTH_WINDOW_SECONDS]
        if len(attempts) >= _AUTH_MAX_ATTEMPTS:
            abort(429, 'Too many attempts. Please wait 15 minutes and try again.')
        attempts.append(now)
        _AUTH_ATTEMPTS[key] = attempts

@app.after_request
def add_security_headers(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
    response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    response.headers.setdefault('Permissions-Policy', 'camera=(self), microphone=(), geolocation=()')
    if request.is_secure:
        response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    return response

def safe_local_redirect(target, fallback_endpoint='menu'):
    """Only accept same-origin relative paths for post-login redirects."""
    if not target:
        return url_for(fallback_endpoint, table=1) if fallback_endpoint == 'menu' else url_for(fallback_endpoint)
    from urllib.parse import urlsplit
    parsed = urlsplit(target)
    if parsed.scheme or parsed.netloc or not target.startswith('/') or target.startswith('//') or '\\' in target:
        return url_for(fallback_endpoint, table=1) if fallback_endpoint == 'menu' else url_for(fallback_endpoint)
    return target

def db_conn():
    con=sqlite3.connect(app.config['DATABASE']); con.row_factory=sqlite3.Row; con.execute('PRAGMA foreign_keys=ON'); return con

def init_db():
    with db_conn() as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS staff(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, full_name TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'Staff', email TEXT);
        CREATE TABLE IF NOT EXISTS customers(id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL, phone TEXT DEFAULT '', password_hash TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS password_reset_tokens(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    role TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
);
        CREATE TABLE IF NOT EXISTS menu_items(id INTEGER PRIMARY KEY, name TEXT NOT NULL, description TEXT DEFAULT '', category TEXT NOT NULL DEFAULT 'Main Course', price REAL NOT NULL CHECK(price>=0), image_url TEXT DEFAULT '', available INTEGER NOT NULL DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS table_sessions(id INTEGER PRIMARY KEY, table_number INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'OPEN', opened_at TEXT NOT NULL, closed_at TEXT DEFAULT NULL);
        CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, customer_id INTEGER REFERENCES customers(id), table_number INTEGER NOT NULL, customer_name TEXT NOT NULL, notes TEXT DEFAULT '', status TEXT NOT NULL DEFAULT 'Pending Confirmation', total REAL NOT NULL, created_at TEXT NOT NULL, session_id INTEGER REFERENCES table_sessions(id));
        CREATE TABLE IF NOT EXISTS order_items(id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE, menu_item_id INTEGER, item_name TEXT NOT NULL, quantity INTEGER NOT NULL, unit_price REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS notifications(id INTEGER PRIMARY KEY, title TEXT NOT NULL, message TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'info', created_at TEXT NOT NULL, is_read INTEGER NOT NULL DEFAULT 0, table_number INTEGER, read_by_staff_id INTEGER REFERENCES staff(id), read_by_staff_name TEXT, read_at TEXT);
        ''')
        staff_cols={r['name'] for r in db.execute('PRAGMA table_info(staff)').fetchall()}
        if 'email' not in staff_cols: db.execute('ALTER TABLE staff ADD COLUMN email TEXT')
        db.execute('CREATE UNIQUE INDEX IF NOT EXISTS idx_staff_email ON staff(email) WHERE email IS NOT NULL')
        notification_cols={r['name'] for r in db.execute('PRAGMA table_info(notifications)').fetchall()}
        for col,definition in [('table_number','INTEGER'),('read_by_staff_id','INTEGER REFERENCES staff(id)'),('read_by_staff_name','TEXT'),('read_at','TEXT')]:
            if col not in notification_cols: db.execute(f'ALTER TABLE notifications ADD COLUMN {col} {definition}')
        cols={r['name'] for r in db.execute('PRAGMA table_info(orders)').fetchall()}
        if 'customer_id' not in cols: db.execute('ALTER TABLE orders ADD COLUMN customer_id INTEGER REFERENCES customers(id)')
        if 'session_id' not in cols: db.execute('ALTER TABLE orders ADD COLUMN session_id INTEGER REFERENCES table_sessions(id)')
        table_cols={r['name'] for r in db.execute('PRAGMA table_info(table_sessions)').fetchall()}
        for col,definition in [('payment_method',"TEXT DEFAULT ''"),('payment_status',"TEXT DEFAULT 'UNPAID'"),('bill_requested_at','TEXT'),('assigned_staff_id','INTEGER REFERENCES staff(id)'),('assigned_staff_name','TEXT'),('paid_at','TEXT')]:
            if col not in table_cols: db.execute(f'ALTER TABLE table_sessions ADD COLUMN {col} {definition}')
        # Add the sample dishes even when upgrading an existing database.
        # This ensures common search terms such as dosa and biryani have matching items.
        demo=[
            ('Paneer Butter Masala','Creamy tomato gravy with soft paneer.','Main Course',220,'https://images.unsplash.com/photo-1631452180519-c014fe946bc7?w=700'),
            ('Veg Biryani','Fragrant basmati rice with vegetables and spices.','Rice & Biryani',180,'https://images.unsplash.com/photo-1589302168068-964664d93dc0?w=700'),
            ('Chicken Biryani','Aromatic basmati rice with spiced chicken.','Rice & Biryani',240,'https://images.unsplash.com/photo-1589302168068-964664d93dc0?w=700'),
            ('Masala Dosa','Crispy dosa served with chutney and sambar.','South Indian',90,'https://images.unsplash.com/photo-1668236543090-82eba5ee5976?w=700'),
            ('Plain Dosa','Golden crispy dosa served with chutney and sambar.','South Indian',70,'https://images.unsplash.com/photo-1668236543090-82eba5ee5976?w=700'),
            ('Idli Sambar','Soft steamed idlis with hot sambar.','South Indian',60,''),
            ('Margherita Pizza','Classic pizza with tomato, mozzarella and basil.','Fast Food',240,'https://images.unsplash.com/photo-1574071318508-1cdbab80d002?w=700'),
            ('Fresh Lime Soda','Refreshing lime drink, sweet or salted.','Beverages',60,'https://images.unsplash.com/photo-1513558161293-cdccba6f2d9e?w=700'),
            ('Chocolate Brownie','Warm chocolate brownie dessert.','Desserts',110,'https://images.unsplash.com/photo-1606313564200-e75d5e30476c?w=700')]
        for dish in demo:
            if not db.execute('SELECT 1 FROM menu_items WHERE lower(name)=lower(?)',(dish[0],)).fetchone():
                db.execute('INSERT INTO menu_items(name,description,category,price,image_url) VALUES(?,?,?,?,?)',dish)
        # Legacy orders are kept and assigned to a generated open table session.
        legacy=db.execute('SELECT DISTINCT table_number FROM orders WHERE session_id IS NULL').fetchall()
        for row in legacy:
            t=row['table_number']; cur=db.execute("INSERT INTO table_sessions(table_number,status,opened_at) VALUES(?,'OPEN',?)",(t,datetime.now().strftime('%Y-%m-%d %H:%M:%S'))); db.execute('UPDATE orders SET session_id=? WHERE table_number=? AND session_id IS NULL',(cur.lastrowid,t))
        db.execute("UPDATE orders SET status='Pending Confirmation' WHERE status='Received'")

def add_notification(db, title, message, kind='info'):
    # Keep table context so the first staff member who acknowledges the alert can claim the table.
    match=re.search(r'\bTable\s+(\d+)\b', message, re.I)
    table_number=int(match.group(1)) if match else None
    db.execute('INSERT INTO notifications(title,message,kind,created_at,table_number) VALUES(?,?,?,?,?)',
               (title, message, kind, datetime.now().strftime('%Y-%m-%d %H:%M:%S'), table_number))

def manager_required(fn):
    @wraps(fn)
    @staff_required
    def wrapped(*args, **kwargs):
        if session.get('staff_role') != 'Manager':
            abort(403, 'Manager access is required.')
        return fn(*args, **kwargs)
    return wrapped

def customer_required(fn):
    @wraps(fn)
    def wrapped(*a,**kw):
        if not session.get('customer_id'):
            session['next_url']=request.path + (('?' + request.query_string.decode('utf-8')) if request.query_string else ''); flash('Please sign in or create an account to continue.','warning'); return redirect(url_for('customer_login'))
        return fn(*a,**kw)
    return wrapped

def staff_required(fn):
    @wraps(fn)
    def wrapped(*a,**kw):
        if not session.get('staff_id'): flash('Staff sign-in is required.','warning'); return redirect(url_for('staff_login'))
        return fn(*a,**kw)
    return wrapped

@app.context_processor
def globals_for_templates(): return {'currency':'₹'}

@app.route('/')
def home(): return redirect(url_for('menu',table=1))

@app.route('/menu')
def menu():
    try: table=int(request.args.get('table','1')); assert 1<=table<=100
    except (ValueError,AssertionError): abort(400,'Invalid table number.')
    with db_conn() as db: items=db.execute('SELECT * FROM menu_items ORDER BY category,name').fetchall()
    categories=sorted({x['category'] for x in items})
    return render_template('menu.html',items=items,categories=categories,table_number=table)

@app.route('/scan')
def scan(): return render_template('scan.html')

def validate_registration_email(raw_email):
    """Validate email syntax and verify that its domain can receive email (DNS).

    This does not prove ownership of a specific mailbox; production deployments
    should additionally enable an emailed OTP/verification link.
    """
    try:
        result = validate_email((raw_email or '').strip(), check_deliverability=True)
        return result.normalized.lower(), None
    except EmailNotValidError as exc:
        return None, str(exc)


@app.route('/customer/register',methods=['GET','POST'])
def customer_register():
    if request.method=='POST':
        name=request.form.get('name','').strip(); raw_email=request.form.get('email','').strip(); phone=request.form.get('phone','').strip(); password=request.form.get('password',''); confirm=request.form.get('confirm_password','')
        email, email_error = validate_registration_email(raw_email)
        if not name or not email or len(password)<8 or password!=confirm:
            message = f'Email address is invalid: {email_error}' if email_error else 'Enter your name. Password must be at least 8 characters and both passwords must match.'
            flash(message,'danger'); return render_template('customer_auth.html',mode='register'), 400
        try:
            with db_conn() as db: cur=db.execute('INSERT INTO customers(name,email,phone,password_hash,created_at) VALUES(?,?,?,?,?)',(name[:80],email,phone[:20],generate_password_hash(password),datetime.now().strftime('%Y-%m-%d %H:%M:%S')))
            next_url=session.pop('next_url',None); session.clear(); session['customer_id']=cur.lastrowid; session['customer_name']=name[:80]
            flash('Your account is ready. Welcome!','success'); return redirect(safe_local_redirect(next_url, 'menu'))
        except sqlite3.IntegrityError: flash('An account with this email already exists. Please sign in.','warning')
    return render_template('customer_auth.html',mode='register')

@app.route('/customer/login',methods=['GET','POST'])
def customer_login():
    if request.args.get('next') and not session.get('next_url'): session['next_url']=safe_local_redirect(request.args.get('next'))
    if request.method=='POST':
        email=request.form.get('email','').strip().lower(); password=request.form.get('password','')
        with db_conn() as db: user=db.execute('SELECT * FROM customers WHERE email=?',(email,)).fetchone()
        if user and check_password_hash(user['password_hash'],password):
            nxt=session.pop('next_url',None); session.clear(); session['customer_id']=user['id']; session['customer_name']=user['name']; flash('Signed in successfully.','success'); return redirect(safe_local_redirect(nxt, 'menu'))
        flash('Email or password is incorrect.','danger')
    return render_template('customer_auth.html',mode='login')

@app.route('/customer/logout')
def customer_logout(): session.pop('customer_id',None); session.pop('customer_name',None); flash('You have been signed out.','info'); return redirect(url_for('menu',table=1))

@app.route('/customer/orders')
@customer_required
def customer_orders():
    with db_conn() as db:
        orders=db.execute('SELECT * FROM orders WHERE customer_id=? ORDER BY id DESC',(session['customer_id'],)).fetchall(); lines={o['id']:db.execute('SELECT * FROM order_items WHERE order_id=?',(o['id'],)).fetchall() for o in orders}
    return render_template('customer_orders.html',orders=orders,lines=lines)

def get_or_create_table_session(db,table):
    row=db.execute("SELECT id FROM table_sessions WHERE table_number=? AND status='OPEN' ORDER BY id DESC LIMIT 1",(table,)).fetchone()
    if row: return row['id']
    cur=db.execute("INSERT INTO table_sessions(table_number,status,opened_at) VALUES(?,'OPEN',?)",(table,datetime.now().strftime('%Y-%m-%d %H:%M:%S'))); return cur.lastrowid

def validate_cart(db,cart):
    if not isinstance(cart,list) or not cart: raise ValueError('Your order is empty.')
    quantities={}
    for row in cart:
        iid=int(row['id']); qty=int(row['quantity'])
        if qty<1 or qty>20: raise ValueError('Quantity must be between 1 and 20.')
        quantities[iid]=quantities.get(iid,0)+qty
    ids=list(quantities); marks=','.join('?' for _ in ids)
    rows=db.execute(f'SELECT * FROM menu_items WHERE available=1 AND id IN ({marks})',ids).fetchall(); by_id={r['id']:r for r in rows}
    if len(by_id)!=len(ids): raise ValueError('One or more dishes are unavailable. Refresh the menu.')
    return quantities,by_id,sum(by_id[i]['price']*q for i,q in quantities.items())

@app.route('/place-order',methods=['POST'])
@customer_required
def place_order():
    payload=request.get_json(silent=True) or {}
    try:
        table=int(payload.get('table_number',0))
        if not 1<=table<=100: raise ValueError('Invalid table.')
        with db_conn() as db:
            quantities,by_id,total=validate_cart(db,payload.get('items',[]))
            customer=db.execute('SELECT name FROM customers WHERE id=?',(session['customer_id'],)).fetchone()
            if customer is None:
                session.pop('customer_id', None)
                session.pop('customer_name', None)
                return jsonify(success=False,message='Your login session is no longer valid. Please sign in again, then place your order.'),401
            sid=get_or_create_table_session(db,table)
            cur=db.execute('INSERT INTO orders(customer_id,table_number,customer_name,notes,status,total,created_at,session_id) VALUES(?,?,?,?,?,?,?,?)',(session['customer_id'],table,customer['name'],(payload.get('notes') or '').strip()[:300],'Pending Confirmation',total,datetime.now().strftime('%Y-%m-%d %H:%M:%S'),sid)); oid=cur.lastrowid
            for iid,qty in quantities.items():
                it=by_id[iid]; db.execute('INSERT INTO order_items(order_id,menu_item_id,item_name,quantity,unit_price) VALUES(?,?,?,?,?)',(oid,iid,it['name'],qty,it['price']))
            add_notification(db, 'New order received', f'Table {table} · Order #{oid} · {customer["name"]} · ₹{total:.2f}', 'order')
        return jsonify(success=True,order_id=oid,total=round(total,2),status='Pending Confirmation')
    except (TypeError,ValueError,KeyError) as e: return jsonify(success=False,message=str(e) or 'Invalid order details.'),400

@app.route('/order/<int:oid>')
@customer_required
def order_confirmation(oid):
    with db_conn() as db:
        order=db.execute('SELECT * FROM orders WHERE id=? AND customer_id=?',(oid,session['customer_id'])).fetchone()
        if not order: abort(404)
        lines=db.execute('SELECT * FROM order_items WHERE order_id=?',(oid,)).fetchall(); menu_items=db.execute('SELECT id,name,price FROM menu_items WHERE available=1 ORDER BY name').fetchall()
    return render_template('order_confirmation.html',order=order,lines=lines,menu_items=menu_items)

@app.route('/customer/order/<int:oid>/add-item',methods=['POST'])
@customer_required
def add_item_to_customer_order(oid):
    data=request.get_json(silent=True) or {}
    try:
        item_id=int(data.get('item_id', 0)); quantity=int(data.get('quantity', 1))
        if quantity < 1 or quantity > 20: raise ValueError('Quantity must be between 1 and 20.')
        with db_conn() as db:
            order=db.execute("SELECT id,status FROM orders WHERE id=? AND customer_id=? AND status IN ('Pending Confirmation','Confirmed')",(oid,session['customer_id'])).fetchone()
            if not order: return jsonify(success=False,message='This order can no longer be changed because preparation has started.'),409
            item=db.execute('SELECT id,name,price FROM menu_items WHERE id=? AND available=1',(item_id,)).fetchone()
            if not item: return jsonify(success=False,message='This dish is unavailable. Refresh and choose another dish.'),404
            existing=db.execute('SELECT id,quantity FROM order_items WHERE order_id=? AND menu_item_id=?',(oid,item_id)).fetchone()
            if existing:
                new_qty=existing['quantity']+quantity
                if new_qty>20: return jsonify(success=False,message='Maximum quantity for one dish is 20.'),400
                db.execute('UPDATE order_items SET quantity=?,item_name=?,unit_price=? WHERE id=?',(new_qty,item['name'],item['price'],existing['id']))
            else:
                db.execute('INSERT INTO order_items(order_id,menu_item_id,item_name,quantity,unit_price) VALUES(?,?,?,?,?)',(oid,item_id,item['name'],quantity,item['price']))
            total=db.execute('SELECT COALESCE(SUM(quantity*unit_price),0) FROM order_items WHERE order_id=?',(oid,)).fetchone()[0]
            db.execute('UPDATE orders SET total=? WHERE id=?',(total,oid))
        return jsonify(success=True,total=round(total,2),message=f"{item['name']} added to your order.")
    except (TypeError,ValueError): return jsonify(success=False,message='Please choose a valid dish and quantity.'),400

@app.route('/customer/order/<int:oid>/cancel-item/<int:line_id>', methods=['POST'])
@customer_required
def cancel_customer_order_item(oid, line_id):
    """Remove one selected dish line without cancelling the rest of the order."""
    with db_conn() as db:
        order = db.execute(
            "SELECT id, status FROM orders WHERE id=? AND customer_id=?",
            (oid, session['customer_id'])
        ).fetchone()
        if not order:
            return jsonify(success=False, message='Order not found.'), 404
        if order['status'] not in ('Pending Confirmation', 'Confirmed'):
            return jsonify(success=False, message=f"A dish cannot be removed because this order is {order['status']} and preparation may have started."), 409
        line = db.execute(
            'SELECT id, item_name FROM order_items WHERE id=? AND order_id=?',
            (line_id, oid)
        ).fetchone()
        if not line:
            return jsonify(success=False, message='This dish is no longer in the order. Refresh the page.'), 404
        db.execute('DELETE FROM order_items WHERE id=? AND order_id=?', (line_id, oid))
        remaining = db.execute(
            'SELECT COUNT(*), COALESCE(SUM(quantity*unit_price), 0) FROM order_items WHERE order_id=?',
            (oid,)
        ).fetchone()
        if remaining[0] == 0:
            db.execute("UPDATE orders SET total=0, status='Cancelled' WHERE id=?", (oid,))
            status = 'Cancelled'
            message = 'The last dish was removed, so the empty order has been cancelled.'
        else:
            db.execute('UPDATE orders SET total=? WHERE id=?', (remaining[1], oid))
            status = order['status']
            message = f"{line['item_name']} removed. Other dishes remain in your order."
    return jsonify(success=True, total=round(float(remaining[1]), 2), status=status, message=message)

@app.route('/customer/order/<int:oid>/edit',methods=['POST'])
@customer_required
def edit_customer_order(oid):
    data=request.get_json(silent=True) or {}
    try:
        with db_conn() as db:
            order=db.execute("SELECT * FROM orders WHERE id=? AND customer_id=? AND status IN ('Pending Confirmation','Confirmed')",(oid,session['customer_id'])).fetchone()
            if not order: return jsonify(success=False,message='Orders can be edited only before preparation starts.'),409
            quantities,by_id,total=validate_cart(db,data.get('items',[])); db.execute('DELETE FROM order_items WHERE order_id=?',(oid,))
            for iid,qty in quantities.items():
                it=by_id[iid]; db.execute('INSERT INTO order_items(order_id,menu_item_id,item_name,quantity,unit_price) VALUES(?,?,?,?,?)',(oid,iid,it['name'],qty,it['price']))
            add_notification(db, 'Order updated', f'Table {order["table_number"]} · Order #{oid} · {order["customer_name"]} updated the order. New total ₹{total:.2f}', 'order')
            db.execute('UPDATE orders SET total=?,notes=? WHERE id=?',(total,(data.get('notes') or '').strip()[:300],oid))
        return jsonify(success=True,total=round(total,2))
    except (TypeError,ValueError,KeyError) as e: return jsonify(success=False,message=str(e)),400

@app.route('/customer/order/<int:oid>/cancel',methods=['POST'])
@customer_required
def cancel_customer_order(oid):
    with db_conn() as db:
        order=db.execute('SELECT status FROM orders WHERE id=? AND customer_id=?',(oid,session['customer_id'])).fetchone()
        if not order: return jsonify(success=False,message='Order not found.'),404
        if order['status'] not in ('Pending Confirmation','Confirmed'):
            return jsonify(success=False,message=f"This order cannot be cancelled because its status is {order['status']}. Please contact restaurant staff."),409
        db.execute("UPDATE orders SET status='Cancelled' WHERE id=? AND customer_id=?",(oid,session['customer_id']))
    return jsonify(success=True,status='Cancelled',message='Your order has been cancelled.')

@app.route('/customer/order/<int:oid>/status')
@customer_required
def customer_order_status(oid):
    with db_conn() as db: row=db.execute('SELECT status,total FROM orders WHERE id=? AND customer_id=?',(oid,session['customer_id'])).fetchone()
    if not row: abort(404)
    return jsonify(status=row['status'],total=row['total'])

@app.route('/table-bill')
@customer_required
def table_bill():
    try: table=int(request.args.get('table','1'))
    except ValueError: abort(400)
    if not 1<=table<=100: abort(400,'Invalid table number.')
    with db_conn() as db:
        sid=db.execute("SELECT id FROM table_sessions WHERE table_number=? AND status='OPEN' ORDER BY id DESC LIMIT 1",(table,)).fetchone()
        orders=[]; total=0; lines={}
        if sid:
            owns=db.execute('SELECT 1 FROM orders WHERE session_id=? AND customer_id=? LIMIT 1',(sid['id'],session['customer_id'])).fetchone()
            if not owns: abort(403,'You can view only a table bill that contains one of your orders.')
            orders=db.execute("SELECT * FROM orders WHERE session_id=? AND status!='Cancelled' ORDER BY id",(sid['id'],)).fetchall(); total=sum(o['total'] for o in orders); lines={o['id']:db.execute('SELECT * FROM order_items WHERE order_id=?',(o['id'],)).fetchall() for o in orders}
        payment_info=db.execute("SELECT payment_method,payment_status,bill_requested_at FROM table_sessions WHERE id=?",(sid['id'],)).fetchone() if sid else None
    return render_template('table_bill.html',table=table,orders=orders,lines=lines,bill_total=total,payment_info=payment_info)

@app.route('/payment/request-bill', methods=['POST'])
@customer_required
def request_bill():
    try: table=int(request.form.get('table','0'))
    except ValueError: abort(400)
    with db_conn() as db:
        ts=db.execute("SELECT * FROM table_sessions WHERE table_number=? AND status='OPEN' ORDER BY id DESC LIMIT 1",(table,)).fetchone()
        if not ts or not db.execute('SELECT 1 FROM orders WHERE session_id=? AND customer_id=?',(ts['id'],session['customer_id'])).fetchone(): abort(403)
        if ts['payment_status']=='PAID': abort(409,'This table bill has already been paid.')
        db.execute('UPDATE table_sessions SET bill_requested_at=? WHERE id=?',(datetime.now().strftime('%Y-%m-%d %H:%M:%S'),ts['id']))
        add_notification(db,'Bill requested',f'Table {table} requested the combined bill.','bill')
    flash('Bill request sent to staff. Choose a payment method below.','success')
    return redirect(url_for('table_bill',table=table))

@app.route('/payment/select-method', methods=['POST'])
@customer_required
def select_payment_method():
    table=request.form.get('table','')
    method=request.form.get('method','')
    if method not in ('Hand Cash','UPI (Restaurant QR)'): abort(400)
    try: table=int(table)
    except ValueError: abort(400)
    with db_conn() as db:
        ts=db.execute("SELECT * FROM table_sessions WHERE table_number=? AND status='OPEN' ORDER BY id DESC LIMIT 1",(table,)).fetchone()
        if not ts or not db.execute('SELECT 1 FROM orders WHERE session_id=? AND customer_id=?',(ts['id'],session['customer_id'])).fetchone(): abort(403)
        if not ts['bill_requested_at']: abort(409,'Please request the bill before selecting a payment method.')
        if ts['payment_status']=='PAID': abort(409,'This table bill has already been paid.')
        db.execute("UPDATE table_sessions SET payment_method=?,payment_status='PENDING' WHERE id=?",(method,ts['id']))
        label='cash collection required' if method=='Hand Cash' else 'customer will pay using the restaurant QR kept offline; staff verification required'
        add_notification(db,'Payment method selected',f'Table {table} selected {method} · {label}.','payment')
    flash(f'{method} selected. Staff has been notified; payment is not marked paid yet.','info')
    return redirect(url_for('table_bill',table=table))

@app.route('/table-bill/<int:sid>/pdf')
@customer_required
def download_table_bill(sid):
    with db_conn() as db:
        ts=db.execute('SELECT * FROM table_sessions WHERE id=?',(sid,)).fetchone()
        if not ts: abort(404)
        owns=db.execute('SELECT 1 FROM orders WHERE session_id=? AND customer_id=? LIMIT 1',(sid,session['customer_id'])).fetchone()
        if not owns: abort(403)
        orders=db.execute("SELECT * FROM orders WHERE session_id=? AND status!='Cancelled' ORDER BY id",(sid,)).fetchall()
        payment_status=ts['payment_status'] or 'UNPAID'; payment_method=ts['payment_method'] or 'Not selected'
        lines={o['id']:db.execute('SELECT * FROM order_items WHERE order_id=?',(o['id'],)).fetchall() for o in orders}
    buf=io.BytesIO(); pdf=canvas.Canvas(buf,pagesize=A4); width,height=A4; y=height-55
    pdf.setTitle(f'SmartQR Table {ts["table_number"]} Bill')
    pdf.setFont('Helvetica-Bold',18); pdf.drawString(45,y,'SmartQR Restaurant'); y-=28
    pdf.setFont('Helvetica-Bold',13); pdf.drawString(45,y,f'Bill - Table {ts["table_number"]}'); y-=20
    pdf.setFont('Helvetica',9); pdf.drawString(45,y,f'Generated: {datetime.now().strftime("%d-%m-%Y %H:%M")}'); y-=28
    total=0
    for o in orders:
        pdf.setFont('Helvetica-Bold',10); pdf.drawString(45,y,f'Order #{o["id"]}  |  {o["created_at"]}  |  {o["status"]}'); y-=16
        for item in lines[o['id']]:
            line_total=item['quantity']*item['unit_price']; total+=line_total
            pdf.setFont('Helvetica',9); pdf.drawString(55,y,str(item['item_name'])[:48]); pdf.drawRightString(width-150,y,f'{item["quantity"]} x Rs. {item["unit_price"]:.2f}'); pdf.drawRightString(width-45,y,f'Rs. {line_total:.2f}'); y-=15
            if y<80: pdf.showPage(); y=height-55
        y-=8
    pdf.line(45,y,width-45,y); y-=22
    pdf.setFont('Helvetica-Bold',13); pdf.drawRightString(width-45,y,f'TOTAL: Rs. {total:.2f}'); y-=24
    pdf.setFont('Helvetica',10); pdf.drawString(45,y,f'Payment status: {payment_status}  |  Method: {payment_method}')
    y-=35; pdf.setFont('Helvetica-Oblique',9); pdf.drawString(45,y,'Thank you for dining with us!')
    pdf.save(); buf.seek(0)
    return send_file(buf,mimetype='application/pdf',as_attachment=True,download_name=f'SmartQR_Table_{ts["table_number"]}_Bill.pdf')

@app.route('/staff/register',methods=['GET','POST'])
def staff_register():
    if request.method=='POST':
        name=request.form.get('full_name','').strip(); raw_email=request.form.get('email','').strip(); password=request.form.get('password',''); confirm=request.form.get('confirm_password','')
        supplied_code=request.form.get('staff_code','')
        configured_code=os.environ.get('STAFF_REGISTRATION_CODE','').strip()
        if not configured_code or len(configured_code)<16 or not hmac.compare_digest(supplied_code, configured_code):
            flash('Staff registration is restricted. Enter the valid staff invitation code configured by the restaurant manager.','danger')
            return render_template('staff_register.html'), 403
        email, email_error = validate_registration_email(raw_email)
        if not name or not email or len(password)<8 or password!=confirm:
            message = f'Email address is invalid: {email_error}' if email_error else 'Enter a valid name. Password must be at least 8 characters and both passwords must match.'
            flash(message,'danger'); return render_template('staff_register.html'), 400
        try:
            with db_conn() as db: cur=db.execute('INSERT INTO staff(username,password_hash,full_name,role,email) VALUES(?,?,?,?,?)',(email,generate_password_hash(password),name[:80],'Staff',email))
            session.clear(); session['staff_id']=cur.lastrowid; session['staff_name']=name[:80]; session['staff_role']='Staff'; flash('Staff account created. Welcome!','success'); return redirect(url_for('dashboard'))
        except sqlite3.IntegrityError: flash('An account with this email already exists. Please sign in.','warning')
    return render_template('staff_register.html')

@app.route('/manager/register',methods=['GET','POST'])
def manager_register():
    if request.method=='POST':
        name=request.form.get('full_name','').strip(); raw_email=request.form.get('email','').strip(); password=request.form.get('password',''); confirm=request.form.get('confirm_password','')
        email, email_error = validate_registration_email(raw_email)
        code=os.environ.get('MANAGER_SETUP_CODE','').strip()
        if not code or len(code)<16 or not hmac.compare_digest(request.form.get('manager_code',''),code):
            flash('Manager setup code is incorrect or not configured in the .env file.','danger'); return render_template('manager_register.html'),403
        if not name or not email or len(password)<8 or password!=confirm:
            message = f'Email address is invalid: {email_error}' if email_error else 'Enter valid details. Password must be at least 8 characters and both passwords must match.'
            flash(message,'danger'); return render_template('manager_register.html'), 400
        try:
            with db_conn() as db: cur=db.execute('INSERT INTO staff(username,password_hash,full_name,role,email) VALUES(?,?,?,?,?)',(email,generate_password_hash(password),name[:80],'Manager',email))
            session.clear(); session['staff_id']=cur.lastrowid; session['staff_name']=name[:80]; session['staff_role']='Manager'; flash('Manager account created. Welcome!','success'); return redirect(url_for('manager_dashboard'))
        except sqlite3.IntegrityError: flash('An account with this email already exists. Please sign in.','warning')
    return render_template('manager_register.html')

@app.route('/staff/login',methods=['GET','POST'])
def staff_login():
    if request.method=='POST':
        username=request.form.get('username','').strip().lower(); password=request.form.get('password','')
        with db_conn() as db: staff=db.execute("SELECT * FROM staff WHERE (username=? OR email=?) AND role='Staff'",(username,username)).fetchone()
        if staff and check_password_hash(staff['password_hash'],password): session.clear(); session['staff_id']=staff['id']; session['staff_name']=staff['full_name']; session['staff_role']=staff['role']; flash('Welcome to the staff workspace.','success'); return redirect(url_for('dashboard'))
        flash('Username or password is incorrect.','danger')
    return render_template('staff_login.html')

@app.route('/staff/logout')
def staff_logout(): session.clear(); flash('You have been signed out.','info'); return redirect(url_for('staff_login'))

@app.route('/manager/logout')
def manager_logout(): session.clear(); flash('You have been signed out.','info'); return redirect(url_for('manager_login'))

@app.route('/staff/dashboard')
@staff_required
def dashboard():
    with db_conn() as db:
        orders=db.execute("SELECT o.*,c.phone AS customer_phone,c.email AS customer_email FROM orders o LEFT JOIN customers c ON c.id=o.customer_id ORDER BY CASE o.status WHEN 'Pending Confirmation' THEN 0 WHEN 'Confirmed' THEN 1 WHEN 'Preparing' THEN 2 WHEN 'Ready' THEN 3 ELSE 4 END,o.id DESC LIMIT 100").fetchall(); items=db.execute('SELECT * FROM menu_items ORDER BY category,name').fetchall(); lines={o['id']:db.execute('SELECT * FROM order_items WHERE order_id=?',(o['id'],)).fetchall() for o in orders}
        sales_today=db.execute("SELECT COALESCE(SUM(CASE WHEN payment_status='PAID' AND payment_method='Hand Cash' THEN (SELECT COALESCE(SUM(o.total),0) FROM orders o WHERE o.session_id=table_sessions.id AND o.status!='Cancelled') ELSE 0 END),0) cash, COALESCE(SUM(CASE WHEN payment_status='PAID' AND payment_method='UPI (Restaurant QR)' THEN (SELECT COALESCE(SUM(o.total),0) FROM orders o WHERE o.session_id=table_sessions.id AND o.status!='Cancelled') ELSE 0 END),0) upi, COALESCE(SUM(CASE WHEN payment_status='PAID' THEN (SELECT COALESCE(SUM(o.total),0) FROM orders o WHERE o.session_id=table_sessions.id AND o.status!='Cancelled') ELSE 0 END),0) total FROM table_sessions WHERE date(paid_at)=date('now','localtime')").fetchone()
        stats={'active':db.execute("SELECT COUNT(*) FROM orders WHERE status IN ('Pending Confirmation','Confirmed','Preparing','Ready')").fetchone()[0],'today':db.execute("SELECT COUNT(*) FROM orders WHERE date(created_at)=date('now','localtime')").fetchone()[0],'revenue':sales_today['total'],'cash_sales':sales_today['cash'],'upi_sales':sales_today['upi']}
        bills=db.execute("SELECT ts.id,ts.table_number,ts.opened_at,ts.payment_method,ts.payment_status,ts.bill_requested_at,ts.assigned_staff_name,COALESCE(SUM(CASE WHEN o.status!='Cancelled' THEN o.total ELSE 0 END),0) total,COUNT(o.id) order_count FROM table_sessions ts LEFT JOIN orders o ON o.session_id=ts.id WHERE ts.status='OPEN' GROUP BY ts.id ORDER BY ts.table_number").fetchall()
        notifications=db.execute('SELECT * FROM notifications ORDER BY id DESC LIMIT 20').fetchall()
    return render_template('dashboard.html',orders=orders,items=items,lines=lines,stats=stats,statuses=STATUSES,bills=bills,notifications=notifications)

@app.route('/staff/orders')
@staff_required
def orders_api():
    with db_conn() as db:
        orders=db.execute('SELECT * FROM orders ORDER BY id DESC LIMIT 100').fetchall(); result=[]
        for o in orders:
            ls=db.execute('SELECT item_name,quantity FROM order_items WHERE order_id=?',(o['id'],)).fetchall(); result.append(dict(id=o['id'],table_number=o['table_number'],customer_name=o['customer_name'],notes=o['notes'],status=o['status'],total=o['total'],created_at=o['created_at'],items=[dict(name=x['item_name'],quantity=x['quantity']) for x in ls]))
    return jsonify(result)

@app.route('/staff/order/<int:oid>/confirm',methods=['POST'])
@staff_required
def confirm_order(oid):
    with db_conn() as db:
        order=db.execute('SELECT table_number FROM orders WHERE id=?',(oid,)).fetchone()
        cur=db.execute("UPDATE orders SET status='Confirmed' WHERE id=? AND status='Pending Confirmation'",(oid,))
        if not cur.rowcount: flash('Order was already processed or is no longer pending.','warning')
        else:
            if order: add_notification(db,'Order confirmed',f'Table {order["table_number"]} · Order #{oid} confirmed and sent to kitchen.','order')
            flash(f'Order #{oid} confirmed and sent to kitchen.','success')
    return redirect(url_for('dashboard')+'#orders')

@app.route('/staff/order/<int:oid>/status',methods=['POST'])
@staff_required
def update_status(oid):
    status=request.form.get('status','')
    if status not in STATUSES: abort(400)
    with db_conn() as db:
        order=db.execute('SELECT table_number,status FROM orders WHERE id=?',(oid,)).fetchone()
        if not order: abort(404)
        cur=db.execute('UPDATE orders SET status=? WHERE id=?',(status,oid))
        if order['status']!=status: add_notification(db,'Order status updated',f'Table {order["table_number"]} · Order #{oid} is now {status}.','order')
    flash(f'Order #{oid} updated to {status}.','success'); return redirect(url_for('dashboard')+'#orders')

@app.route('/staff/table/<int:sid>/confirm-payment',methods=['POST'])
@staff_required
def confirm_table_payment(sid):
    with db_conn() as db:
        ts=db.execute("SELECT * FROM table_sessions WHERE id=? AND status='OPEN'",(sid,)).fetchone()
        if not ts: abort(404)
        if ts['payment_method'] not in ('Hand Cash','UPI (Restaurant QR)') or ts['payment_status']!='PENDING':
            flash('This table does not have a pending Hand Cash or UPI payment.','warning')
        else:
            method=ts['payment_method']
            db.execute("UPDATE table_sessions SET payment_status='PAID', paid_at=? WHERE id=?",(datetime.now().strftime('%Y-%m-%d %H:%M:%S'),sid))
            if method=='Hand Cash':
                title='Cash payment confirmed'; detail='cash received'
            else:
                title='UPI payment confirmed'; detail='UPI credit verified in the restaurant payment app'
            add_notification(db,title,f'Table {ts["table_number"]} {detail} and marked paid.','success')
            flash(f'Table {ts["table_number"]} {method} payment marked as paid.','success')
    return redirect(url_for('dashboard')+'#bills')

@app.route('/staff/notifications')
@staff_required
def staff_notifications_api():
    with db_conn() as db:
        rows=db.execute('SELECT * FROM notifications ORDER BY id DESC LIMIT 30').fetchall()
        unread=db.execute('SELECT COUNT(*) FROM notifications WHERE is_read=0').fetchone()[0]
    return jsonify(unread=unread,items=[dict(x) for x in rows])

@app.route('/staff/notifications/<int:nid>/read',methods=['POST'])
@staff_required
def mark_notification_read(nid):
    # First staff member to acknowledge an alert becomes its visible owner.
    now=datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    with db_conn() as db:
        n=db.execute('SELECT * FROM notifications WHERE id=?',(nid,)).fetchone()
        if not n: abort(404)
        if not n['is_read']:
            db.execute('UPDATE notifications SET is_read=1,read_by_staff_id=?,read_by_staff_name=?,read_at=? WHERE id=? AND is_read=0',
                       (session['staff_id'],session['staff_name'],now,nid))
            if n['table_number'] is not None:
                db.execute("UPDATE table_sessions SET assigned_staff_id=?,assigned_staff_name=? WHERE table_number=? AND status='OPEN' AND assigned_staff_id IS NULL",
                           (session['staff_id'],session['staff_name'],n['table_number']))
    return redirect(url_for('dashboard')+'#notifications')

@app.route('/staff/notifications/read',methods=['POST'])
@staff_required
def mark_notifications_read():
    now=datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    with db_conn() as db:
        rows=db.execute('SELECT id,table_number FROM notifications WHERE is_read=0').fetchall()
        db.execute('UPDATE notifications SET is_read=1,read_by_staff_id=?,read_by_staff_name=?,read_at=? WHERE is_read=0',
                   (session['staff_id'],session['staff_name'],now))
        for n in rows:
            if n['table_number'] is not None:
                db.execute("UPDATE table_sessions SET assigned_staff_id=?,assigned_staff_name=? WHERE table_number=? AND status='OPEN' AND assigned_staff_id IS NULL",
                           (session['staff_id'],session['staff_name'],n['table_number']))
    return redirect(url_for('dashboard')+'#notifications')

@app.route('/manager/login',methods=['GET','POST'])
def manager_login():
    if request.method=='POST':
        username=request.form.get('username','').strip().lower(); password=request.form.get('password','')
        with db_conn() as db: staff=db.execute("SELECT * FROM staff WHERE (username=? OR email=?) AND role='Manager'",(username,username)).fetchone()
        if staff and check_password_hash(staff['password_hash'],password):
            session.clear(); session['staff_id']=staff['id']; session['staff_name']=staff['full_name']; session['staff_role']='Manager'
            return redirect(url_for('manager_dashboard'))
        flash('Manager credentials are incorrect or this account is not a manager.','danger')
    return render_template('manager_login.html')

@app.route('/manager/dashboard')
@manager_required
def manager_dashboard():
    with db_conn() as db:
        stats={'staff':db.execute("SELECT COUNT(*) FROM staff WHERE role='Staff'").fetchone()[0],
               'managers':db.execute("SELECT COUNT(*) FROM staff WHERE role='Manager'").fetchone()[0],
               'open_tables':db.execute("SELECT COUNT(*) FROM table_sessions WHERE status='OPEN'").fetchone()[0],
               'unread':db.execute('SELECT COUNT(*) FROM notifications WHERE is_read=0').fetchone()[0]}
        sales_today=db.execute("SELECT COALESCE(SUM(CASE WHEN payment_method='Hand Cash' THEN (SELECT COALESCE(SUM(o.total),0) FROM orders o WHERE o.session_id=table_sessions.id AND o.status!='Cancelled') ELSE 0 END),0) cash, COALESCE(SUM(CASE WHEN payment_method='UPI (Restaurant QR)' THEN (SELECT COALESCE(SUM(o.total),0) FROM orders o WHERE o.session_id=table_sessions.id AND o.status!='Cancelled') ELSE 0 END),0) upi, COALESCE(SUM((SELECT COALESCE(SUM(o.total),0) FROM orders o WHERE o.session_id=table_sessions.id AND o.status!='Cancelled')),0) total FROM table_sessions WHERE payment_status='PAID' AND date(paid_at)=date('now','localtime')").fetchone()
        stats.update(today_sales=sales_today['total'],cash_sales=sales_today['cash'],upi_sales=sales_today['upi'],paid_tables=db.execute("SELECT COUNT(*) FROM table_sessions WHERE payment_status='PAID' AND date(paid_at)=date('now','localtime')").fetchone()[0],pending_payments=db.execute("SELECT COUNT(*) FROM table_sessions WHERE status='OPEN' AND payment_status='PENDING'").fetchone()[0])
        sales_history=db.execute("SELECT table_number,payment_method,paid_at,(SELECT COALESCE(SUM(o.total),0) FROM orders o WHERE o.session_id=table_sessions.id AND o.status!='Cancelled') total FROM table_sessions WHERE payment_status='PAID' ORDER BY paid_at DESC LIMIT 20").fetchall()
        notifications=db.execute('SELECT * FROM notifications ORDER BY id DESC LIMIT 30').fetchall()
        bills=db.execute("SELECT ts.table_number,ts.payment_method,ts.payment_status,ts.bill_requested_at,COALESCE(SUM(CASE WHEN o.status!='Cancelled' THEN o.total ELSE 0 END),0) total FROM table_sessions ts LEFT JOIN orders o ON o.session_id=ts.id WHERE ts.status='OPEN' GROUP BY ts.id ORDER BY ts.table_number").fetchall()
    return render_template('manager_dashboard.html',stats=stats,notifications=notifications,bills=bills,sales_history=sales_history)

@app.route('/staff/table/<int:sid>/close',methods=['POST'])
@staff_required
def close_table_bill(sid):
    with db_conn() as db:
        pending=db.execute("SELECT COUNT(*) FROM orders WHERE session_id=? AND status NOT IN ('Served','Cancelled')",(sid,)).fetchone()[0]
        if pending: flash('Serve or cancel all active orders before closing this table bill.','warning')
        elif ts:=db.execute("SELECT payment_status FROM table_sessions WHERE id=? AND status='OPEN'",(sid,)).fetchone():
            if ts['payment_status']!='PAID': flash('Confirm payment before closing this table bill.','warning')
            else: db.execute("UPDATE table_sessions SET status='CLOSED',closed_at=? WHERE id=?",(datetime.now().strftime('%Y-%m-%d %H:%M:%S'),sid)); flash('Table bill closed. A new session will start with the next order.','success')
    return redirect(url_for('dashboard')+'#bills')

@app.route('/staff/menu/add',methods=['POST'])
@staff_required
def add_menu_item():
    name=request.form.get('name','').strip(); category=request.form.get('category','Main Course').strip() or 'Main Course'; desc=request.form.get('description','').strip(); image=request.form.get('image_url','').strip()
    try:
        price=float(request.form.get('price',''))
        if not name or not 0<=price<=100000: raise ValueError
        with db_conn() as db: db.execute('INSERT INTO menu_items(name,description,category,price,image_url) VALUES(?,?,?,?,?)',(name[:80],desc[:250],category[:50],price,image[:500]))
        flash('Menu item added successfully.','success')
    except ValueError: flash('Please enter a valid item name and price.','danger')
    return redirect(url_for('dashboard')+'#menu')

@app.route('/staff/menu/<int:iid>/edit',methods=['POST'])
@staff_required
def edit_menu_item(iid):
    name=request.form.get('name','').strip(); category=request.form.get('category','').strip(); desc=request.form.get('description','').strip(); image=request.form.get('image_url','').strip()
    try:
        price=float(request.form.get('price',''))
        if not name or not category or not 0<=price<=100000: raise ValueError
        with db_conn() as db:
            cur=db.execute('UPDATE menu_items SET name=?,category=?,description=?,price=?,image_url=? WHERE id=?',(name[:80],category[:50],desc[:250],price,image[:500],iid))
            if not cur.rowcount: abort(404)
        flash('Menu item updated.','success')
    except ValueError: flash('Enter valid item details and price.','danger')
    return redirect(url_for('dashboard')+'#menu')

@app.route('/staff/menu/<int:iid>/toggle',methods=['POST'])
@staff_required
def toggle_menu_item(iid):
    with db_conn() as db:
        cur=db.execute('UPDATE menu_items SET available=CASE available WHEN 1 THEN 0 ELSE 1 END WHERE id=?',(iid,))
        if not cur.rowcount: abort(404)
    flash('Availability updated.','success'); return redirect(url_for('dashboard')+'#menu')

@app.route('/staff/menu/<int:iid>/delete',methods=['POST'])
@staff_required
def delete_menu_item(iid):
    with db_conn() as db:
        cur=db.execute('DELETE FROM menu_items WHERE id=?',(iid,))
        if not cur.rowcount: abort(404)
    flash('Menu item deleted.','success'); return redirect(url_for('dashboard')+'#menu')

@app.route('/staff/qr')
@staff_required
def qr_page():
    try: count=max(1,min(50,int(request.args.get('count','10'))))
    except ValueError: count=10
    return render_template('qr_codes.html',count=count)

@app.route('/qr/<int:table>.png')
def table_qr(table):
    if not 1<=table<=100: abort(404)
    base=os.environ.get('BASE_URL',request.url_root.rstrip('/')); qr=qrcode.QRCode(version=2,box_size=10,border=4); qr.add_data(f'{base}/menu?table={table}'); qr.make(fit=True); img=qr.make_image(fill_color='#172033',back_color='white'); out=io.BytesIO(); img.save(out,format='PNG'); out.seek(0); return send_file(out,mimetype='image/png')

@app.errorhandler(400)
def bad_request(e): return render_template('error.html',code=400,message=getattr(e,'description','Bad request.')),400
@app.errorhandler(403)
def forbidden(e): return render_template('error.html',code=403,message=getattr(e,'description','You do not have permission to access this page.')),403

@app.errorhandler(404)
def not_found(e): return render_template('error.html',code=404,message='The page or record could not be found.'),404

init_db()
if __name__=='__main__':
    # Debug mode is opt-in; never expose the interactive debugger on a deployed site.
    app.run(host=os.environ.get('HOST','127.0.0.1'),port=int(os.environ.get('PORT','5000')),debug=os.environ.get('FLASK_DEBUG','0')=='1')
