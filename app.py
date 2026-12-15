import os, re, hmac, secrets, sqlite3, shutil
from datetime import datetime, date, timedelta
from functools import wraps
from pathlib import Path
from flask import Flask, render_template, request, redirect, url_for, session, flash, g, abort
from werkzeug.security import generate_password_hash, check_password_hash

APP_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get('RENTALKU_DB', APP_DIR / 'rentalku.db'))
BACKUP_DIR = Path(os.environ.get('RENTALKU_BACKUP_DIR', APP_DIR / 'backups'))
app = Flask(__name__)
secret_env = os.environ.get('RENTALKU_SECRET')
secret_file = APP_DIR / '.secret_key'
if secret_env:
    app.secret_key = secret_env
elif secret_file.exists():
    app.secret_key = secret_file.read_text(encoding='utf-8').strip()
else:
    app.secret_key = secrets.token_hex(32)
    secret_file.write_text(app.secret_key, encoding='utf-8')
    try: os.chmod(APP_DIR / '.secret_key', 0o600)
    except OSError: pass
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax', SESSION_COOKIE_SECURE=os.environ.get('RENTALKU_HTTPS','0')=='1', PERMANENT_SESSION_LIFETIME=timedelta(hours=8), MAX_CONTENT_LENGTH=2*1024*1024)

STATUSES = {'pending','approved','ongoing','completed','cancelled'}
TRANSITIONS = {'pending': {'approved','cancelled'}, 'approved': {'ongoing','cancelled'}, 'ongoing': {'completed'}, 'completed': set(), 'cancelled': set()}
PAYMENT_METHODS = {'cash','transfer','qris'}


def db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB_PATH, timeout=15)
        g.db.row_factory = sqlite3.Row
        g.db.execute('PRAGMA foreign_keys=ON')
        g.db.execute('PRAGMA busy_timeout=15000')
    return g.db

@app.teardown_appcontext
def close_db(_):
    conn = g.pop('db', None)
    if conn: conn.close()


def audit(action, entity, entity_id=None, detail=''):
    if not hasattr(g, 'db') or 'db' not in g: return
    db().execute('INSERT INTO audit_logs(user_id,username,action,entity,entity_id,detail,created_at) VALUES(?,?,?,?,?,?,?)',
        (session.get('user_id'), session.get('username','system'), action, entity, entity_id, str(detail)[:500], datetime.now().isoformat(timespec='seconds')))


def init_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute('PRAGMA foreign_keys=ON')
    conn.executescript('''
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,username TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('admin','staff','customer')),phone TEXT DEFAULT '',created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS vehicles(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,plate TEXT UNIQUE NOT NULL,category TEXT DEFAULT '',daily_rate INTEGER NOT NULL CHECK(daily_rate>0),status TEXT NOT NULL DEFAULT 'available' CHECK(status IN ('available','maintenance','inactive')),notes TEXT DEFAULT '',image_url TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS bookings(id INTEGER PRIMARY KEY AUTOINCREMENT,customer_id INTEGER NOT NULL REFERENCES users(id),vehicle_id INTEGER NOT NULL REFERENCES vehicles(id),start_date TEXT NOT NULL,end_date TEXT NOT NULL,pickup TEXT DEFAULT '',notes TEXT DEFAULT '',total INTEGER NOT NULL CHECK(total>0),status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','ongoing','completed','cancelled')),created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS payments(id INTEGER PRIMARY KEY AUTOINCREMENT,booking_id INTEGER NOT NULL REFERENCES bookings(id),amount INTEGER NOT NULL CHECK(amount>0),method TEXT DEFAULT 'cash',paid_at TEXT NOT NULL,note TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS audit_logs(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER,username TEXT,action TEXT NOT NULL,entity TEXT NOT NULL,entity_id INTEGER,detail TEXT DEFAULT '',created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS login_attempts(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT NOT NULL,ip TEXT NOT NULL,attempted_at TEXT NOT NULL,success INTEGER NOT NULL DEFAULT 0);
    CREATE INDEX IF NOT EXISTS idx_bookings_vehicle_dates ON bookings(vehicle_id,start_date,end_date,status);
    CREATE INDEX IF NOT EXISTS idx_bookings_customer ON bookings(customer_id,created_at);
    CREATE INDEX IF NOT EXISTS idx_payments_booking ON payments(booking_id);
    CREATE INDEX IF NOT EXISTS idx_payments_date ON payments(paid_at);
    CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at);
    ''')
    # Add columns introduced in later builds without deleting existing user data.
    cols = {r[1] for r in conn.execute('PRAGMA table_info(vehicles)')}
    if 'image_url' not in cols: conn.execute("ALTER TABLE vehicles ADD COLUMN image_url TEXT DEFAULT ''")
    count = conn.execute('SELECT COUNT(*) FROM users').fetchone()[0]
    if count == 0:
        now=datetime.now().isoformat(timespec='seconds')
        conn.executemany('INSERT INTO users(name,username,password_hash,role,phone,created_at) VALUES(?,?,?,?,?,?)',[
          ('Administrator','admin',generate_password_hash('admin123'),'admin','',now),('Karyawan Demo','staff',generate_password_hash('staff123'),'staff','',now),('Pelanggan Demo','customer',generate_password_hash('customer123'),'customer','',now)])
        conn.executemany('INSERT INTO vehicles(name,plate,category,daily_rate,status,notes,image_url) VALUES(?,?,?,?,?,?,?)',[
          ('Toyota Avanza','D 1234 ABC','MPV',350000,'available','Contoh data — silakan ubah',''),('Toyota Innova Reborn','D 5678 DEF','MPV',500000,'available','Contoh data — silakan ubah',''),('Honda Brio','D 9012 GHI','City Car',275000,'maintenance','Contoh data — silakan ubah','')])
    conn.commit(); conn.close()


def backup_database():
    if not DB_PATH.exists(): return
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    target=BACKUP_DIR / f"rentalku-{date.today().isoformat()}.db"
    if target.exists(): return
    src=sqlite3.connect(DB_PATH)
    dst=sqlite3.connect(target)
    try: src.backup(dst)
    finally: dst.close(); src.close()
    # Keep the most recent 30 daily backups.
    files=sorted(BACKUP_DIR.glob('rentalku-*.db'))
    for old in files[:-30]: old.unlink(missing_ok=True)


def csrf_token():
    if '_csrf_token' not in session: session['_csrf_token']=secrets.token_urlsafe(32)
    return session['_csrf_token']
app.jinja_env.globals['csrf_token']=csrf_token

@app.before_request
def security_checks():
    if request.method == 'POST':
        supplied=request.form.get('_csrf_token') or request.headers.get('X-CSRF-Token','')
        expected=session.get('_csrf_token','')
        if not expected or not supplied or not hmac.compare_digest(expected,supplied): abort(400, description='Token keamanan formulir tidak valid. Muat ulang halaman lalu coba lagi.')
    if session.get('user_id'):
        user=db().execute('SELECT id,name,role,username FROM users WHERE id=?',(session['user_id'],)).fetchone()
        if not user:
            session.clear()
        else:
            session['name']=user['name']; session['role']=user['role']; session['username']=user['username']

@app.after_request
def security_headers(response):
    response.headers.setdefault('X-Content-Type-Options','nosniff')
    response.headers.setdefault('X-Frame-Options','SAMEORIGIN')
    response.headers.setdefault('Referrer-Policy','strict-origin-when-cross-origin')
    response.headers.setdefault('Permissions-Policy','camera=(), microphone=(), geolocation=()')
    response.headers.setdefault('Content-Security-Policy',"default-src 'self' https: data:; img-src 'self' https: data:; style-src 'self' 'unsafe-inline' https:; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'")
    return response


def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get('user_id'): return redirect(url_for('login', next=request.path))
        return fn(*args, **kwargs)
    return wrapped

def roles(*allowed):
    def deco(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if session.get('role') not in allowed: abort(403)
            return fn(*args, **kwargs)
        return wrapped
    return deco

def money(value): return f"Rp{int(value):,}".replace(',', '.')
app.jinja_env.filters['rupiah']=money

@app.route('/')
def index():
    if not session.get('user_id'): return redirect(url_for('login'))
    if session.get('role')=='customer': return redirect(url_for('customer_home'))
    conn=db(); stats={'vehicles':conn.execute('SELECT COUNT(*) FROM vehicles').fetchone()[0], 'available':conn.execute("SELECT COUNT(*) FROM vehicles WHERE status='available'").fetchone()[0], 'active':conn.execute("SELECT COUNT(*) FROM bookings WHERE status IN ('approved','ongoing')").fetchone()[0], 'pending':conn.execute("SELECT COUNT(*) FROM bookings WHERE status='pending'").fetchone()[0], 'revenue':conn.execute('SELECT COALESCE(SUM(amount),0) FROM payments').fetchone()[0]}
    recent=conn.execute('''SELECT b.*,u.name customer,v.name vehicle,v.plate,COALESCE((SELECT SUM(amount) FROM payments p WHERE p.booking_id=b.id),0) paid FROM bookings b JOIN users u ON u.id=b.customer_id JOIN vehicles v ON v.id=b.vehicle_id ORDER BY b.id DESC LIMIT 7''').fetchall()
    monthly=conn.execute("SELECT strftime('%m',paid_at) month,SUM(amount) revenue FROM payments WHERE paid_at>=date('now','start of year') GROUP BY strftime('%m',paid_at) ORDER BY month").fetchall()
    status_counts=conn.execute('SELECT status,COUNT(*) n FROM bookings GROUP BY status').fetchall()
    return render_template('dashboard.html',stats=stats,recent=recent,monthly=monthly,status_counts=status_counts)

@app.route('/login',methods=['GET','POST'])
def login():
    if request.method=='POST':
        username=request.form.get('username','').strip()
        ip=request.remote_addr or 'unknown'; conn=db()
        recent=conn.execute("SELECT COUNT(*) FROM login_attempts WHERE username=? AND ip=? AND success=0 AND attempted_at>=?",(username,ip,(datetime.now()-timedelta(minutes=15)).isoformat(timespec='seconds'))).fetchone()[0]
        u=conn.execute('SELECT * FROM users WHERE username=?',(username,)).fetchone()
        ok=bool(u and check_password_hash(u['password_hash'],request.form.get('password','')) and recent<5)
        conn.execute('INSERT INTO login_attempts(username,ip,attempted_at,success) VALUES(?,?,?,?)',(username,ip,datetime.now().isoformat(timespec='seconds'),int(ok)))
        conn.execute("DELETE FROM login_attempts WHERE attempted_at<?",((datetime.now()-timedelta(days=7)).isoformat(timespec='seconds'),)); conn.commit()
        if ok:
            session.clear(); session.update(user_id=u['id'],name=u['name'],role=u['role'],username=u['username']); session.permanent=True
            audit('login','user',u['id'],'Login berhasil'); conn.commit()
            return redirect(url_for('index'))
        flash('Username/password tidak cocok atau akun sementara dibatasi. Coba lagi beberapa menit.','error')
    return render_template('login.html')

@app.route('/logout',methods=['POST'])
@login_required
def logout():
    session.clear(); flash('Kamu sudah keluar.','success'); return redirect(url_for('login'))

@app.route('/vehicles')
@login_required
@roles('admin','staff')
def vehicles():
    q=request.args.get('q','').strip(); rows=db().execute('SELECT * FROM vehicles WHERE name LIKE ? OR plate LIKE ? OR category LIKE ? ORDER BY id DESC',(f'%{q}%',f'%{q}%',f'%{q}%')).fetchall()
    return render_template('vehicles.html',vehicles=rows,q=q)

@app.route('/vehicles/add',methods=['POST'])
@login_required
@roles('admin','staff')
def add_vehicle():
    try:
        name=request.form['name'].strip(); plate=request.form['plate'].strip().upper(); rate=int(request.form['daily_rate']); status=request.form.get('status','available')
        if not name or not plate or rate<=0 or status not in {'available','maintenance','inactive'}: raise ValueError()
        image=request.form.get('image_url','').strip()
        if image and not image.startswith(('https://','http://')): raise ValueError()
        cur=db().execute('INSERT INTO vehicles(name,plate,category,daily_rate,status,notes,image_url) VALUES(?,?,?,?,?,?,?)',(name,plate,request.form.get('category','').strip(),rate,status,request.form.get('notes','').strip(),image))
        audit('create','vehicle',cur.lastrowid,f'{name} / {plate}'); db().commit(); flash('Kendaraan berhasil ditambahkan.','success')
    except sqlite3.IntegrityError: db().rollback(); flash('Nomor polisi sudah terdaftar.','error')
    except (ValueError,KeyError): db().rollback(); flash('Periksa nama, plat, tarif, status, dan URL foto. Tarif harus lebih dari nol.','error')
    return redirect(url_for('vehicles'))

@app.route('/vehicles/<int:vid>/status',methods=['POST'])
@login_required
@roles('admin','staff')
def vehicle_status(vid):
    status=request.form.get('status'); conn=db()
    if status not in {'available','maintenance','inactive'}: abort(400)
    vehicle=conn.execute('SELECT * FROM vehicles WHERE id=?',(vid,)).fetchone()
    if not vehicle: abort(404)
    if status!='available':
        conflict=conn.execute("SELECT COUNT(*) FROM bookings WHERE vehicle_id=? AND status IN ('approved','ongoing') AND end_date>=?",(vid,date.today().isoformat())).fetchone()[0]
        if conflict: flash('Kendaraan masih memiliki booking disetujui/berjalan. Selesaikan transaksi terlebih dahulu.','error'); return redirect(url_for('vehicles'))
    conn.execute('UPDATE vehicles SET status=? WHERE id=?',(status,vid)); audit('update_status','vehicle',vid,status); conn.commit(); flash('Status kendaraan diperbarui.','success'); return redirect(url_for('vehicles'))

@app.route('/bookings')
@login_required
@roles('admin','staff')
def bookings():
    rows=db().execute('''SELECT b.*,u.name customer,v.name vehicle,v.plate,COALESCE((SELECT SUM(amount) FROM payments p WHERE p.booking_id=b.id),0) paid FROM bookings b JOIN users u ON u.id=b.customer_id JOIN vehicles v ON v.id=b.vehicle_id ORDER BY b.id DESC''').fetchall()
    return render_template('bookings.html',bookings=rows)

@app.route('/bookings/<int:bid>/status',methods=['POST'])
@login_required
@roles('admin','staff')
def booking_status(bid):
    conn=db(); conn.execute('BEGIN IMMEDIATE')
    booking=conn.execute('SELECT * FROM bookings WHERE id=?',(bid,)).fetchone()
    if not booking: conn.rollback(); abort(404)
    new=request.form.get('status'); old=booking['status']
    if new not in TRANSITIONS.get(old,set()):
        conn.rollback(); flash(f'Perubahan status {old} ke {new} tidak diizinkan.','error'); return redirect(url_for('bookings'))
    if new in {'approved','ongoing'}:
        car=conn.execute('SELECT status FROM vehicles WHERE id=?',(booking['vehicle_id'],)).fetchone()
        overlap=conn.execute("SELECT COUNT(*) FROM bookings WHERE vehicle_id=? AND id<>? AND status IN ('approved','ongoing') AND NOT(end_date<? OR start_date>?)",(booking['vehicle_id'],bid,booking['start_date'],booking['end_date'])).fetchone()[0]
        if not car or car['status']!='available' or overlap:
            conn.rollback(); flash('Kendaraan tidak tersedia atau jadwal berbenturan dengan booking lain.','error'); return redirect(url_for('bookings'))
    conn.execute('UPDATE bookings SET status=? WHERE id=?',(new,bid)); audit('change_status','booking',bid,f'{old} -> {new}'); conn.commit(); flash('Status booking diperbarui.','success'); return redirect(url_for('bookings'))

@app.route('/bookings/<int:bid>/payment',methods=['POST'])
@login_required
@roles('admin','staff')
def add_payment(bid):
    conn=db(); conn.execute('BEGIN IMMEDIATE')
    try:
        amount=int(request.form['amount']); method=request.form.get('method','cash'); booking=conn.execute('SELECT * FROM bookings WHERE id=?',(bid,)).fetchone()
        if not booking: conn.rollback(); abort(404)
        paid=conn.execute('SELECT COALESCE(SUM(amount),0) FROM payments WHERE booking_id=?',(bid,)).fetchone()[0]
        if amount<=0 or amount>booking['total']-paid or method not in PAYMENT_METHODS or booking['status']=='cancelled': raise ValueError()
        cur=conn.execute('INSERT INTO payments(booking_id,amount,method,paid_at,note) VALUES(?,?,?,?,?)',(bid,amount,method,datetime.now().isoformat(timespec='seconds'),request.form.get('note','').strip()))
        audit('create','payment',cur.lastrowid,f'Booking #{bid}, {amount}, {method}'); conn.commit(); flash('Pembayaran berhasil dicatat.','success')
    except (ValueError,KeyError): conn.rollback(); flash('Pembayaran tidak valid, melebihi sisa tagihan, atau booking sudah dibatalkan.','error')
    return redirect(url_for('booking_detail',bid=bid))

@app.route('/bookings/<int:bid>')
@login_required
@roles('admin','staff')
def booking_detail(bid):
    conn=db(); booking=conn.execute('''SELECT b.*,u.name customer,u.phone,v.name vehicle,v.plate,v.category,v.daily_rate FROM bookings b JOIN users u ON u.id=b.customer_id JOIN vehicles v ON v.id=b.vehicle_id WHERE b.id=?''',(bid,)).fetchone()
    if not booking: abort(404)
    payments=conn.execute('SELECT * FROM payments WHERE booking_id=? ORDER BY id DESC',(bid,)).fetchall(); paid=sum(x['amount'] for x in payments)
    return render_template('booking_detail.html',booking=booking,payments=payments,paid=paid)

@app.route('/bookings/<int:bid>/invoice')
@login_required
@roles('admin','staff')
def invoice(bid):
    conn=db(); booking=conn.execute('''SELECT b.*,u.name customer,u.phone,v.name vehicle,v.plate,v.category FROM bookings b JOIN users u ON u.id=b.customer_id JOIN vehicles v ON v.id=b.vehicle_id WHERE b.id=?''',(bid,)).fetchone()
    if not booking: abort(404)
    payments=conn.execute('SELECT * FROM payments WHERE booking_id=? ORDER BY id',(bid,)).fetchall(); paid=sum(x['amount'] for x in payments)
    return render_template('invoice.html',booking=booking,payments=payments,paid=paid)

@app.route('/customer')
@login_required
@roles('customer')
def customer_home():
    conn=db(); cars=conn.execute("SELECT * FROM vehicles WHERE status='available' ORDER BY daily_rate").fetchall()
    mine=conn.execute('''SELECT b.*,v.name vehicle,v.plate,COALESCE((SELECT SUM(amount) FROM payments p WHERE p.booking_id=b.id),0) paid FROM bookings b JOIN vehicles v ON v.id=b.vehicle_id WHERE b.customer_id=? ORDER BY b.id DESC''',(session['user_id'],)).fetchall()
    return render_template('customer.html',vehicles=cars,bookings=mine,today=date.today().isoformat())

@app.route('/customer/book',methods=['POST'])
@login_required
@roles('customer')
def customer_book():
    conn=db(); conn.execute('BEGIN IMMEDIATE')
    try:
        vid=int(request.form['vehicle_id']); start=date.fromisoformat(request.form['start_date']); end=date.fromisoformat(request.form['end_date'])
        if end<start or start<date.today() or (end-start).days>90: raise ValueError()
        car=conn.execute("SELECT * FROM vehicles WHERE id=? AND status='available'",(vid,)).fetchone()
        if not car: raise ValueError()
        overlap=conn.execute("SELECT COUNT(*) FROM bookings WHERE vehicle_id=? AND status IN ('pending','approved','ongoing') AND NOT(end_date<? OR start_date>?)",(vid,start.isoformat(),end.isoformat())).fetchone()[0]
        if overlap: conn.rollback(); flash('Mobil tidak tersedia pada rentang tanggal tersebut.','error')
        else:
            days=(end-start).days+1; total=days*car['daily_rate']
            cur=conn.execute("INSERT INTO bookings(customer_id,vehicle_id,start_date,end_date,total,status,created_at) VALUES(?,?,?,?,?,'pending',?)",(session['user_id'],vid,start.isoformat(),end.isoformat(),total,datetime.now().isoformat(timespec='seconds')))
            audit('create','booking',cur.lastrowid,f'Kendaraan {vid}, {start} s/d {end}'); conn.commit(); flash(f'Permintaan booking terkirim. Estimasi total: {money(total)}.','success')
    except (ValueError,KeyError): conn.rollback(); flash('Tanggal atau kendaraan tidak valid. Maksimal durasi booking 90 hari.','error')
    return redirect(url_for('customer_home'))

@app.route('/admin/users',methods=['GET','POST'])
@login_required
@roles('admin')
def users():
    conn=db()
    if request.method=='POST':
        try:
            name=request.form['name'].strip(); username=request.form['username'].strip(); password=request.form['password']; role=request.form['role']; phone=request.form.get('phone','').strip()
            if not name or not re.fullmatch(r'[A-Za-z0-9_.-]{3,32}',username) or len(password)<8 or role not in {'admin','staff','customer'}: raise ValueError()
            cur=conn.execute('INSERT INTO users(name,username,password_hash,role,phone,created_at) VALUES(?,?,?,?,?,?)',(name,username,generate_password_hash(password),role,phone,datetime.now().isoformat(timespec='seconds')))
            audit('create','user',cur.lastrowid,f'{username} ({role})'); conn.commit(); flash('Akun berhasil dibuat.','success')
        except sqlite3.IntegrityError: conn.rollback(); flash('Username sudah digunakan.','error')
        except (ValueError,KeyError): conn.rollback(); flash('Data tidak valid. Username 3–32 karakter (huruf/angka/._-), password minimal 8 karakter.','error')
    rows=conn.execute('SELECT id,name,username,role,phone,created_at FROM users ORDER BY id DESC').fetchall()
    return render_template('users.html',users=rows)

@app.route('/account/password',methods=['GET','POST'])
@login_required
def change_password():
    if request.method=='POST':
        current=request.form.get('current_password','')
        new=request.form.get('new_password','')
        confirm=request.form.get('confirm_password','')
        user=db().execute('SELECT * FROM users WHERE id=?',(session['user_id'],)).fetchone()
        if not user or not check_password_hash(user['password_hash'],current):
            flash('Password saat ini tidak cocok.','error')
        elif len(new)<10 or new!=confirm:
            flash('Password baru minimal 10 karakter dan konfirmasi harus sama.','error')
        else:
            db().execute('UPDATE users SET password_hash=? WHERE id=?',(generate_password_hash(new),session['user_id']))
            audit('change_password','user',session['user_id'],'Password diperbarui'); db().commit()
            session.clear(); flash('Password berhasil diganti. Silakan login kembali.','success'); return redirect(url_for('login'))
    return render_template('change_password.html')

@app.route('/admin/audit')
@login_required
@roles('admin')
def audit_logs():
    rows=db().execute('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 200').fetchall()
    return render_template('audit.html',logs=rows)

@app.route('/admin/backup',methods=['POST'])
@login_required
@roles('admin')
def manual_backup():
    BACKUP_DIR.mkdir(parents=True,exist_ok=True); target=BACKUP_DIR/f"rentalku-manual-{datetime.now().strftime('%Y%m%d-%H%M%S')}.db"
    src=sqlite3.connect(DB_PATH); dst=sqlite3.connect(target)
    try: src.backup(dst)
    finally: dst.close(); src.close()
    audit('backup','database',None,target.name); db().commit(); flash(f'Backup berhasil dibuat: {target.name}','success'); return redirect(url_for('index'))

@app.errorhandler(400)
def bad_request(err): return render_template('error.html',code=400,message=getattr(err,'description','Permintaan tidak valid.')),400
@app.errorhandler(403)
def forbidden(_): return render_template('error.html',code=403,message='Akses tidak diizinkan untuk akun ini.'),403
@app.errorhandler(404)
def not_found(_): return render_template('error.html',code=404,message='Halaman atau data tidak ditemukan.'),404

if __name__=='__main__':
    init_db(); backup_database()
    app.run(host=os.environ.get('HOST','0.0.0.0'),port=int(os.environ.get('PORT',5000)),debug=False)
