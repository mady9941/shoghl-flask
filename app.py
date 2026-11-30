import os, re, time, hmac, hashlib, secrets
from contextlib import contextmanager
from functools import wraps

import psycopg2
import werkzeug.exceptions
import psycopg2.pool
import psycopg2.errors
from werkzeug.security import generate_password_hash, check_password_hash
from psycopg2 import sql
from psycopg2.extras import RealDictCursor
_ENV = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
try:
    from dotenv import load_dotenv
    load_dotenv(_ENV, override=True, encoding="utf-8-sig")  # يقرأ .env بجوار app.py
except ImportError:
    print("⚠️ مكتبة python-dotenv غير مثبتة: pip install -r requirements.txt")

from flask import Flask, request, jsonify, g, send_from_directory, Response

app = Flask(__name__, static_folder="static", static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # حد أقصى لحجم الطلب

# ---------------- إعدادات الداتا بيز ----------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB = dict(
    host=os.getenv("DB_HOST", "localhost"),
    port=int(os.getenv("DB_PORT", "5432")),
    dbname=os.getenv("DB_NAME", "shoghl"),
    user=os.getenv("DB_USER", "postgres"),
    password=os.getenv("DB_PASSWORD", "2082006"),
)
DATABASE_URL = os.getenv("DATABASE_URL")  # على الاستضافة (Neon / Render / Supabase)


def ensure_database():
    """ينشئ قاعدة البيانات لو مش موجودة (محليًا فقط)."""
    if DATABASE_URL:
        return
    conn = psycopg2.connect(**{**DB, "dbname": "postgres"})
    conn.autocommit = True
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 FROM pg_database WHERE datname=%s", (DB["dbname"],))
            if not cur.fetchone():
                cur.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(DB["dbname"])))
                print(f"تم إنشاء قاعدة البيانات {DB['dbname']}")
    finally:
        conn.close()


def make_pool():
    if DATABASE_URL:
        return psycopg2.pool.ThreadedConnectionPool(1, 10, DATABASE_URL)
    return psycopg2.pool.ThreadedConnectionPool(1, 10, **DB)


def init_db():
    """ينشئ الجداول من schema.sql (آمن لو اتشغل أكتر من مرة)."""
    with open(os.path.join(BASE_DIR, "schema.sql"), encoding="utf-8") as f:
        schema = f.read()
    conn = pool.getconn()
    try:
        with conn.cursor() as cur:
            cur.execute(schema)
        conn.commit()
    finally:
        pool.putconn(conn)


try:
    ensure_database()
    pool = make_pool()
    init_db()
    print("✅ تم الاتصال بالداتا بيز وتجهيز الجداول")
except psycopg2.OperationalError as e:
    raise SystemExit(
        "❌ تعذر الاتصال بـ PostgreSQL. راجع إعدادات ملف .env "
        "(DB_USER / DB_PASSWORD / DB_HOST) وتأكد إن PostgreSQL شغّال.\n" + str(e)
    )
# ----------------------------------------------------


@contextmanager
def db():
    conn = pool.getconn()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            yield cur
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        pool.putconn(conn)


def hash_token(t):
    return hashlib.sha256(t.encode()).hexdigest()


def auth(role=None):
    def deco(f):
        @wraps(f)
        def w(*args, **kw):
            h = request.headers.get("Authorization", "")
            if not h.startswith("Bearer "):
                return jsonify(error="سجّل دخولك الأول"), 401
            with db() as cur:
                cur.execute("""SELECT u.id::text AS id, u.role, u.username, u.is_admin FROM sessions s
                               JOIN users u ON u.id=s.user_id
                               WHERE s.token_hash=%s AND s.expires_at>now()""", (hash_token(h[7:]),))
                u = cur.fetchone()
            if not u:
                return jsonify(error="سجّل دخولك الأول"), 401
            if role and u["role"] != role:
                return jsonify(error="الإجراء ده مش متاح لنوع حسابك"), 403
            g.uid, g.role, g.username, g.is_admin = u["id"], u["role"], u["username"], bool(u["is_admin"])
            return f(*args, **kw)
        return w
    return deco


def require_admin(f):
    @auth()
    @wraps(f)
    def w(*args, **kw):
        if not g.is_admin:
            return jsonify(error="للإدارة بس"), 403
        return f(*args, **kw)
    return w


def clean(data, field, maxlen, required=True):
    v = str(data.get(field, "")).strip()
    if required and not v:
        raise ValueError(f"الحقل ({field}) مطلوب")
    if len(v) > maxlen:
        raise ValueError(f"الحقل ({field}) أطول من المسموح")
    return v


_AR_DIGITS = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789")


def normalize_digits(p):
    """يحوّل الأرقام العربية/الفارسية (٠١٢...) لأرقام إنجليزية قبل أي تحقق."""
    return str(p).translate(_AR_DIGITS)


def valid_phone(p):
    p = normalize_digits(p)
    if not re.fullmatch(r"\+?[0-9]{8,15}", p):
        raise ValueError("رقم الموبايل غير صحيح")
    return p


def wa_number(p):
    """يحوّل رقم الواتساب لصيغة دولية بدون + (مثال: 201012345678)."""
    p = re.sub(r"[\s\-()+]", "", normalize_digits(p))
    if p.startswith("00"):
        p = p[2:]
    elif p.startswith("0") and len(p) == 11:
        p = "20" + p[1:]
    if not re.fullmatch(r"[0-9]{10,15}", p):
        raise ValueError("رقم الواتساب غير صحيح (مثال: 01012345678)")
    return p


JOB_TYPES = {"full", "part", "daily", "temp", "piece", "training"}
APP_STATUS = {"interested", "accepted", "rejected"}


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"                       # يمنع تضمين الموقع في iframe (clickjacking)
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data: blob:; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; script-src 'self' 'unsafe-inline'"
    )
    resp.headers.pop("Server", None)
    return resp


@app.errorhandler(ValueError)
def bad(e):
    return jsonify(error=str(e)), 400


@app.errorhandler(Exception)
def unhandled(e):
    """أي خطأ غير متوقع: يترّيك في اللوج بالتفصيل، ويرجع للمستخدم رسالة عامة من غير تفاصيل داخلية."""
    if isinstance(e, werkzeug.exceptions.HTTPException):
        return e
    app.logger.exception("خطأ غير متوقع: %s", e)
    return jsonify(error="حصل خطأ في السيرفر، حاول تاني بعد شوية"), 500


@app.get("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


def new_session(cur, uid):
    token = secrets.token_urlsafe(32)
    cur.execute("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (%s,%s, now()+interval '30 days')",
                (hash_token(token), uid))
    return token


COMMON_PW = {
    "12345678", "123456789", "1234567890", "password", "password1", "password123", "qwerty123",
    "11111111", "00000000", "iloveyou", "abc12345", "12341234", "qwertyuiop", "a1234567", "01234567",
    "123123123", "1q2w3e4r", "987654321", "123qweasd", "qwerty12", "admin123", "welcome1",
    "ahmed123", "ahmed1234", "mohamed123", "mohamed1234", "mahmoud123", "shoghl123", "shoghl2024",
    "shoghl2025", "shoghlana", "shoghlana1", "egypt123", "cairo1234", "masr1234", "01012345678",
    "11223344", "12121212", "10101010", "aaaaaaaa", "letmein1", "trustno1", "football1", "princess1",
    "monkey123", "dragon123", "superman1", "123456a", "123456ab", "zxcvbnm1", "1234abcd", "qazwsx12",
}
# سلاسل متتالية يسهل تخمينها (لوحة مفاتيح / أرقام متسلسلة) بأي طول
SEQUENTIAL = ["0123456789", "9876543210", "qwertyuiop", "asdfghjkl", "zxcvbnm",
              "abcdefghijklmnopqrstuvwxyz"]


def is_sequential_or_repeated(pw):
    low = pw.lower()
    if len(set(low)) <= 3:  # زي "aaaaaaaa1" أو "11112222"
        return True
    for s in SEQUENTIAL:
        for i in range(len(s) - 3):
            if s[i:i + 4] in low or s[i:i + 4][::-1] in low:
                return True
    return False


def check_password(pw, username):
    if not 6 <= len(pw) <= 128:
        raise ValueError("الباسورد لازم يكون 6 حروف على الأقل")
    low = pw.lower()
    if low in COMMON_PW:
        raise ValueError("الباسورد ده سهل التخمين، اختار واحد تاني")
    if len(username) >= 4 and username.lower().replace(" ", "") == low.replace(" ", ""):
        raise ValueError("الباسورد مينفعش يكون نفس اسمك بالظبط")


_hits = {}
_user_hits = {}
TRUST_PROXY = os.getenv("TRUST_PROXY", "0") == "1"  # فعّلها بس لو السيرفر فعلًا وراء Proxy موثوق (Render/Nginx) بيضبط الهيدر ده بنفسه


def client_ip():
    if TRUST_PROXY:
        fwd = request.headers.get("X-Forwarded-For")
        if fwd:
            return fwd.split(",")[0].strip()
    return request.remote_addr or "?"


def throttle(limit=10, window=60):
    """حد بسيط لعدد محاولات الدخول/التسجيل من نفس العنوان (في الذاكرة)."""
    ip = client_ip()
    now = time.time()
    if len(_hits) > 5000:  # تنظيف دوري يمنع تضخم الذاكرة من عناوين كتير
        for k in list(_hits):
            _hits[k] = [t for t in _hits[k] if now - t < window]
            if not _hits[k]:
                del _hits[k]
    q = [t for t in _hits.get(ip, []) if now - t < window]
    ok = len(q) < limit
    if ok:
        q.append(now)
    _hits[ip] = q
    return ok


def user_throttle(key, limit, window=60):
    """حد لعدد عمليات الكتابة الحساسة لكل مستخدم (مش IP) لمنع السبام."""
    now = time.time()
    if len(_user_hits) > 20000:
        for k in list(_user_hits):
            _user_hits[k] = [t for t in _user_hits[k] if now - t < window]
            if not _user_hits[k]:
                del _user_hits[k]
    q = [t for t in _user_hits.get(key, []) if now - t < window]
    ok = len(q) < limit
    if ok:
        q.append(now)
    _user_hits[key] = q
    return ok


def read_credentials():
    d = request.get_json(silent=True) or {}
    username = " ".join(str(d.get("username", "")).split())
    password = str(d.get("password", ""))
    if not re.fullmatch(r"[\w .\-]{3,30}", username):
        raise ValueError("الاسم من 3 لـ 30 حرف (حروف وأرقام ومسافات فقط)")
    check_password(password, username)
    return username, password


@app.post("/api/auth/register")
def auth_register():
    if not throttle():
        return jsonify(error="طلبات كتير، استنى شوية وجرّب تاني"), 429
    username, password = read_credentials()
    role = (request.get_json(silent=True) or {}).get("role")
    if role not in ("seeker", "employer", None):
        raise ValueError("نوع الحساب غير صحيح")
    with db() as cur:
        # الأسماء ممكن تتكرر، بس مينفعش نفس الاسم + نفس الباسورد (علشان الدخول ميتلخبطش)
        cur.execute("SELECT pw_hash FROM users WHERE lower(username)=lower(%s) LIMIT 20", (username,))
        if any(r["pw_hash"] and check_password_hash(r["pw_hash"], password) for r in cur.fetchall()):
            return jsonify(error="الباسورد ده مش متاح مع الاسم ده، اختار باسورد تاني"), 409
        cur.execute("INSERT INTO users (username, pw_hash, role) VALUES (%s,%s,%s) RETURNING id::text AS id",
                    (username, generate_password_hash(password, method="scrypt"), role))
        token = new_session(cur, cur.fetchone()["id"])
    return jsonify(token=token), 201


@app.post("/api/auth/login")
def auth_login():
    if not throttle():
        return jsonify(error="طلبات كتير، استنى شوية وجرّب تاني"), 429
    d = request.get_json(silent=True) or {}
    username = " ".join(str(d.get("username", "")).split())
    password = str(d.get("password", ""))
    with db() as cur:
        cur.execute("""SELECT id::text AS id, pw_hash, COALESCE(locked_until > now(), false) AS locked
                       FROM users WHERE lower(username)=lower(%s)
                       ORDER BY created_at LIMIT 20 FOR UPDATE""", (username,))
        rows = cur.fetchall()
        if any(r["locked"] for r in rows):
            return jsonify(error="محاولات كتير غلط، جرّب بعد 5 دقايق"), 429
        match = next((r for r in rows if r["pw_hash"] and check_password_hash(r["pw_hash"], password)), None)
        if not match:
            if rows:
                cur.execute("""UPDATE users SET
                               locked_until=CASE WHEN fails+1>=5 THEN now()+interval '5 minutes' ELSE locked_until END,
                               fails=CASE WHEN fails+1>=5 THEN 0 ELSE fails+1 END
                               WHERE id = ANY(%s::uuid[])""", ([r["id"] for r in rows],))
            return jsonify(error="الاسم أو الباسورد غلط"), 401
        cur.execute("UPDATE users SET fails=0, locked_until=NULL WHERE id=%s", (match["id"],))
        token = new_session(cur, match["id"])
    return jsonify(token=token)


@app.post("/api/auth/logout")
@auth()
def logout():
    h = request.headers.get("Authorization", "")[7:]
    with db() as cur:
        cur.execute("DELETE FROM sessions WHERE token_hash=%s", (hash_token(h),))
    return jsonify(ok=True)


@app.get("/api/me")
@auth()
def me():
    with db() as cur:
        cur.execute("SELECT EXISTS(SELECT 1 FROM workers WHERE user_id=%s) AS p", (g.uid,))
        has = cur.fetchone()["p"]
    return jsonify(id=g.uid, name=g.username, role=g.role, hasProfile=has, isAdmin=g.is_admin)


@app.put("/api/role")
@auth()
def set_role():
    r = (request.get_json(silent=True) or {}).get("role")
    if r not in ("seeker", "employer"):
        raise ValueError("نوع الحساب غير صحيح")
    with db() as cur:
        cur.execute("UPDATE users SET role=%s WHERE id=%s", (r, g.uid))
    return jsonify(ok=True)


# ---------------- الوظائف ----------------
@app.get("/api/jobs")
@auth()
def list_jobs():
    uid = g.uid
    with db() as cur:
        cur.execute("""
            SELECT j.id, j.owner_id::text AS "ownerId", j.owner_name AS owner, j.trade, j.title,
                   j.city, j.pay, j.hours, j.phone, j.cond, j.job_type AS type,
                   j.no_exp AS "noExp", j.meals, j.housing, j.insurance, j.status, j.views, j.whatsapp,
                   (SELECT ROUND(AVG(stars)::numeric,1)::float FROM ratings r WHERE r.to_id=j.owner_id) AS rating,
                   (SELECT COUNT(*) FROM ratings r WHERE r.to_id=j.owner_id) AS "ratingN"
            FROM jobs j WHERE j.status='open' OR j.owner_id=%s
            ORDER BY j.created_at DESC LIMIT 300""", (uid,))
        return jsonify(cur.fetchall())


@app.post("/api/jobs")
@auth("employer")
def create_job():
    if not user_throttle("job:" + g.uid, 10, 300):
        return jsonify(error="إعلانات كتير بسرعة، استنى شوية وجرّب تاني"), 429
    d = request.get_json(silent=True) or {}
    jt = d.get("type", "full")
    if jt not in JOB_TYPES:
        raise ValueError("نوع الوظيفة غير صحيح")
    vals = (
        g.uid, clean(d, "owner", 40), clean(d, "trade", 30), clean(d, "title", 60),
        clean(d, "city", 40), clean(d, "pay", 30), clean(d, "hours", 40, False),
        valid_phone(clean(d, "phone", 15)), clean(d, "cond", 400, False),
        jt, bool(d.get("noExp")), bool(d.get("meals")), bool(d.get("housing")), bool(d.get("insurance")),
        wa_number(clean(d, "whatsapp", 20)),
    )
    with db() as cur:
        cur.execute("""INSERT INTO jobs (owner_id, owner_name, trade, title, city, pay, hours, phone, cond,
                       job_type, no_exp, meals, housing, insurance, whatsapp)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""", vals)
        return jsonify(id=cur.fetchone()["id"]), 201


@app.delete("/api/jobs/<int:job_id>")
@auth("employer")
def delete_job(job_id):
    with db() as cur:
        cur.execute("DELETE FROM jobs WHERE id=%s AND owner_id=%s", (job_id, g.uid))
        if cur.rowcount == 0:
            return jsonify(error="مش إعلانك أو مش موجود"), 404
    return jsonify(ok=True)


@app.patch("/api/jobs/<int:job_id>/status")
@auth("employer")
def job_status(job_id):
    st = (request.get_json(silent=True) or {}).get("status")
    if st not in ("open", "closed"):
        raise ValueError("حالة غير صحيحة")
    with db() as cur:
        cur.execute("UPDATE jobs SET status=%s WHERE id=%s AND owner_id=%s", (st, job_id, g.uid))
        if cur.rowcount == 0:
            return jsonify(error="مش إعلانك"), 404
    return jsonify(ok=True)


@app.post("/api/jobs/<int:job_id>/view")
@auth()
def job_view(job_id):
    with db() as cur:
        cur.execute("UPDATE jobs SET views=views+1 WHERE id=%s", (job_id,))
    return jsonify(ok=True)


# ---------------- الطلبات ----------------
@app.post("/api/jobs/<int:job_id>/apply")
@auth("seeker")
def apply(job_id):
    if not user_throttle("apply:" + g.uid, 20, 60):
        return jsonify(error="تقديمات كتير بسرعة، استنى شوية"), 429
    d = request.get_json(silent=True) or {}
    name, msg = clean(d, "name", 40), clean(d, "msg", 200, False)
    phone = valid_phone(clean(d, "phone", 15))
    with db() as cur:
        cur.execute("SELECT owner_id::text AS o, status, title FROM jobs WHERE id=%s", (job_id,))
        j = cur.fetchone()
        if not j or j["status"] != "open":
            return jsonify(error="الإعلان مش متاح"), 404
        if j["o"] == g.uid:
            return jsonify(error="مينفعش تتقدم على إعلانك"), 400
        cur.execute("""INSERT INTO applications (job_id, applicant_id, name, phone, msg)
                       VALUES (%s,%s,%s,%s,%s)
                       ON CONFLICT (job_id, applicant_id) DO UPDATE
                       SET name=EXCLUDED.name, phone=EXCLUDED.phone, msg=EXCLUDED.msg
                       RETURNING (xmax = 0) AS inserted""",
                    (job_id, g.uid, name, phone, msg))
        if cur.fetchone()["inserted"]:  # إشعار لصاحب الإعلان عند أول تقديم فقط
            cur.execute("INSERT INTO notifications (user_id, job_id, text) VALUES (%s,%s,%s)",
                        (j["o"], job_id, f"{name} قدّم على إعلانك: {j['title']}"[:200]))
    return jsonify(ok=True), 201


@app.get("/api/applications")
@auth("employer")
def received_applications():
    with db() as cur:
        cur.execute("""SELECT a.id, a.job_id AS "jobId", a.applicant_id::text AS "applicantId",
                              a.name, a.phone, a.msg, a.status, w.whatsapp,
                              EXISTS(SELECT 1 FROM ratings r WHERE r.job_id=a.job_id
                                     AND r.from_id=j.owner_id AND r.to_id=a.applicant_id) AS rated
                       FROM applications a JOIN jobs j ON j.id=a.job_id
                       LEFT JOIN workers w ON w.user_id=a.applicant_id
                       WHERE j.owner_id=%s ORDER BY a.created_at DESC""", (g.uid,))
        rows = cur.fetchall()
        if request.args.get("seen"):
            cur.execute("""UPDATE applications SET status='seen' WHERE status='sent' AND job_id IN
                           (SELECT id FROM jobs WHERE owner_id=%s)""", (g.uid,))
    return jsonify(rows)


@app.patch("/api/applications/<int:app_id>")
@auth("employer")
def set_app_status(app_id):
    st = (request.get_json(silent=True) or {}).get("status")
    if st not in APP_STATUS:
        raise ValueError("حالة غير صحيحة")
    with db() as cur:
        cur.execute("""UPDATE applications a SET status=%s FROM jobs j
                       WHERE a.id=%s AND j.id=a.job_id AND j.owner_id=%s
                       RETURNING a.applicant_id::text AS applicant_id, j.id AS job_id, j.title, j.city, j.pay""",
                    (st, app_id, g.uid))
        row = cur.fetchone()
        if not row:
            return jsonify(error="غير مسموح"), 404
        if st == "accepted":
            text = f"🎉 تم قبولك في: {row['title']} — {row['city']} — {row['pay']}"
            cur.execute("INSERT INTO notifications (user_id, job_id, text) VALUES (%s,%s,%s)",
                        (row["applicant_id"], row["job_id"], text[:200]))
    return jsonify(ok=True)


@app.get("/api/my-applications")
@auth("seeker")
def my_applications():
    with db() as cur:
        cur.execute("""SELECT a.id, a.job_id AS "jobId", a.status, j.title, j.trade, j.owner_name AS owner,
                              j.owner_id::text AS "ownerId",
                              CASE WHEN a.status='accepted' THEN j.phone END AS phone,
                              EXISTS(SELECT 1 FROM ratings r WHERE r.job_id=a.job_id
                                     AND r.from_id=a.applicant_id AND r.to_id=j.owner_id) AS rated
                       FROM applications a JOIN jobs j ON j.id=a.job_id
                       WHERE a.applicant_id=%s ORDER BY a.created_at DESC""", (g.uid,))
        return jsonify(cur.fetchall())


# ---------------- الإشعارات ----------------
@app.get("/api/notifications")
@auth()
def list_notifications():
    with db() as cur:
        cur.execute("""SELECT id, job_id AS "jobId", text, is_read AS read,
                              EXTRACT(EPOCH FROM created_at)::bigint AS at
                       FROM notifications WHERE user_id=%s ORDER BY created_at DESC LIMIT 20""", (g.uid,))
        items = cur.fetchall()
        cur.execute("SELECT COUNT(*) AS n FROM notifications WHERE user_id=%s AND NOT is_read", (g.uid,))
        unread = cur.fetchone()["n"]
    return jsonify(unread=unread, items=items)


@app.post("/api/notifications/read")
@auth()
def read_notifications():
    with db() as cur:
        cur.execute("UPDATE notifications SET is_read=TRUE WHERE user_id=%s AND NOT is_read", (g.uid,))
    return jsonify(ok=True)


# ---------------- العمال المتاحين ----------------
@app.get("/api/workers")
@auth("employer")
def list_workers():
    with db() as cur:
        cur.execute("""SELECT w.user_id::text AS id, w.name, w.trade, w.exp, w.city, w.phone, w.bio,
                              (SELECT ROUND(AVG(stars)::numeric,1)::float FROM ratings r WHERE r.to_id=w.user_id) AS rating,
                              (SELECT COUNT(*) FROM ratings r WHERE r.to_id=w.user_id) AS "ratingN",
                              EXISTS(SELECT 1 FROM photos p WHERE p.user_id=w.user_id) AS photo, w.whatsapp
                       FROM workers w WHERE w.available ORDER BY w.updated_at DESC LIMIT 200""")
        return jsonify(cur.fetchall())


@app.get("/api/profile")
@auth("seeker")
def get_profile():
    with db() as cur:
        cur.execute("SELECT name, trade, exp, city, phone, whatsapp, bio, available, EXISTS(SELECT 1 FROM photos p WHERE p.user_id=workers.user_id) AS photo FROM workers WHERE user_id=%s", (g.uid,))
        p = cur.fetchone() or {}
        if p.get("whatsapp", "").startswith("20") and len(p["whatsapp"]) == 12:
            p["whatsapp"] = "0" + p["whatsapp"][2:]  # للعرض في الفورم
        return jsonify(p)


@app.put("/api/profile")
@auth("seeker")
def put_profile():
    d = request.get_json(silent=True) or {}
    try:
        exp = max(0, min(60, int(d.get("exp") or 0)))
    except ValueError:
        raise ValueError("الخبرة لازم تكون رقم")
    vals = (g.uid, clean(d, "name", 40), clean(d, "trade", 30), exp, clean(d, "city", 40),
            valid_phone(clean(d, "phone", 15)), wa_number(clean(d, "whatsapp", 20)),
            clean(d, "bio", 300, False), bool(d.get("available")))
    with db() as cur:
        cur.execute("""INSERT INTO workers (user_id, name, trade, exp, city, phone, whatsapp, bio, available)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                       ON CONFLICT (user_id) DO UPDATE SET name=EXCLUDED.name, trade=EXCLUDED.trade,
                       exp=EXCLUDED.exp, city=EXCLUDED.city, phone=EXCLUDED.phone, whatsapp=EXCLUDED.whatsapp, bio=EXCLUDED.bio,
                       available=EXCLUDED.available, updated_at=now()""", vals)
    return jsonify(ok=True)


# ---------------- الصور ----------------
@app.post("/api/profile/photo")
@auth("seeker")
def upload_photo():
    f = request.files.get("photo")
    data = f.read(1024 * 1024 + 1) if f else b""
    if not data or len(data) > 1024 * 1024:
        raise ValueError("الصورة مطلوبة وأقل من 1 ميجا")
    if data[:3] == b"\xff\xd8\xff":
        mime = "image/jpeg"
    elif data[:8] == b"\x89PNG\r\n\x1a\n":
        mime = "image/png"
    elif data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        mime = "image/webp"
    else:
        raise ValueError("نوع الصورة غير مدعوم")
    with db() as cur:
        cur.execute("""INSERT INTO photos (user_id, mime, data) VALUES (%s,%s,%s)
                       ON CONFLICT (user_id) DO UPDATE SET mime=EXCLUDED.mime, data=EXCLUDED.data, updated_at=now()""",
                    (g.uid, mime, data))
    return jsonify(ok=True), 201


@app.get("/api/photo/<uuid:user_id>")
@auth()
def get_photo(user_id):
    uid = str(user_id)
    if not (g.role == "employer" or g.uid == uid):
        return jsonify(error="غير مسموح"), 403
    with db() as cur:
        cur.execute("SELECT mime, data FROM photos WHERE user_id=%s", (uid,))
        p = cur.fetchone()
    if not p:
        return "", 404
    return Response(bytes(p["data"]), mimetype=p["mime"],
                    headers={"Cache-Control": "private, max-age=300", "X-Content-Type-Options": "nosniff"})


# ---------------- التقييم والبلاغات ----------------
@app.post("/api/ratings")
@auth()
def rate():
    if not user_throttle("rate:" + g.uid, 20, 60):
        return jsonify(error="طلبات كتير بسرعة، استنى شوية"), 429
    d = request.get_json(silent=True) or {}
    try:
        job_id, stars = int(d.get("jobId")), int(d.get("stars"))
    except (TypeError, ValueError):
        raise ValueError("بيانات التقييم غير صحيحة")
    to_id = str(d.get("toId", ""))
    if not 1 <= stars <= 5 or to_id == g.uid:
        raise ValueError("تقييم غير صحيح")
    comment = clean(d, "comment", 200, False)
    with db() as cur:
        # التقييم مسموح فقط بين طرفين بينهم طلب مقبول على نفس الإعلان
        cur.execute("""SELECT 1 FROM applications a JOIN jobs j ON j.id=a.job_id
                       WHERE a.job_id=%s AND a.status='accepted' AND
                       ((j.owner_id=%s AND a.applicant_id=%s) OR (a.applicant_id=%s AND j.owner_id=%s))""",
                    (job_id, g.uid, to_id, g.uid, to_id))
        if not cur.fetchone():
            return jsonify(error="التقييم متاح بعد قبول الطلب فقط"), 403
        cur.execute("""INSERT INTO ratings (job_id, from_id, to_id, stars, comment) VALUES (%s,%s,%s,%s,%s)
                       ON CONFLICT (job_id, from_id, to_id) DO UPDATE SET stars=EXCLUDED.stars, comment=EXCLUDED.comment""",
                    (job_id, g.uid, to_id, stars, comment))
    return jsonify(ok=True), 201


@app.post("/api/reports")
@auth()
def report():
    if not user_throttle("report:" + g.uid, 10, 300):
        return jsonify(error="بلاغات كتير بسرعة، استنى شوية"), 429
    d = request.get_json(silent=True) or {}
    t = d.get("type")
    if t not in ("job", "worker"):
        raise ValueError("نوع البلاغ غير صحيح")
    target_id = clean(d, "id", 40)
    reason = clean(d, "reason", 200)
    with db() as cur:
        cur.execute("INSERT INTO reports (reporter_id, target_type, target_id, reason) VALUES (%s,%s,%s,%s)",
                    (g.uid, t, target_id, reason))
        cur.execute("SELECT id FROM users WHERE is_admin")
        admins = cur.fetchall()
        label = "إعلان" if t == "job" else "عامل"
        text = f"🚩 بلاغ جديد على {label} #{target_id}: {reason}"[:200]
        for a in admins:
            cur.execute("INSERT INTO notifications (user_id, text) VALUES (%s,%s)", (a["id"], text))
    return jsonify(ok=True), 201


# ---------------- الإدارة ----------------
@app.get("/api/admin/jobs")
@require_admin
def admin_jobs():
    with db() as cur:
        cur.execute("""SELECT id, owner_name AS owner, trade, title, city, status, created_at
                       FROM jobs ORDER BY created_at DESC LIMIT 500""")
        return jsonify(cur.fetchall())


@app.delete("/api/admin/jobs/<int:job_id>")
@require_admin
def admin_delete_job(job_id):
    with db() as cur:
        cur.execute("DELETE FROM jobs WHERE id=%s", (job_id,))
    return jsonify(ok=True)


@app.get("/api/admin/workers")
@require_admin
def admin_workers():
    with db() as cur:
        cur.execute("""SELECT user_id::text AS id, name, trade, city, phone, updated_at
                       FROM workers ORDER BY updated_at DESC LIMIT 500""")
        return jsonify(cur.fetchall())


@app.delete("/api/admin/workers/<uuid:user_id>")
@require_admin
def admin_delete_worker(user_id):
    with db() as cur:
        cur.execute("DELETE FROM workers WHERE user_id=%s", (str(user_id),))
        cur.execute("DELETE FROM photos WHERE user_id=%s", (str(user_id),))
    return jsonify(ok=True)


@app.get("/api/admin/reports")
@require_admin
def admin_reports():
    with db() as cur:
        cur.execute("""SELECT r.id, r.target_type AS type, r.target_id AS target, r.reason,
                              r.created_at, u.username AS reporter
                       FROM reports r JOIN users u ON u.id=r.reporter_id
                       ORDER BY r.created_at DESC LIMIT 300""")
        return jsonify(cur.fetchall())


@app.delete("/api/admin/reports/<int:report_id>")
@require_admin
def admin_dismiss_report(report_id):
    with db() as cur:
        cur.execute("DELETE FROM reports WHERE id=%s", (report_id,))
    return jsonify(ok=True)


if __name__ == "__main__":
    app.run(debug=False, port=5000)
