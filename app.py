import os, re, time, uuid, hmac, hashlib, secrets
from contextlib import contextmanager
from decimal import Decimal
from functools import wraps

import pymysql
import pymysql.cursors
import pymysql.err
import werkzeug.exceptions
from werkzeug.security import generate_password_hash, check_password_hash

_ENV = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
try:
    from dotenv import load_dotenv
    load_dotenv(_ENV, override=True, encoding="utf-8-sig")  # يقرأ .env بجوار app.py
except ImportError:
    print("⚠️ مكتبة python-dotenv غير مثبتة: pip install -r requirements.txt")

from flask import Flask, request, jsonify, g, send_from_directory, Response
from flask.json.provider import DefaultJSONProvider


class CustomJSONProvider(DefaultJSONProvider):
    """MySQL بيرجع متوسط التقييم كـ Decimal، وده مش قابل للتحويل لـ JSON افتراضيًا."""

    @staticmethod
    def default(o):
        if isinstance(o, Decimal):
            return float(o)
        return DefaultJSONProvider.default(o)


app = Flask(__name__, static_folder="static", static_url_path="/static")
app.json = CustomJSONProvider(app)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # حد أقصى لحجم الطلب

# ---------------- إعدادات الداتا بيز (MySQL على PythonAnywhere) ----------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MYSQL = dict(
    host=os.getenv("MYSQL_HOST", "localhost"),
    user=os.getenv("MYSQL_USER", "root"),
    password=os.getenv("MYSQL_PASSWORD", "2082006"),
    database=os.getenv("MYSQL_DB", "shoghl"),
    port=int(os.getenv("MYSQL_PORT", "3306")),
)


def get_conn():
    return pymysql.connect(charset="utf8mb4", cursorclass=pymysql.cursors.DictCursor,
                            autocommit=False, **MYSQL)


def init_db():
    """ينشئ الجداول من schema_mysql.sql (آمن لو اتشغل أكتر من مرة)."""
    with open(os.path.join(BASE_DIR, "schema_mysql.sql"), encoding="utf-8") as f:
        schema = f.read()
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            for stmt in schema.split(";"):
                stmt = stmt.strip()
                if stmt and not stmt.startswith("--"):
                    cur.execute(stmt)
        conn.commit()
    finally:
        conn.close()


try:
    init_db()
    print("✅ تم الاتصال بالداتا بيز وتجهيز الجداول")
except pymysql.err.OperationalError as e:
    raise SystemExit(
        "❌ تعذر الاتصال بـ MySQL. راجع إعدادات ملف .env "
        "(MYSQL_HOST / MYSQL_USER / MYSQL_PASSWORD / MYSQL_DB).\n" + str(e)
    )
# ----------------------------------------------------


@contextmanager
def db():
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            yield cur
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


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
                cur.execute("""SELECT u.id AS id, u.role, u.username FROM sessions s
                               JOIN users u ON u.id=s.user_id
                               WHERE s.token_hash=%s AND s.expires_at > NOW()""", (hash_token(h[7:]),))
                u = cur.fetchone()
            if not u:
                return jsonify(error="سجّل دخولك الأول"), 401
            if role and u["role"] != role:
                return jsonify(error="الإجراء ده مش متاح لنوع حسابك"), 403
            g.uid, g.role, g.username = u["id"], u["role"], u["username"]
            return f(*args, **kw)
        return w
    return deco


def clean(data, field, maxlen, required=True):
    v = str(data.get(field, "")).strip()
    if required and not v:
        raise ValueError(f"الحقل ({field}) مطلوب")
    if len(v) > maxlen:
        raise ValueError(f"الحقل ({field}) أطول من المسموح")
    return v


def valid_phone(p):
    if not re.fullmatch(r"\+?[0-9]{8,15}", p):
        raise ValueError("رقم الموبايل غير صحيح")
    return p


def wa_number(p):
    """يحوّل رقم الواتساب لصيغة دولية بدون + (مثال: 201012345678)."""
    p = re.sub(r"[\s\-()+]", "", str(p))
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
    cur.execute("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (%s,%s, NOW() + INTERVAL 30 DAY)",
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
    if not 8 <= len(pw) <= 128:
        raise ValueError("الباسورد لازم يكون من 8 لـ 128 حرف")
    if not re.search(r"[A-Za-z\u0600-\u06FF]", pw) or not re.search(r"\d", pw):
        raise ValueError("الباسورد لازم فيه حروف وأرقام")
    low = pw.lower()
    if low in COMMON_PW or is_sequential_or_repeated(pw):
        raise ValueError("الباسورد ده سهل التخمين، اختار واحد أقوى")
    if len(username) >= 4 and username.lower().replace(" ", "") in low.replace(" ", ""):
        raise ValueError("الباسورد مينفعش يحتوي على اسمك")


_hits = {}
_user_hits = {}
TRUST_PROXY = os.getenv("TRUST_PROXY", "0") == "1"  # فعّلها بس لو السيرفر فعلًا وراء Proxy موثوق بيضبط الهيدر ده بنفسه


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
    with db() as cur:
        # الأسماء ممكن تتكرر، بس مينفعش نفس الاسم + نفس الباسورد (علشان الدخول ميتلخبطش)
        cur.execute("SELECT pw_hash FROM users WHERE LOWER(username)=LOWER(%s) LIMIT 20", (username,))
        if any(r["pw_hash"] and check_password_hash(r["pw_hash"], password) for r in cur.fetchall()):
            return jsonify(error="الباسورد ده مش متاح مع الاسم ده، اختار باسورد تاني"), 409
        uid = str(uuid.uuid4())
        cur.execute("INSERT INTO users (id, username, pw_hash) VALUES (%s,%s,%s)",
                    (uid, username, generate_password_hash(password, method="scrypt")))
        token = new_session(cur, uid)
    return jsonify(token=token), 201


@app.post("/api/auth/login")
def auth_login():
    if not throttle():
        return jsonify(error="طلبات كتير، استنى شوية وجرّب تاني"), 429
    d = request.get_json(silent=True) or {}
    username = " ".join(str(d.get("username", "")).split())
    password = str(d.get("password", ""))
    with db() as cur:
        cur.execute("""SELECT id, pw_hash, (locked_until IS NOT NULL AND locked_until > NOW()) AS locked
                       FROM users WHERE LOWER(username)=LOWER(%s)
                       ORDER BY created_at LIMIT 20 FOR UPDATE""", (username,))
        rows = cur.fetchall()
        if any(r["locked"] for r in rows):
            return jsonify(error="محاولات كتير غلط، جرّب بعد 5 دقايق"), 429
        match = next((r for r in rows if r["pw_hash"] and check_password_hash(r["pw_hash"], password)), None)
        if not match:
            if rows:
                ids = [r["id"] for r in rows]
                placeholders = ",".join(["%s"] * len(ids))
                cur.execute(f"""UPDATE users SET
                               locked_until = CASE WHEN fails+1>=5 THEN NOW() + INTERVAL 5 MINUTE ELSE locked_until END,
                               fails = CASE WHEN fails+1>=5 THEN 0 ELSE fails+1 END
                               WHERE id IN ({placeholders})""", ids)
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
        has = bool(cur.fetchone()["p"])
    return jsonify(id=g.uid, name=g.username, role=g.role, hasProfile=has)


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
    with db() as cur:
        cur.execute("""
            SELECT j.id, j.owner_id AS ownerId, j.owner_name AS owner, j.trade, j.title,
                   j.city, j.pay, j.hours, j.phone, j.cond, j.job_type AS type,
                   j.no_exp AS noExp, j.meals, j.housing, j.insurance, j.status, j.views, j.whatsapp,
                   (SELECT ROUND(AVG(stars),1) FROM ratings r WHERE r.to_id=j.owner_id) AS rating,
                   (SELECT COUNT(*) FROM ratings r WHERE r.to_id=j.owner_id) AS ratingN
            FROM jobs j WHERE j.status='open' OR j.owner_id=%s
            ORDER BY j.created_at DESC LIMIT 300""", (g.uid,))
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
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""", vals)
        return jsonify(id=cur.lastrowid), 201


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
            cur.execute("SELECT 1 FROM jobs WHERE id=%s AND owner_id=%s", (job_id, g.uid))
            if not cur.fetchone():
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
        cur.execute("SELECT owner_id AS o, status, title FROM jobs WHERE id=%s", (job_id,))
        j = cur.fetchone()
        if not j or j["status"] != "open":
            return jsonify(error="الإعلان مش متاح"), 404
        if j["o"] == g.uid:
            return jsonify(error="مينفعش تتقدم على إعلانك"), 400
        cur.execute("SELECT 1 FROM applications WHERE job_id=%s AND applicant_id=%s", (job_id, g.uid))
        is_new = cur.fetchone() is None
        cur.execute("""INSERT INTO applications (job_id, applicant_id, name, phone, msg)
                       VALUES (%s,%s,%s,%s,%s)
                       ON DUPLICATE KEY UPDATE name=VALUES(name), phone=VALUES(phone), msg=VALUES(msg)""",
                    (job_id, g.uid, name, phone, msg))
        if is_new:  # إشعار لصاحب الإعلان عند أول تقديم فقط
            cur.execute("INSERT INTO notifications (user_id, job_id, text) VALUES (%s,%s,%s)",
                        (j["o"], job_id, f"{name} قدّم على إعلانك: {j['title']}"[:200]))
    return jsonify(ok=True), 201


@app.get("/api/applications")
@auth("employer")
def received_applications():
    with db() as cur:
        cur.execute("""SELECT a.id, a.job_id AS jobId, a.applicant_id AS applicantId,
                              a.name, a.phone, a.msg, a.status,
                              EXISTS(SELECT 1 FROM ratings r WHERE r.job_id=a.job_id
                                     AND r.from_id=j.owner_id AND r.to_id=a.applicant_id) AS rated
                       FROM applications a JOIN jobs j ON j.id=a.job_id
                       WHERE j.owner_id=%s ORDER BY a.created_at DESC""", (g.uid,))
        rows = cur.fetchall()
        if request.args.get("seen"):
            cur.execute("""UPDATE applications a JOIN jobs j ON j.id=a.job_id
                           SET a.status='seen' WHERE a.status='sent' AND j.owner_id=%s""", (g.uid,))
    return jsonify(rows)


@app.patch("/api/applications/<int:app_id>")
@auth("employer")
def set_app_status(app_id):
    st = (request.get_json(silent=True) or {}).get("status")
    if st not in APP_STATUS:
        raise ValueError("حالة غير صحيحة")
    with db() as cur:
        cur.execute("""UPDATE applications a JOIN jobs j ON j.id=a.job_id
                       SET a.status=%s WHERE a.id=%s AND j.owner_id=%s""", (st, app_id, g.uid))
        if cur.rowcount == 0:
            cur.execute("""SELECT 1 FROM applications a JOIN jobs j ON j.id=a.job_id
                           WHERE a.id=%s AND j.owner_id=%s""", (app_id, g.uid))
            if not cur.fetchone():
                return jsonify(error="غير مسموح"), 404
    return jsonify(ok=True)


@app.get("/api/my-applications")
@auth("seeker")
def my_applications():
    with db() as cur:
        cur.execute("""SELECT a.id, a.job_id AS jobId, a.status, j.title, j.trade, j.owner_name AS owner,
                              j.owner_id AS ownerId,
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
        cur.execute("""SELECT id, job_id AS jobId, text, is_read AS `read`,
                              UNIX_TIMESTAMP(created_at) AS at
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
        cur.execute("""SELECT w.user_id AS id, w.name, w.trade, w.exp, w.city, w.phone, w.bio, w.whatsapp,
                              (SELECT ROUND(AVG(stars),1) FROM ratings r WHERE r.to_id=w.user_id) AS rating,
                              (SELECT COUNT(*) FROM ratings r WHERE r.to_id=w.user_id) AS ratingN,
                              EXISTS(SELECT 1 FROM photos p WHERE p.user_id=w.user_id) AS photo
                       FROM workers w WHERE w.available ORDER BY w.updated_at DESC LIMIT 200""")
        return jsonify(cur.fetchall())


@app.get("/api/profile")
@auth("seeker")
def get_profile():
    with db() as cur:
        cur.execute("""SELECT w.name, w.trade, w.exp, w.city, w.phone, w.whatsapp, w.bio, w.available,
                              EXISTS(SELECT 1 FROM photos p WHERE p.user_id=w.user_id) AS photo
                       FROM workers w WHERE w.user_id=%s""", (g.uid,))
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
                       ON DUPLICATE KEY UPDATE name=VALUES(name), trade=VALUES(trade),
                       exp=VALUES(exp), city=VALUES(city), phone=VALUES(phone), whatsapp=VALUES(whatsapp),
                       bio=VALUES(bio), available=VALUES(available)""", vals)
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
                       ON DUPLICATE KEY UPDATE mime=VALUES(mime), data=VALUES(data)""",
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
                       ON DUPLICATE KEY UPDATE stars=VALUES(stars), comment=VALUES(comment)""",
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
    with db() as cur:
        cur.execute("INSERT INTO reports (reporter_id, target_type, target_id, reason) VALUES (%s,%s,%s,%s)",
                    (g.uid, t, clean(d, "id", 40), clean(d, "reason", 200)))
    return jsonify(ok=True), 201


if __name__ == "__main__":
    app.run(debug=False, port=5000)
