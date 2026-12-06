from __future__ import annotations
import os, re, sqlite3, secrets, uuid, unicodedata
from pathlib import Path
from datetime import datetime, timedelta
from functools import wraps
from contextlib import contextmanager
from io import BytesIO
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort, send_file, Response
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from PIL import Image
from cryptography.fernet import Fernet, InvalidToken
from xml.sax.saxutils import escape as xml_escape

BASE = Path(__file__).resolve().parent
ENV_FILE = BASE / '.env'
if not ENV_FILE.is_file():
    raise SystemExit('خطای راه‌اندازی: فایل تنظیمات خصوصی .env پیدا نشد. فایل خصوصی را طبق راهنمای نصب در کنار app.py قرار دهید.')
load_dotenv(ENV_FILE, override=True)

APP_SECRET_KEY = os.getenv('APP_SECRET_KEY', '').strip()
_raw_db_path = Path(os.getenv('DATABASE_PATH', 'instance/aghatahkhti_migrated.sqlite3'))
DB = (_raw_db_path if _raw_db_path.is_absolute() else BASE / _raw_db_path).resolve()
SOURCE_DB = (BASE / 'instance' / 'aghatahkhti.sqlite3').resolve()
PRIVATE = BASE / 'private_uploads'
KEYFILE = BASE / 'instance' / 'national_id.key'

ADMIN_USERNAME=os.getenv('ADMIN_USERNAME','Admin').strip() or 'Admin'
ADMIN_PHONE=re.sub(r'\D','',os.getenv('ADMIN_PHONE','').strip())
ADMIN_PASSWORD_HASH=os.getenv('ADMIN_PASSWORD_HASH','')
ADMIN_SECOND_CODE_HASH=os.getenv('ADMIN_SECOND_CODE_HASH','')
CLUB_PHONE=os.getenv('CLUB_PHONE','').strip()
CLUB_ADDRESS=(os.getenv('CLUB_ADDRESS') or 'استان البرز، شهر جدید مهستان، فاز یک، باشگاه ارکیده').strip()
CLUB_HOURS=os.getenv('CLUB_HOURS','').strip()
SITE_URL=(os.getenv('SITE_URL') or '').strip().rstrip('/')
PUBLIC_CONTACT_PHONE=os.getenv('PUBLIC_CONTACT_PHONE','').strip()
PUBLIC_CONTACT_NAME=os.getenv('PUBLIC_CONTACT_NAME','').strip()
COACH_NAME='افروزی'
DESIGNER_NAME='امیرحسین امیری'
DESIGNER_PHONE=os.getenv('DESIGNER_PHONE','').strip()
INSURANCE_URL=(os.getenv('INSURANCE_URL') or 'https://athlete.ifsm.ir/login').strip()

def validate_runtime_configuration():
    errors = []
    if len(APP_SECRET_KEY) < 32 or 'replace-with-' in APP_SECRET_KEY.lower():
        errors.append('APP_SECRET_KEY تنظیم نشده یا ضعیف است.')
    if not ADMIN_PHONE:
        errors.append('شناسه ورود مدیر (ADMIN_PHONE) تنظیم نشده است.')
    if not ADMIN_PASSWORD_HASH:
        errors.append('هش رمز عبور مدیر (ADMIN_PASSWORD_HASH) تنظیم نشده است.')
    else:
        try:
            check_password_hash(ADMIN_PASSWORD_HASH, '__startup_validation_probe__')
        except Exception:
            errors.append('قالب هش رمز عبور مدیر معتبر نیست.')
    if not DB.is_file():
        errors.append(f'دیتابیس مهاجرت‌یافته پیدا نشد: {DB}')
    if DB == SOURCE_DB:
        errors.append('مسیر دیتابیس به فایل اصلی اشاره می‌کند؛ اجرای مستقیم روی دیتابیس اصلی ممنوع است.')
    if not PRIVATE.is_dir():
        errors.append(f'پوشه فایل‌های خصوصی پیدا نشد: {PRIVATE}')
    if not KEYFILE.is_file():
        errors.append(f'کلید رمزنگاری اصلی پیدا نشد: {KEYFILE}')
    else:
        try:
            Fernet(KEYFILE.read_bytes())
        except Exception:
            errors.append('کلید رمزنگاری موجود معتبر نیست؛ کلید جدید به‌صورت خودکار ساخته نمی‌شود.')
    if DB.is_file() and DB != SOURCE_DB:
        try:
            check = sqlite3.connect(DB.as_uri() + '?mode=rw', uri=True, timeout=5)
            tables = {r[0] for r in check.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            required_tables = {'users','news','messages','settings','login_attempts','about_blocks','receipts','news_categories','admin_audit_logs'}
            missing = required_tables - tables
            if missing:
                errors.append('ساختار دیتابیس مهاجرت‌یافته ناقص است؛ جداول مفقود: ' + ', '.join(sorted(missing)))
            else:
                news_cols = {r[1] for r in check.execute('PRAGMA table_info(news)')}
                about_cols = {r[1] for r in check.execute('PRAGMA table_info(about_blocks)')}
                user_cols = {r[1] for r in check.execute('PRAGMA table_info(users)')}
                if 'is_deleted' not in user_cols:
                    errors.append('ساختار جدول کاربران برای مدیریت امن حساب‌ها کامل نیست.')
                required_news = {'visibility','status','category_id','author_name','author_type','summary','is_featured','seo_title','seo_description','image_alt','updated_at','published_at'}
                if required_news - news_cols:
                    errors.append('ساختار جدول اخبار کامل نیست؛ Migration اجرا نشده است.')
                if 'is_active' not in about_cols:
                    errors.append('ساختار بلوک‌های درباره ما کامل نیست؛ Migration اجرا نشده است.')
                integrity = check.execute('PRAGMA quick_check').fetchone()[0]
                if integrity != 'ok':
                    errors.append('بررسی سلامت دیتابیس ناموفق است: ' + str(integrity))
            check.close()
        except Exception as exc:
            errors.append('اتصال یا اعتبارسنجی دیتابیس ناموفق است: ' + str(exc))
    if errors:
        print('\n'.join(['خطای پیکربندی آکادمی کشتی آقا تختی:'] + ['- ' + e for e in errors]))
        raise SystemExit(2)

validate_runtime_configuration()

app = Flask(__name__)
app.secret_key = APP_SECRET_KEY
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax', SESSION_COOKIE_SECURE=os.getenv('COOKIE_SECURE','0') == '1', MAX_CONTENT_LENGTH=5*1024*1024)
FERNET = Fernet(KEYFILE.read_bytes())

CONSULT_TOPICS={
    'nutrition': {
        'label':'مشاوره غذایی',
        'canonical':'مشاوره غذایی',
        'aliases':['مشاوره غذایی','غذایی و سبک کشتی','غذایی','تغذیه'],
        'intro':'''سلام! برای شروع مشاوره غذایی لطفاً به پنج پرسش زیر پاسخ دهید. می‌توانید پاسخ‌ها را در یک یا چند پیام ارسال کنید.

۱. چه رشته ورزشی یا فعالیتی انجام می‌دهی و در هفته چند جلسه تمرین داری؟
۲. مهم‌ترین هدفت از تغذیه چیست؟ تأمین انرژی، ریکاوری، عملکرد ورزشی یا تغذیه منظم‌تر؟
۳. معمولاً در طول روز چه وعده‌هایی مصرف می‌کنی؟
۴. معمولاً چه زمانی نسبت به تمرین غذا می‌خوری؟
۵. آیا محدودیت غذایی، حساسیت غذایی یا ترجیح غذایی خاصی داری؟ پاسخ اختیاری است.

این گفت‌وگو جایگزین تشخیص یا درمان پزشکی نیست.'''

    },
    'bodybuilding': {
        'label':'مشاوره بدنسازی',
        'canonical':'مشاوره بدنسازی',
        'aliases':['مشاوره بدنسازی','بدنسازی','تمرین قدرتی'],
        'intro':'''سلام! برای شروع مشاوره بدنسازی لطفاً به پنج پرسش زیر پاسخ دهید. می‌توانید پاسخ‌ها را در یک یا چند پیام ارسال کنید.

۱. چه رشته ورزشی انجام می‌دهی و سطح تمرینت چیست؟
۲. در هفته چند جلسه تمرین بدنسازی یا قدرتی داری؟
۳. هدف اصلی تمرینت چیست؟ قدرت، انفجار، استقامت، چابکی یا آمادگی عمومی؟
۴. به چه تجهیزات ورزشی دسترسی داری؟
۵. آیا محدودیت تمرینی یا توصیه خاصی از مربی یا پزشک داری که باید در برنامه رعایت شود؟ پاسخ اختیاری است.

این گفت‌وگو جایگزین ارزیابی پزشکی یا تشخیص آسیب نیست.'''

    }
}

@contextmanager
def db():
    # mode=rw prevents SQLite from silently creating an empty database.
    c=sqlite3.connect(DB.as_uri() + '?mode=rw', uri=True, timeout=15)
    c.row_factory=sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    try:
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()

def slugify_fa(value):
    value=(value or '').strip().lower()
    value=re.sub(r'[^\w\u0600-\u06FF]+','-',value,flags=re.UNICODE)
    return value.strip('-') or 'khabar'

def topic_aliases(topic_key):
    return CONSULT_TOPICS[topic_key]['aliases']

def topic_messages(c, user_id, topic_key):
    aliases=topic_aliases(topic_key)
    marks=','.join('?' for _ in aliases)
    rows=c.execute(
        f'SELECT * FROM messages WHERE user_id=? AND topic IN ({marks}) ORDER BY id',
        [user_id,*aliases]
    ).fetchall()
    return [dict(row) for row in rows]

def ensure_consult_intro(c, user_id, topic_key):
    aliases=topic_aliases(topic_key)
    marks=','.join('?' for _ in aliases)
    found=c.execute(
        f'SELECT 1 FROM messages WHERE user_id=? AND topic IN ({marks}) LIMIT 1',
        [user_id,*aliases]
    ).fetchone()
    if not found:
        c.execute(
            'INSERT INTO messages(user_id,topic,body,from_admin,created_at,sender_type) VALUES(?,?,?,?,?,?)',
            (user_id,CONSULT_TOPICS[topic_key]['canonical'],CONSULT_TOPICS[topic_key]['intro'],1,datetime.utcnow().isoformat(timespec='seconds'),'guide')
        )

def init_db():
    # Kept for compatibility with the existing launcher; never creates or migrates data.
    validate_runtime_configuration()

def settings():
    with db() as c: values={r['k']:r['v'] for r in c.execute('SELECT * FROM settings')}
    values.setdefault('phone', PUBLIC_CONTACT_PHONE)
    values.setdefault('address', CLUB_ADDRESS)
    values.setdefault('insurance_url', INSURANCE_URL)
    if not values.get('phone'): values['phone']=PUBLIC_CONTACT_PHONE
    if not values.get('address'): values['address']=CLUB_ADDRESS
    if not values.get('insurance_url'): values['insurance_url']=INSURANCE_URL
    return values

def csrf():
    if 'csrf' not in session: session['csrf']=secrets.token_urlsafe(32)
    return session['csrf']
@app.context_processor
def inject():
    site=settings()
    base=SITE_URL or request.url_root.rstrip('/')
    cities=['کرج','فردیس','کمال‌شهر','نظرآباد','محمدشهر','ماهدشت','مشکین‌دشت','هشتگرد','چهارباغ','شهر جدید مهستان','اشتهارد','گرمدره','گلسار','کوهسار','تنکمان','طالقان','آسارا']
    schema={
        '@context':'https://schema.org',
        '@type':'SportsActivityLocation',
        'name':'آکادمی کشتی آقا تختی',
        'description':'آکادمی آموزش و تمرین کشتی در شهر جدید مهستان، فاز یک، باشگاه ارکیده، استان البرز.',
        'url':base,
        'image':base+url_for('static',filename='takhti-victory-background.webp'),
        'telephone':site.get('phone') or PUBLIC_CONTACT_PHONE,
        'address':{'@type':'PostalAddress','streetAddress':'فاز یک، باشگاه ارکیده','addressLocality':'شهر جدید مهستان','addressRegion':'البرز','addressCountry':'IR'},
        'areaServed':[{'@type':'AdministrativeArea','name':'استان البرز'}]+[{'@type':'City','name':city} for city in cities]
    }
    canonical_url=(SITE_URL+request.path) if SITE_URL else ('' if request.host.split(':')[0] in {'localhost','127.0.0.1'} else request.url_root.rstrip('/')+request.path)
    return {
        'csrf_token':csrf(),'current_user':get_user(),'is_student':is_student(),'is_admin':is_admin_session(),
        'admin_impersonating':session.get('admin') is True and bool(session.get('acting_as_uid')),
        'site_settings':site,'local_business_schema':schema,'canonical_url':canonical_url,
        'public_contact_phone':site.get('phone') or PUBLIC_CONTACT_PHONE,'public_contact_name':PUBLIC_CONTACT_NAME,
        'coach_name':COACH_NAME,'designer_name':DESIGNER_NAME,'designer_phone':DESIGNER_PHONE,
        'current_year':datetime.now().year
    }
@app.before_request
def before():
    csrf()
    u=get_user()
    # Viewing a member account as an administrator must not mutate the member's profile/activity fields.
    if u and not (session.get('admin') is True and session.get('acting_as_uid')):
        with db() as c: c.execute('UPDATE users SET last_seen=? WHERE id=?',(datetime.utcnow().isoformat(timespec='seconds'),u['id']))
@app.before_request
def csrf_check():
    if request.method=='POST':
        token=request.form.get('csrf_token','')
        if not token or not secrets.compare_digest(token,session.get('csrf','')): abort(400,'درخواست نامعتبر است؛ صفحه را تازه کنید.')

@app.before_request
def impersonation_read_only():
    if (session.get('admin') is True and session.get('acting_as_uid')
            and request.method=='POST' and request.endpoint!='admin_return_to_admin'):
        abort(403,'حالت مشاهده حساب کاربر فقط برای بررسی است و امکان ثبت تغییرات ندارد.')

def is_admin_session():
    """True only while the administrator is in the management interface, not impersonating a member."""
    return session.get('admin') is True and not session.get('acting_as_uid')

def get_user():
    uid = session.get('acting_as_uid') if session.get('admin') is True and session.get('acting_as_uid') else session.get('uid')
    if not uid:return None
    with db() as c: r=c.execute('SELECT * FROM users WHERE id=? AND COALESCE(is_deleted,0)=0',(uid,)).fetchone()
    return dict(r) if r else None

def is_student():
    """Tuition-based student status, used for student-only news."""
    if is_admin_session(): return True
    u=get_user()
    return bool(u and (u['role']=='admin' or (u['role']=='student' and (not u['tuition_until'] or u['tuition_until']>=datetime.now().date().isoformat()))))

def has_weekly_access():
    """Weekly schedule access is independent from tuition receipt/review."""
    u=get_user()
    return bool(u and (u.get('weekly_access') or u.get('role')=='admin'))

def login_required(f):
    @wraps(f)
    def w(*a,**kw):
        if not get_user(): flash('برای استفاده از این بخش وارد حساب شوید.','warning'); return redirect(url_for('home',auth='1'))
        return f(*a,**kw)
    return w

def weekly_access_required(f):
    @wraps(f)
    def w(*a,**kw):
        if not get_user():
            flash('برای مشاهده برنامه هفتگی ابتدا وارد حساب شوید.','warning')
            return redirect(url_for('login'))
        if not has_weekly_access():
            flash('دسترسی برنامه هفتگی هنوز توسط مدیریت برای حساب شما فعال نشده است.','warning')
            return redirect(url_for('home'))
        return f(*a,**kw)
    return w

def admin_required(f):
    @wraps(f)
    def w(*a,**kw):
        if not is_admin_session(): abort(403)
        return f(*a,**kw)
    return w

def image_save(file, prefix='img'):
    if not file or not file.filename:return None
    ext=Path(secure_filename(file.filename)).suffix.lower()
    if ext not in {'.jpg','.jpeg','.png','.webp'}: raise ValueError('فقط تصویر JPG، PNG یا WEBP پذیرفته می‌شود.')
    try:
        im=Image.open(file.stream); im=im.convert('RGB'); im.thumbnail((1600,1600))
        name=f'{prefix}_{uuid.uuid4().hex}.jpg'; im.save(PRIVATE/name,'JPEG',quality=78,optimize=True)
        return name
    except Exception: raise ValueError('فایل تصویر معتبر نیست.')

def news_image_save(file):
    # News images are stored privately; their visibility follows the news item's audience.
    return image_save(file, 'news')

def admin_configured(): return bool(ADMIN_PHONE and ADMIN_PASSWORD_HASH)

@app.get('/')
def home():
    return render_template('home.html',show_auth=request.args.get('auth')=='1')

@app.post('/guest')
def guest():
    if session.get('admin') is True and session.get('acting_as_uid'):
        target_uid=session.get('acting_as_uid')
        with db() as c:
            audit_admin_action(c,'admin_impersonation_ended',target_uid,'guest_route_returned_to_administrator')
        session.pop('acting_as_uid',None)
        session.pop('admin_impersonation_started_at',None)
        return redirect(url_for('admin'))
    session.clear(); session['guest']=True; session['csrf']=secrets.token_urlsafe(32)
    return redirect(url_for('home'))

def password_policy_errors(password):
    """Return the three Persian password-policy failures shared by registration and admin reset."""
    errors=[]
    if not re.search(r'[A-Za-z]', password):
        errors.append('استفاده از حروف انگلیسی (A-Z) الزامی است.')
    if not re.search(r'[!@#$%&*]', password):
        errors.append('استفاده از حداقل یک کاراکتر ویژه (!@#$%&*) الزامی است.')
    if len(password) < 8:
        errors.append('رمز عبور باید حداقل ۸ نویسه داشته باشد.')
    return errors


def audit_admin_action(connection, action, target_user_id=None, details=''):
    """Store a non-sensitive audit record for administrator account operations."""
    connection.execute(
        'INSERT INTO admin_audit_logs(actor,action,target_user_id,ip,details,created_at) VALUES(?,?,?,?,?,?)',
        (ADMIN_USERNAME, action, target_user_id, request.remote_addr or 'local', details,
         datetime.utcnow().isoformat(timespec='seconds'))
    )


@app.route('/register',methods=['GET','POST'])
def register():
    if request.method=='POST':
        fn=request.form.get('first_name','').strip()
        ln=request.form.get('last_name','').strip()
        phone=re.sub(r'\D','',request.form.get('phone',''))
        pw=request.form.get('password','')
        consent=bool(request.form.get('consent'))
        if not fn:
            flash('لطفاً نام خود را وارد کنید.','danger')
        elif not ln:
            flash('لطفاً نام خانوادگی خود را وارد کنید.','danger')
        elif len(phone)<10:
            flash('شماره موبایل معتبر نیست؛ شماره را با دقت وارد کنید.','danger')
        elif ADMIN_PHONE and phone==ADMIN_PHONE:
            flash('این شماره موبایل قبلاً ثبت شده است.','danger')
        elif password_policy_errors(pw):
            flash('رمز عبور معتبر نیست؛ ' + '؛ '.join(password_policy_errors(pw)), 'danger')
        elif not consent:
            flash('برای ثبت‌نام، تأیید قوانین و رضایت الزامی است.','danger')
        else:
            try:
                with db() as c:
                    c.execute('INSERT INTO users(first_name,last_name,phone,password_hash,created_at) VALUES(?,?,?,?,?)',
                              (fn,ln,phone,generate_password_hash(pw),datetime.utcnow().isoformat(timespec='seconds')))
                flash('ثبت‌نام با موفقیت انجام شد. اکنون می‌توانید وارد شوید.','success')
                return redirect(url_for('login'))
            except sqlite3.IntegrityError:
                flash('این شماره موبایل قبلاً ثبت شده است.','danger')
    return render_template('form.html',mode='register')

@app.route('/login',methods=['GET','POST'])
def login():
    if session.get('admin') is True and session.get('acting_as_uid'):
        return redirect(url_for('home'))
    if request.method=='POST':
        phone=re.sub(r'\D','',request.form.get('phone',''))
        pw=request.form.get('password','')
        ip=request.remote_addr or 'local'
        now=datetime.utcnow().isoformat(timespec='seconds')
        with db() as c:
            failed=c.execute(
                "SELECT COUNT(*) FROM login_attempts WHERE ip=? AND ok=0 AND created_at>?",
                (ip,(datetime.utcnow()-timedelta(minutes=15)).isoformat())
            ).fetchone()[0]
            if failed>=7:
                c.execute('INSERT INTO login_attempts(ip,created_at,ok) VALUES(?,?,0)',(ip,now))
                admin_match=False
                member_row=None
                member_match=False
            elif admin_configured() and phone==ADMIN_PHONE:
                admin_match=check_password_hash(ADMIN_PASSWORD_HASH,pw)
                member_row=None
                member_match=False
                c.execute('INSERT INTO login_attempts(ip,created_at,ok) VALUES(?,?,?)',(ip,now,int(admin_match)))
            else:
                admin_match=False
                member_row=c.execute('SELECT * FROM users WHERE phone=? AND COALESCE(is_deleted,0)=0',(phone,)).fetchone()
                member_match=bool(member_row and check_password_hash(member_row['password_hash'],pw))
                c.execute('INSERT INTO login_attempts(ip,created_at,ok) VALUES(?,?,?)',(ip,now,int(member_match)))
        if admin_match:
            session.clear()
            session['admin']=True
            session['admin_label']='ادمین'
            session['csrf']=secrets.token_urlsafe(32)
            return redirect(url_for('admin'))
        if member_match:
            session.clear()
            session['uid']=member_row['id']
            session['csrf']=secrets.token_urlsafe(32)
            return redirect(url_for('home'))
        flash('شماره موبایل یا رمز عبور اشتباه است؛ لطفاً دوباره بررسی کنید.','danger')
    return render_template('form.html',mode='login')

@app.route('/admin/login',methods=['GET','POST'])
def admin_login():
    flash('برای ورود مدیریت، شماره و رمز مدیر را در همین صفحه ورود وارد کنید.','info')
    return redirect(url_for('login'))

@app.post('/logout')
def logout():
    if session.get('admin') is True and session.get('acting_as_uid'):
        target_uid=session.get('acting_as_uid')
        with db() as c:
            audit_admin_action(c,'admin_impersonation_ended',target_uid,'logout_route_returned_to_administrator')
        session.pop('acting_as_uid',None)
        session.pop('admin_impersonation_started_at',None)
        return redirect(url_for('admin'))
    session.clear()
    return redirect(url_for('home'))

@app.get('/about')
def about():
    with db() as c:
        blocks=[dict(x) for x in c.execute('SELECT * FROM about_blocks WHERE is_active=1 ORDER BY position,id')]
    return render_template('about.html',blocks=blocks)

@app.get('/news')
def news_page():
    try: page=max(1,int(request.args.get('page','1')))
    except (TypeError,ValueError): page=1
    per_page=9
    category_slug=(request.args.get('category') or '').strip()
    clauses=[]
    params=[]
    if is_admin_session():
        pass
    elif is_student():
        clauses.append("status='published' AND visibility IN ('public','students')")
    else:
        clauses.append("status='published' AND visibility='public'")
    with db() as c:
        categories=[dict(r) for r in c.execute('SELECT * FROM news_categories WHERE is_active=1 ORDER BY position,id')]
        category=None
        if category_slug:
            category=c.execute('SELECT * FROM news_categories WHERE slug=? AND is_active=1',(category_slug,)).fetchone()
            if category:
                clauses.append('category_id=?'); params.append(category['id'])
            else:
                abort(404)
        where=(' WHERE '+' AND '.join(clauses)) if clauses else ''
        total=c.execute('SELECT COUNT(*) FROM news'+where,params).fetchone()[0]
        pages=max(1,(total+per_page-1)//per_page)
        page=min(page,pages)
        rows=c.execute('SELECT n.*,c.name AS category_name,c.slug AS category_slug FROM news n LEFT JOIN news_categories c ON c.id=n.category_id'+where.replace('news','n')+' ORDER BY n.is_featured DESC, COALESCE(n.published_at,n.created_at) DESC,n.id DESC LIMIT ? OFFSET ?',params+[per_page,(page-1)*per_page]).fetchall()
        featured=c.execute('SELECT n.*,c.name AS category_name,c.slug AS category_slug FROM news n LEFT JOIN news_categories c ON c.id=n.category_id'+where.replace('news','n')+' ORDER BY n.is_featured DESC,COALESCE(n.published_at,n.created_at) DESC,n.id DESC LIMIT 1',params).fetchone()
    public_base=SITE_URL or request.url_root.rstrip('/')
    canonical=public_base+url_for('news_page',category=category_slug or None,page=page if page>1 else None)
    return render_template('news_list.html',news_items=[dict(r) for r in rows],featured=dict(featured) if featured else None,
                           categories=categories,active_category=category_slug,page=page,pages=pages,total=total,
                           canonical_override=canonical,og_image_url=None)

def _news_render_data(item, preview=False):
    canonical_slug=item.get('slug') or f"{slugify_fa(item['title'])}-{item['id']}"
    public_base=SITE_URL or request.url_root.rstrip('/')
    article_url=public_base+url_for('news_detail',nid=item['id'],slug=canonical_slug)
    def schema_time(value):
        if not value: return ''
        try:
            parsed=datetime.fromisoformat(value.replace('Z','+00:00'))
            if parsed.tzinfo is None: return parsed.isoformat(timespec='seconds')+'Z'
            return parsed.isoformat(timespec='seconds')
        except ValueError:
            return value
    published=schema_time(item.get('published_at') or item.get('created_at') or '')
    modified=schema_time(item.get('updated_at') or item.get('created_at') or published)
    author_name=(item.get('author_name') or '').strip()
    author_type=item.get('author_type') or 'Person'
    author={'@type':author_type,'name':author_name} if author_name else {'@type':'Organization','name':'آکادمی کشتی آقا تختی'}
    article_schema={
        '@context':'https://schema.org','@type':'NewsArticle','headline':item['title'],
        'description':(item.get('summary') or item['body'])[:300],
        'datePublished':published,'dateModified':modified,
        'mainEntityOfPage':{'@type':'WebPage','@id':article_url},
        'author':author,
        'publisher':{'@type':'Organization','name':'آکادمی کشتی آقا تختی'},
    }
    image_url=None
    if item.get('image'):
        image_url=public_base+url_for('news_image',nid=item['id'])
        article_schema['image']=[image_url]
    return canonical_slug,published,modified,article_schema,image_url

@app.get('/news/<int:nid>')
@app.get('/news/<int:nid>/<slug>')
def news_detail(nid,slug=None):
    with db() as c:
        row=c.execute('SELECT n.*,c.name AS category_name,c.slug AS category_slug FROM news n LEFT JOIN news_categories c ON c.id=n.category_id WHERE n.id=?',(nid,)).fetchone()
        if not row: abort(404)
        item=dict(row)
        admin_preview=is_admin_session()
        if item.get('status','published')!='published' and not admin_preview: abort(404)
        if item['visibility']=='students' and not is_student(): abort(404)
        canonical_slug,published,modified,article_schema,image_url=_news_render_data(item,preview=admin_preview)
        related=c.execute("""SELECT n.*,c.name AS category_name,c.slug AS category_slug FROM news n
            LEFT JOIN news_categories c ON c.id=n.category_id
            WHERE n.id<>? AND n.status='published' AND n.visibility='public'
            AND (n.category_id=? OR ? IS NULL)
            ORDER BY n.is_featured DESC,COALESCE(n.published_at,n.created_at) DESC LIMIT 3""",
            (nid,item.get('category_id'),item.get('category_id'))).fetchall()
    if slug != canonical_slug:
        return redirect(url_for('news_detail',nid=nid,slug=canonical_slug),code=301)
    private_article=item['visibility']=='students'
    canonical_override=None if (admin_preview or private_article) else ((SITE_URL or request.url_root.rstrip('/'))+url_for('news_detail',nid=nid,slug=canonical_slug))
    if admin_preview or private_article:
        article_schema=None
    return render_template('news_detail.html',news_item=item,article_schema=article_schema,published=published,
                           modified=modified,related_news=[dict(r) for r in related],preview=admin_preview,
                           canonical_override=canonical_override,og_image_url=image_url,private_article=private_article)

@app.get('/admin/news/<int:nid>/preview')
@admin_required
def admin_news_preview(nid):
    with db() as c:
        row=c.execute('SELECT n.*,c.name AS category_name,c.slug AS category_slug FROM news n LEFT JOIN news_categories c ON c.id=n.category_id WHERE n.id=?',(nid,)).fetchone()
    if not row: abort(404)
    item=dict(row)
    slug,published,modified,schema,image_url=_news_render_data(item,preview=True)
    return render_template('news_detail.html',news_item=item,article_schema=None,published=published,modified=modified,
                           related_news=[],preview=True,canonical_override=None,og_image_url=image_url)

@app.get('/news/image/<int:nid>')
def news_image(nid):
    with db() as c:
        row=c.execute('SELECT image,visibility,status FROM news WHERE id=?',(nid,)).fetchone()
    if not row or not row['image']: abort(404)
    allowed=(is_admin_session() or
             (row['status']=='published' and row['visibility']=='public') or
             (row['status']=='published' and row['visibility']=='students' and is_student()))
    if not allowed: abort(404)
    safe=Path(row['image']).name
    if safe!=row['image'] or safe in {'','.','..'}: abort(404)
    path=(PRIVATE/safe).resolve()
    if path.parent!=PRIVATE.resolve() or not path.is_file(): abort(404)
    return send_file(path,conditional=True)

@app.get('/insurance')
def insurance(): return render_template('page.html',page='insurance')
@app.get('/contact')
def contact(): return render_template('page.html',page='contact')
@app.get('/tuition')
@login_required
def tuition(): return render_template('page.html',page='tuition')
@app.post('/tuition/receipt')
@login_required
def tuition_receipt():
    try:
        name=image_save(request.files.get('receipt'),'tuition')
        if not name: raise ValueError('تصویر فیش را انتخاب کنید.')
        with db() as c: c.execute('INSERT INTO receipts(user_id,kind,file_name,created_at) VALUES(?,?,?,?)',(get_user()['id'],'tuition',name,datetime.utcnow().isoformat()))
        flash('فیش دریافت شد و پس از بررسی ادمین نتیجه اعلام می‌شود.','success')
    except ValueError as e: flash(str(e),'danger')
    return redirect(url_for('tuition'))
@app.get('/weekly')
@weekly_access_required
def weekly(): return render_template('page.html',page='weekly',schedule_path=settings().get('schedule_path',''))

@app.post('/admin/schedule')
@admin_required
def admin_schedule():
    try:
        name=image_save(request.files.get('schedule'),'schedule')
        if not name: raise ValueError('تصویر برنامه را انتخاب کنید.')
        old=settings().get('schedule_path','')
        with db() as c: c.execute('INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v',('schedule_path',name))
        if old and old!=name: (PRIVATE/old).unlink(missing_ok=True)
        flash('تصویر برنامه هفتگی جایگزین شد.','success')
    except ValueError as e: flash(str(e),'danger')
    return redirect(url_for('admin'))
@app.get('/private/<path:name>')
def private_file(name):
    # Reject traversal and only serve files located directly inside private_uploads.
    safe_name=Path(name).name
    if safe_name != name or '/' in name or '\\' in name or safe_name in {'', '.', '..'}: abort(404)
    path=(PRIVATE/safe_name).resolve()
    if path.parent != PRIVATE.resolve(): abort(404)
    u=get_user()
    with db() as c:
        owned=c.execute('SELECT 1 FROM messages WHERE image=? AND user_id=?',(safe_name,u['id'] if u else -1)).fetchone()
        news_row=c.execute('SELECT visibility,status FROM news WHERE image=?',(safe_name,)).fetchone()
    is_admin=is_admin_session()
    public_news=bool(news_row and news_row['visibility']=='public' and news_row['status']=='published')
    student_news=bool(news_row and news_row['visibility']=='students' and news_row['status']=='published' and u and is_student())
    schedule_ok=bool(u and has_weekly_access() and settings().get('schedule_path')==safe_name)
    if not (is_admin or public_news or student_news or (u and owned) or schedule_ok): abort(404)
    if not path.is_file(): abort(404)
    return send_file(path)
@app.get('/consult')
def consult():
    # This public landing page remains indexable; private conversations live on /consult/chat/.
    return render_template('page.html',page='consult')

@app.get('/consult/chat/<topic_key>')
@login_required
def consult_chat(topic_key):
    if topic_key not in CONSULT_TOPICS: abort(404)
    u=get_user()
    with db() as c:
        if not (session.get('admin') is True and session.get('acting_as_uid')):
            ensure_consult_intro(c,u['id'],topic_key)
        chat_messages=topic_messages(c,u['id'],topic_key)
    return render_template('consult_chat.html',topic_key=topic_key,topic=CONSULT_TOPICS[topic_key],chat_messages=chat_messages)

@app.post('/consult/chat/<topic_key>/send')
@login_required
def consult_send(topic_key):
    if topic_key not in CONSULT_TOPICS: abort(404)
    body=request.form.get('body','').strip()
    if not body:
        flash('متن پیام را بنویسید.','warning')
        return redirect(url_for('consult_chat',topic_key=topic_key))
    try:
        image=image_save(request.files.get('image'),'chat')
    except ValueError as e:
        flash(str(e),'danger')
        return redirect(url_for('consult_chat',topic_key=topic_key))
    with db() as c:
        c.execute(
            'INSERT INTO messages(user_id,topic,body,image,from_admin,created_at,sender_type) VALUES(?,?,?,?,?,?,?)',
            (get_user()['id'],CONSULT_TOPICS[topic_key]['canonical'],body,image,0,datetime.utcnow().isoformat(timespec='seconds'),'user')
        )
    return redirect(url_for('consult_chat',topic_key=topic_key))
@app.post('/insurance/submit')
@login_required
def insurance_submit():
    national=re.sub(r'\D','',request.form.get('national_id',''))
    if len(national)!=10: flash('کد ملی باید ۱۰ رقم باشد.','danger'); return redirect(url_for('insurance'))
    try: img=image_save(request.files.get('receipt'),'insurance')
    except ValueError as e: flash(str(e),'danger'); return redirect(url_for('insurance'))
    if not img: flash('تصویر رسید را انتخاب کنید.','danger'); return redirect(url_for('insurance'))
    encrypted=FERNET.encrypt(national.encode()).decode()
    with db() as c: c.execute('INSERT INTO receipts(user_id,kind,file_name,national_id_enc,created_at) VALUES(?,?,?,?,?)',(get_user()['id'],'insurance',img,encrypted,datetime.utcnow().isoformat()))
    flash('رسید و اطلاعات بیمه برای بررسی مدیر ارسال شد.','success'); return redirect(url_for('insurance'))

@app.route('/admin',methods=['GET','POST'])
@admin_required
def admin():
    with db() as c:
        users=[dict(r) for r in c.execute('SELECT id,first_name,last_name,phone,role,tuition_until,weekly_access,insurance_verified,created_at,last_seen FROM users WHERE COALESCE(is_deleted,0)=0 ORDER BY id DESC')]
        news=[dict(r) for r in c.execute('SELECT n.*,c.name AS category_name FROM news n LEFT JOIN news_categories c ON c.id=n.category_id ORDER BY n.id DESC')]
        categories=[dict(r) for r in c.execute('SELECT * FROM news_categories ORDER BY position,id')]
        receipts=[dict(r) for r in c.execute('SELECT r.*,u.first_name,u.last_name,u.phone FROM receipts r JOIN users u ON u.id=r.user_id ORDER BY r.id DESC')]
        about_blocks=[dict(r) for r in c.execute('SELECT * FROM about_blocks ORDER BY position,id')]
        raw_counts=c.execute('SELECT user_id,topic,COUNT(*) AS total FROM messages GROUP BY user_id,topic').fetchall()
    chat_counts={}
    for user in users:
        for topic_key,topic_data in CONSULT_TOPICS.items():
            aliases=topic_data['aliases']
            total=sum(int(r['total']) for r in raw_counts if r['user_id']==user['id'] and r['topic'] in aliases)
            chat_counts[f"{user['id']}:{topic_key}"]=total
    return render_template('admin.html',users=users,news=news,categories=categories,chat_counts=chat_counts,receipts=receipts,about_blocks=about_blocks)


@app.get('/admin/users')
@admin_required
def admin_users():
    search=(request.args.get('q') or '').strip()
    with db() as c:
        if search:
            pattern='%'+search+'%'
            phone_digits=re.sub(r'\D','',search)
            phone_pattern='%'+phone_digits+'%' if phone_digits else '%__NO_PHONE_MATCH__%'
            rows=c.execute(
                """SELECT id,first_name,last_name,phone,role,tuition_until,weekly_access,
                          insurance_verified,created_at,last_seen
                   FROM users
                   WHERE COALESCE(is_deleted,0)=0
                     AND (first_name LIKE ? OR last_name LIKE ? OR phone LIKE ? OR CAST(id AS TEXT) LIKE ?)
                   ORDER BY id DESC""",
                (pattern,pattern,phone_pattern,pattern)
            ).fetchall()
        else:
            rows=c.execute(
                """SELECT id,first_name,last_name,phone,role,tuition_until,weekly_access,
                          insurance_verified,created_at,last_seen
                   FROM users WHERE COALESCE(is_deleted,0)=0 ORDER BY id DESC"""
            ).fetchall()
    return render_template('admin_users.html',users=[dict(r) for r in rows],search=search)


@app.get('/admin/users/<int:uid>')
@admin_required
def admin_user_detail(uid):
    with db() as c:
        row=c.execute(
            """SELECT id,first_name,last_name,phone,role,tuition_until,weekly_access,
                      insurance_verified,created_at,last_seen
               FROM users WHERE id=? AND COALESCE(is_deleted,0)=0""",(uid,)
        ).fetchone()
    if not row:
        abort(404)
    user=dict(row)
    protected_account=(user['role']=='admin' or user['phone']==ADMIN_PHONE)
    return render_template('admin_user_detail.html',user=user,protected_account=protected_account)


@app.post('/admin/users/<int:uid>/update')
@admin_required
def admin_user_update(uid):
    first_name=request.form.get('first_name','').strip()
    last_name=request.form.get('last_name','').strip()
    phone=re.sub(r'\D','',request.form.get('phone',''))
    if not first_name or not last_name:
        flash('نام و نام خانوادگی نمی‌توانند خالی باشند.','danger')
        return redirect(url_for('admin_user_detail',uid=uid))
    if not 10 <= len(phone) <= 15:
        flash('شماره تلفن معتبر نیست؛ شماره را بررسی کنید.','danger')
        return redirect(url_for('admin_user_detail',uid=uid))
    if ADMIN_PHONE and phone==ADMIN_PHONE:
        flash('این شماره برای حساب مدیریت رزرو شده است.','danger')
        return redirect(url_for('admin_user_detail',uid=uid))
    tuition_until=request.form.get('tuition_until','').strip() or None
    if tuition_until:
        try:
            datetime.strptime(tuition_until,'%Y-%m-%d')
        except ValueError:
            flash('تاریخ پایان شهریه معتبر نیست.','danger')
            return redirect(url_for('admin_user_detail',uid=uid))
    weekly_access=1 if request.form.get('weekly_access')=='1' else 0
    insurance_verified=1 if request.form.get('insurance_verified')=='1' else 0
    with db() as c:
        user=c.execute('SELECT id,role,phone FROM users WHERE id=? AND COALESCE(is_deleted,0)=0',(uid,)).fetchone()
        if not user:
            abort(404)
        if user['role']=='admin' or user['phone']==ADMIN_PHONE:
            flash('ویرایش حساب مدیریتی از این بخش مجاز نیست.','danger')
            return redirect(url_for('admin_user_detail',uid=uid))
        duplicate=c.execute('SELECT id FROM users WHERE phone=? AND id<>?',(phone,uid)).fetchone()
        if duplicate:
            flash('این شماره تلفن قبلاً برای حساب دیگری ثبت شده است.','danger')
            return redirect(url_for('admin_user_detail',uid=uid))
        role='student' if tuition_until else 'member'
        c.execute(
            '''UPDATE users SET first_name=?,last_name=?,phone=?,role=?,tuition_until=?,
                      weekly_access=?,insurance_verified=?
               WHERE id=? AND COALESCE(is_deleted,0)=0''',
            (first_name,last_name,phone,role,tuition_until,weekly_access,insurance_verified,uid)
        )
        audit_admin_action(c,'user_profile_updated',uid,
                           'first_name,last_name,phone,tuition_until,weekly_access,insurance_verified')
    flash('اطلاعات حساب کاربر ذخیره شد.','success')
    return redirect(url_for('admin_user_detail',uid=uid))


@app.post('/admin/users/<int:uid>/password')
@admin_required
def admin_user_password_reset(uid):
    new_password=request.form.get('new_password','')
    confirm_password=request.form.get('confirm_password','')
    errors=password_policy_errors(new_password)
    if errors:
        flash('رمز جدید معتبر نیست؛ '+'؛ '.join(errors),'danger')
        return redirect(url_for('admin_user_detail',uid=uid))
    if new_password!=confirm_password:
        flash('تکرار رمز جدید با رمز واردشده یکسان نیست.','danger')
        return redirect(url_for('admin_user_detail',uid=uid))
    with db() as c:
        user=c.execute('SELECT id,role,phone FROM users WHERE id=? AND COALESCE(is_deleted,0)=0',(uid,)).fetchone()
        if not user:
            abort(404)
        if user['role']=='admin' or user['phone']==ADMIN_PHONE:
            flash('بازیابی رمز حساب مدیریتی از این بخش مجاز نیست.','danger')
            return redirect(url_for('admin_user_detail',uid=uid))
        c.execute(
            'UPDATE users SET password_hash=? WHERE id=? AND COALESCE(is_deleted,0)=0',
            (generate_password_hash(new_password),uid)
        )
        audit_admin_action(c,'user_password_reset',uid,'password_hash_updated')
    flash('رمز عبور کاربر با موفقیت تغییر کرد.','success')
    return redirect(url_for('admin_user_detail',uid=uid))


@app.post('/admin/users/<int:uid>/delete')
@admin_required
def admin_user_delete(uid):
    with db() as c:
        user=c.execute(
            'SELECT id,phone,role FROM users WHERE id=? AND COALESCE(is_deleted,0)=0',(uid,)
        ).fetchone()
        if not user:
            abort(404)
        if user['role']=='admin' or user['phone']==ADMIN_PHONE:
            flash('حساب مدیریتی محافظت شده است و قابل حذف نیست.','danger')
            return redirect(url_for('admin_user_detail',uid=uid))
        # Keep receipts/messages and their foreign-key relationships; anonymize the account and revoke login.
        replacement_phone=f'deleted-{uid}-{uuid.uuid4().hex[:12]}'
        replacement_hash=generate_password_hash(secrets.token_urlsafe(48))
        c.execute(
            """UPDATE users
               SET first_name='حساب',last_name='حذف‌شده',phone=?,password_hash=?,is_deleted=1
               WHERE id=? AND COALESCE(is_deleted,0)=0""",
            (replacement_phone,replacement_hash,uid)
        )
        audit_admin_action(c,'user_account_deleted',uid,'account_anonymized; related records preserved')
    flash('حساب کاربر حذف و اطلاعات هویتی آن ناشناس‌سازی شد؛ سوابق مرتبط حفظ شدند.','success')
    return redirect(url_for('admin_users'))


@app.post('/admin/users/<int:uid>/impersonate')
@admin_required
def admin_user_impersonate(uid):
    with db() as c:
        user=c.execute(
            'SELECT id,role,phone FROM users WHERE id=? AND COALESCE(is_deleted,0)=0',(uid,)
        ).fetchone()
        if not user:
            abort(404)
        if user['role']=='admin' or user['phone']==ADMIN_PHONE:
            flash('ورود موقت به حساب مدیریتی دیگر مجاز نیست.','danger')
            return redirect(url_for('admin_users'))
        audit_admin_action(c,'admin_impersonation_started',uid,'administrator_view_as_member')
    # Preserve the administrator session and its CSRF token; only add a temporary target identity.
    session['acting_as_uid']=uid
    session['admin_impersonation_started_at']=datetime.utcnow().isoformat(timespec='seconds')
    return redirect(url_for('home'))


@app.post('/admin/return-to-admin')
def admin_return_to_admin():
    if session.get('admin') is not True or not session.get('acting_as_uid'):
        abort(403)
    target_uid=session.get('acting_as_uid')
    with db() as c:
        audit_admin_action(c,'admin_impersonation_ended',target_uid,'returned_to_administrator_session')
    session.pop('acting_as_uid',None)
    session.pop('admin_impersonation_started_at',None)
    return redirect(url_for('admin'))

@app.post('/admin/user/<int:uid>/tuition')
@admin_required
def admin_tuition(uid):
    until=request.form.get('until','').strip(); role='student' if until else 'member'
    with db() as c: c.execute('UPDATE users SET role=?,tuition_until=? WHERE id=? AND COALESCE(is_deleted,0)=0',(role,until or None,uid))
    flash('وضعیت شهریه ذخیره شد.','success'); return redirect(url_for('admin'))
@app.post('/admin/user/<int:uid>/weekly-access')
@admin_required
def admin_weekly_access(uid):
    enabled=1 if request.form.get('enabled')=='1' else 0
    with db() as c:
        cur=c.execute('UPDATE users SET weekly_access=? WHERE id=? AND COALESCE(is_deleted,0)=0',(enabled,uid))
        if cur.rowcount == 0:
            flash('کاربر پیدا نشد.','danger')
        else:
            flash('دسترسی برنامه هفتگی فعال شد.' if enabled else 'دسترسی برنامه هفتگی غیرفعال شد.','success')
    return redirect(url_for('admin'))

@app.post('/admin/user/<int:uid>/insurance')
@admin_required
def admin_insurance(uid):
    with db() as c: c.execute('UPDATE users SET insurance_verified=? WHERE id=? AND COALESCE(is_deleted,0)=0',(1 if request.form.get('verified') else 0,uid))
    return redirect(url_for('admin'))
@app.post('/admin/news/add')
@admin_required
def admin_news_add():
    title=request.form.get('title','').strip()
    body=request.form.get('body','').strip()
    summary=request.form.get('summary','').strip()
    vis=request.form.get('visibility','public')
    status=request.form.get('status','draft')
    category_id=request.form.get('category_id','').strip()
    author_name=request.form.get('author_name','').strip()
    author_type=request.form.get('author_type','Person')
    if not title or not body or not author_name or vis not in {'public','students'} or status not in {'draft','published'} or author_type not in {'Person','Organization'}:
        flash('تیتر، متن، نویسنده و وضعیت خبر را بررسی کنید.','danger')
        return redirect(url_for('admin'))
    with db() as c:
        cat=c.execute('SELECT id FROM news_categories WHERE id=? AND is_active=1',(category_id,)).fetchone() if category_id else None
    if not cat:
        flash('یک دسته‌بندی فعال انتخاب کنید.','danger')
        return redirect(url_for('admin'))
    try:
        image_name=news_image_save(request.files.get('image'))
    except ValueError as e:
        flash(str(e),'danger')
        return redirect(url_for('admin'))
    now=datetime.utcnow().isoformat(timespec='seconds')
    with db() as c:
        cur=c.execute('''INSERT INTO news(title,body,visibility,image,created_at,slug,category_id,author_name,author_type,summary,status,is_featured,seo_title,seo_description,image_alt,updated_at,published_at)
                         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                      (title,body,vis,image_name,now,None,cat['id'],author_name,author_type,summary,status,
                       1 if request.form.get('is_featured') else 0,request.form.get('seo_title','').strip(),
                       request.form.get('seo_description','').strip(),request.form.get('image_alt','').strip(),now,now if status=='published' else None))
        nid=cur.lastrowid
        c.execute('UPDATE news SET slug=? WHERE id=?',(f"{slugify_fa(title)}-{nid}",nid))
    flash('خبر ذخیره و آماده انتشار شد.' if status=='draft' else 'خبر منتشر شد.','success')
    return redirect(url_for('admin'))

@app.route('/admin/news/<int:nid>/edit',methods=['GET','POST'])
@admin_required
def admin_news_edit(nid):
    with db() as c:
        row=c.execute('SELECT * FROM news WHERE id=?',(nid,)).fetchone()
        categories=[dict(r) for r in c.execute('SELECT * FROM news_categories ORDER BY position,id')]
    if not row: abort(404)
    item=dict(row)
    if request.method=='POST':
        title=request.form.get('title','').strip()
        body=request.form.get('body','').strip()
        author_name=request.form.get('author_name','').strip()
        vis=request.form.get('visibility','public')
        status=request.form.get('status','draft')
        author_type=request.form.get('author_type','Person')
        category_id=request.form.get('category_id','').strip()
        if not title or not body or not author_name or vis not in {'public','students'} or status not in {'draft','published'} or author_type not in {'Person','Organization'}:
            flash('اطلاعات ضروری خبر را بررسی کنید.','danger')
            return redirect(url_for('admin_news_edit',nid=nid))
        with db() as c:
            cat=c.execute('SELECT id FROM news_categories WHERE id=?',(category_id,)).fetchone() if category_id else None
        if not cat:
            flash('دسته‌بندی معتبر انتخاب کنید.','danger')
            return redirect(url_for('admin_news_edit',nid=nid))
        image_name=item.get('image')
        try:
            uploaded=news_image_save(request.files.get('image'))
            if uploaded: image_name=uploaded
        except ValueError as e:
            flash(str(e),'danger')
            return redirect(url_for('admin_news_edit',nid=nid))
        now=datetime.utcnow().isoformat(timespec='seconds')
        published_at=item.get('published_at')
        if status=='published' and not published_at: published_at=now
        with db() as c:
            c.execute('''UPDATE news SET title=?,body=?,visibility=?,image=?,slug=?,category_id=?,author_name=?,author_type=?,summary=?,status=?,is_featured=?,seo_title=?,seo_description=?,image_alt=?,updated_at=?,published_at=? WHERE id=?''',
                      (title,body,vis,image_name,f"{slugify_fa(title)}-{nid}",cat['id'],author_name,author_type,
                       request.form.get('summary','').strip(),status,1 if request.form.get('is_featured') else 0,
                       request.form.get('seo_title','').strip(),request.form.get('seo_description','').strip(),
                       request.form.get('image_alt','').strip(),now,published_at,nid))
        flash('خبر به‌روزرسانی شد.','success')
        return redirect(url_for('admin'))
    return render_template('admin_news_edit.html',news_item=item,categories=categories)

@app.post('/admin/news/<int:nid>/delete')
@admin_required
def admin_news_delete(nid):
    # Keep the uploaded image file; only remove the news record.
    with db() as c:
        c.execute('DELETE FROM news WHERE id=?',(nid,))
    flash('رکورد خبر حذف شد؛ فایل تصویر برای جلوگیری از حذف داده آپلودی حفظ شد.','success')
    return redirect(url_for('admin'))

@app.post('/admin/news/category/add')
@admin_required
def admin_news_category_add():
    name=request.form.get('name','').strip()
    if not name:
        flash('نام دسته‌بندی را وارد کنید.','danger')
        return redirect(url_for('admin'))
    slug=slugify_fa(name)
    with db() as c:
        try:
            pos=c.execute('SELECT COALESCE(MAX(position),0)+1 FROM news_categories').fetchone()[0]
            c.execute('INSERT INTO news_categories(name,slug,position,is_active,created_at) VALUES(?,?,?,?,?)',(name,slug,pos,1,datetime.utcnow().isoformat(timespec='seconds')))
            flash('دسته‌بندی افزوده شد.','success')
        except sqlite3.IntegrityError:
            flash('این دسته‌بندی یا نشانی آن قبلاً ثبت شده است.','warning')
    return redirect(url_for('admin'))

@app.post('/admin/news/category/<int:cid>/update')
@admin_required
def admin_news_category_update(cid):
    name=request.form.get('name','').strip()
    if not name:
        flash('نام دسته‌بندی نمی‌تواند خالی باشد.','danger')
        return redirect(url_for('admin'))
    with db() as c:
        try:
            c.execute('UPDATE news_categories SET name=?,slug=? WHERE id=?',(name,slugify_fa(name),cid))
            flash('دسته‌بندی به‌روزرسانی شد.','success')
        except sqlite3.IntegrityError:
            flash('نشانی این دسته‌بندی تکراری است.','danger')
    return redirect(url_for('admin'))

@app.post('/admin/news/category/<int:cid>/toggle')
@admin_required
def admin_news_category_toggle(cid):
    with db() as c:
        c.execute('UPDATE news_categories SET is_active=CASE WHEN is_active=1 THEN 0 ELSE 1 END WHERE id=?',(cid,))
    flash('وضعیت دسته‌بندی تغییر کرد.','success')
    return redirect(url_for('admin'))

@app.post('/admin/news/category/<int:cid>/reorder')
@admin_required
def admin_news_category_reorder(cid):
    direction=-1 if request.form.get('direction')=='up' else 1
    with db() as c:
        current=c.execute('SELECT id,position FROM news_categories WHERE id=?',(cid,)).fetchone()
        if current:
            neighbor=c.execute('SELECT id,position FROM news_categories WHERE position '+('<' if direction<0 else '>')+' ? ORDER BY position '+('DESC' if direction<0 else 'ASC')+' LIMIT 1',(current['position'],)).fetchone()
            if neighbor:
                c.execute('UPDATE news_categories SET position=? WHERE id=?',(neighbor['position'],cid))
                c.execute('UPDATE news_categories SET position=? WHERE id=?',(current['position'],neighbor['id']))
    return redirect(url_for('admin'))

@app.post('/admin/receipt/<int:rid>/delete')
@admin_required
def admin_receipt_delete(rid):
    with db() as c:
        row=c.execute('SELECT file_name FROM receipts WHERE id=?',(rid,)).fetchone()
        if row:
            try: (PRIVATE/row['file_name']).unlink(missing_ok=True)
            except OSError: pass
            c.execute('DELETE FROM receipts WHERE id=?',(rid,))
    return redirect(url_for('admin'))

@app.post('/admin/reply/<int:uid>')
@admin_required
def admin_reply(uid):
    body=request.form.get('body','').strip()
    raw_topic=request.form.get('topic_key') or request.form.get('topic','')
    topic_key=next((key for key,data in CONSULT_TOPICS.items() if raw_topic==key or raw_topic in data['aliases']),None)
    if body and topic_key:
        with db() as c:
            exists=c.execute('SELECT 1 FROM users WHERE id=?',(uid,)).fetchone()
            if exists:
                c.execute('INSERT INTO messages(user_id,topic,body,from_admin,created_at,sender_type) VALUES(?,?,?,?,?,?)',
                          (uid,CONSULT_TOPICS[topic_key]['canonical'],body,1,datetime.utcnow().isoformat(),'admin'))
        return redirect(url_for('admin_chat',uid=uid,topic_key=topic_key))
    return redirect(url_for('admin'))

@app.get('/admin/chat/<int:uid>/<topic_key>')
@admin_required
def admin_chat(uid,topic_key):
    if topic_key not in CONSULT_TOPICS: abort(404)
    with db() as c:
        user=c.execute('SELECT id,first_name,last_name,phone FROM users WHERE id=?',(uid,)).fetchone()
        if not user: abort(404)
        chat_messages=topic_messages(c,uid,topic_key)
    return render_template('admin_chat.html',chat_user=dict(user),topic_key=topic_key,topic=CONSULT_TOPICS[topic_key],chat_messages=chat_messages)

@app.post('/admin/chat/<int:uid>/<topic_key>/send')
@admin_required
def admin_chat_send(uid,topic_key):
    if topic_key not in CONSULT_TOPICS: abort(404)
    with db() as c:
        user=c.execute('SELECT id FROM users WHERE id=?',(uid,)).fetchone()
        if not user: abort(404)
    body=request.form.get('body','').strip()
    if not body:
        flash('متن پاسخ را بنویسید.','warning')
        return redirect(url_for('admin_chat',uid=uid,topic_key=topic_key))
    try:
        image=image_save(request.files.get('image'),'chat')
    except ValueError as e:
        flash(str(e),'danger')
        return redirect(url_for('admin_chat',uid=uid,topic_key=topic_key))
    with db() as c:
        c.execute(
            'INSERT INTO messages(user_id,topic,body,image,from_admin,created_at,sender_type) VALUES(?,?,?,?,?,?,?)',
            (uid,CONSULT_TOPICS[topic_key]['canonical'],body,image,1,datetime.utcnow().isoformat(timespec='seconds'),'admin')
        )
    return redirect(url_for('admin_chat',uid=uid,topic_key=topic_key))
@app.post('/admin/about/add')
@admin_required
def admin_about_add():
    caption=request.form.get('caption','').strip()
    body=request.form.get('body','').strip()
    kind=request.form.get('kind','about')
    if not caption or not body or kind not in {'about','coach','achievement'}:
        flash('عنوان، متن و نوع بخش را کامل و معتبر انتخاب کنید.','danger')
    else:
        with db() as c:
            pos=c.execute('SELECT COALESCE(MAX(position),0)+1 FROM about_blocks').fetchone()[0]
            c.execute('INSERT INTO about_blocks(kind,body,caption,position) VALUES(?,?,?,?)',(kind,body,caption,pos))
        flash('بخش جدید ذخیره شد.','success')
    return redirect(url_for('admin'))

@app.post('/admin/about/<int:block_id>/delete')
@admin_required
def admin_about_delete(block_id):
    with db() as c:
        c.execute('DELETE FROM about_blocks WHERE id=?',(block_id,))
    flash('بخش درباره ما حذف شد.','success')
    return redirect(url_for('admin'))

@app.post('/admin/about/<int:block_id>/update')
@admin_required
def admin_about_update(block_id):
    caption=request.form.get('caption','').strip()
    body=request.form.get('body','').strip()
    kind=request.form.get('kind','about')
    if not caption or not body or kind not in {'about','coach','achievement'}:
        flash('عنوان، متن و نوع بخش را بررسی کنید.','danger')
        return redirect(url_for('admin'))
    with db() as c:
        cur=c.execute('UPDATE about_blocks SET caption=?,body=?,kind=?,updated_at=? WHERE id=?',
                      (caption,body,kind,datetime.utcnow().isoformat(timespec='seconds'),block_id))
        if not cur.rowcount: flash('بخش موردنظر پیدا نشد.','warning')
        else: flash('بخش درباره ما به‌روزرسانی شد.','success')
    return redirect(url_for('admin'))

@app.post('/admin/about/<int:block_id>/toggle')
@admin_required
def admin_about_toggle(block_id):
    with db() as c:
        c.execute('UPDATE about_blocks SET is_active=CASE WHEN is_active=1 THEN 0 ELSE 1 END WHERE id=?',(block_id,))
    return redirect(url_for('admin'))

@app.post('/admin/about/<int:block_id>/reorder')
@admin_required
def admin_about_reorder(block_id):
    direction=-1 if request.form.get('direction')=='up' else 1
    with db() as c:
        current=c.execute('SELECT id,position FROM about_blocks WHERE id=?',(block_id,)).fetchone()
        if current:
            neighbor=c.execute('SELECT id,position FROM about_blocks WHERE position '+('<' if direction<0 else '>')+' ? ORDER BY position '+('DESC' if direction<0 else 'ASC')+' LIMIT 1',(current['position'],)).fetchone()
            if neighbor:
                c.execute('UPDATE about_blocks SET position=? WHERE id=?',(neighbor['position'],block_id))
                c.execute('UPDATE about_blocks SET position=? WHERE id=?',(current['position'],neighbor['id']))
    return redirect(url_for('admin'))

@app.post('/admin/settings')
@admin_required
def admin_settings():
    allowed={'phone','address','hours','insurance_url','card_number','card_owner'}
    phone=re.sub(r'\D','',request.form.get('phone',''))
    if not phone or len(phone)<10 or len(phone)>15 or phone==ADMIN_PHONE:
        flash('شماره تماس عمومی معتبر نیست یا با شناسه ورود مدیریت یکسان است.','danger')
        return redirect(url_for('admin'))
    with db() as c:
        for k in allowed:
            value=phone if k=='phone' else request.form.get(k,'').strip()
            c.execute('INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v',(k,value))
    flash('تنظیمات ذخیره شد.','success'); return redirect(url_for('admin'))

@app.post('/admin/password')
@admin_required
def admin_change_password():
    global ADMIN_PASSWORD_HASH
    current=request.form.get('current_password','')
    new_password=request.form.get('new_password','')
    confirm=request.form.get('confirm_password','')
    if not check_password_hash(ADMIN_PASSWORD_HASH,current):
        flash('رمز فعلی صحیح نیست.','danger')
        return redirect(url_for('admin'))
    if len(new_password)<10:
        flash('رمز جدید باید حداقل ۱۰ نویسه داشته باشد.','danger')
        return redirect(url_for('admin'))
    if new_password!=confirm:
        flash('تکرار رمز جدید یکسان نیست.','danger')
        return redirect(url_for('admin'))
    new_hash=generate_password_hash(new_password,method='scrypt')
    lines=ENV_FILE.read_text(encoding='utf-8').splitlines()
    replaced=False
    for i,line in enumerate(lines):
        if line.startswith('ADMIN_PASSWORD_HASH='):
            lines[i]='ADMIN_PASSWORD_HASH='+new_hash
            replaced=True
            break
    if not replaced:
        lines.append('ADMIN_PASSWORD_HASH='+new_hash)
    temporary=ENV_FILE.with_name('.env.password.tmp')
    temporary.write_text('\n'.join(lines)+'\n',encoding='utf-8')
    os.replace(temporary,ENV_FILE)
    ADMIN_PASSWORD_HASH=new_hash
    os.environ['ADMIN_PASSWORD_HASH']=new_hash
    flash('رمز ورود مدیریت با موفقیت تغییر کرد.','success')
    return redirect(url_for('admin'))

@app.get('/robots.txt')
def robots_txt():
    base=SITE_URL or request.url_root.rstrip('/')
    body=('User-agent: *\nDisallow: /admin\nDisallow: /private/\n'
          'Sitemap: '+base+url_for('sitemap_xml')+'\n')
    return Response(body,mimetype='text/plain')

@app.get('/sitemap.xml')
def sitemap_xml():
    base=SITE_URL or request.url_root.rstrip('/')
    public_endpoints=('home','about','news_page','consult','insurance','contact')
    urls=[]
    for endpoint in public_endpoints:
        loc=xml_escape(base+url_for(endpoint))
        urls.append(f'<url><loc>{loc}</loc></url>')
    with db() as c:
        public_news=c.execute("SELECT id,slug,created_at,updated_at,image FROM news WHERE visibility='public' AND status='published' ORDER BY id DESC").fetchall()
        public_categories=c.execute("SELECT c.slug FROM news_categories c JOIN news n ON n.category_id=c.id WHERE c.is_active=1 AND n.visibility='public' AND n.status='published' GROUP BY c.id,c.slug").fetchall()
    for cat in public_categories:
        loc=xml_escape(base+url_for('news_page',category=cat['slug']))
        urls.append(f'<url><loc>{loc}</loc></url>')
    for item in public_news:
        loc=xml_escape(base+url_for('news_detail',nid=item['id'],slug=item['slug'] or f"news-{item['id']}"))
        lastmod=(item['updated_at'] or item['created_at'] or '')[:10]
        lastmod_tag=f'<lastmod>{xml_escape(lastmod)}</lastmod>' if lastmod else ''
        image_tag=''
        if item['image']:
            image_url=xml_escape(base+url_for('news_image',nid=item['id']))
            image_tag=f'<image:image><image:loc>{image_url}</image:loc></image:image>'
        urls.append(f'<url><loc>{loc}</loc>{lastmod_tag}{image_tag}</url>')
    xml='<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">'+''.join(urls)+'</urlset>'
    return Response(xml,mimetype='application/xml')

@app.errorhandler(403)
def forbidden(e): return render_template('error.html',code=403,message='دسترسی به این بخش مجاز نیست.'),403
@app.errorhandler(404)
def missing(e): return render_template('error.html',code=404,message='صفحه پیدا نشد.'),404

if __name__=='__main__':
    init_db()
    app.run(host='127.0.0.1',port=5000,debug=False)
