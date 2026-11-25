import os
import re
import requests
import logging
import warnings
import secrets
import threading
from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo
from babel.dates import format_datetime as babel_format_datetime, format_date as babel_format_date, format_time as babel_format_time
from functools import wraps
from markupsafe import escape
from urllib.parse import unquote

from flask import Flask, render_template, session, redirect, url_for, request, jsonify, flash, send_from_directory, make_response
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from flask_migrate import Migrate


from config import config
from utils.auth import init_oauth
from utils.gmail_client import (GmailClient, prepare_for_model, GmailFetchError,
                                last_fetch_status)
from utils.ai_explanation import generate_ai_explanation
from utils.domain_intel import analyze_domain, extract_sender_domain
from utils.attachment_intel import analyze_attachments, classify_attachments
from utils.mail_actions import (GmailActionClient, request_consent,
                                execute_action, undo_action, list_audit)
from models.predictor import Predictor
from models.email_model import (db, Email, SenderReputation, OAuthStore,
                                ScanSession, DomainReputation, AttachmentScan,
                                MailActionAudit, ActionUndo)
from utils.helpers import (
    calculate_urgency, learn_keywords_from_email, apply_adaptive_keyword_boost,
    build_risk_breakdown, generate_explanation_summary, get_matched_learned_keywords,
    sanitize_email_html
)

warnings.filterwarnings('ignore', category=FutureWarning, module='transformers.utils.generic')
warnings.filterwarnings('ignore', category=FutureWarning, module='torch.utils._pytree')

# ── Constants ──────────────────────────────────────────────────────────────────
MAX_INPUT_LENGTH = 5000
# ── Test Text box: how much text is needed before the model is asked to judge ──
#
# Measured on this corpus: the shortest training row is 34 words and NOTHING in
# the 9280 rows is under 25 words, so below that the model has never seen the
# shape of the input. Measured behaviour in that gap:
#     'hi'          -> newsletter 40%
#     'ok'          -> MALWARE 77%   (risk 65, on a two-letter word)
#     '$%^&*()'     -> MALWARE 93%   (risk 78, on symbols)
#     '!!!!!!!!!!'  -> spam 43%      (a red "General spam content" triangle)
#
# A wrong confident verdict is worse than an honest refusal, so /api/analyze_text
# counts alphabetic characters and refuses to classify when there is not enough
# to read. Letters only: spaces, digits, punctuation and emoji do not count.
#
# Verified against the live inbox: 0 of 50 real emails fall at or below 10
# letters, so this cannot affect the Start Analysis path even in principle. It
# is deliberately NOT applied to /api/start_analysis or /bulk_analyze.
MIN_LETTERS_TO_JUDGE = 10
# Below this, the verdict is still returned but the user is told how little text
# the model actually had to work with. 40 letters sits above the corpus minimum
# of 34 words while staying far below a real body, so it only ever fires on the
# genuinely short pastes.
SHORT_INPUT_LETTERS = 40
# ── Inbox thin-input guards (Start Analysis path) ─────────────────────────────
#
# 34 words is the shortest row in all 9280 training rows. Below it the model has
# no training coverage at all, so its class and its confidence are both
# extrapolations. Measured on the live inbox, the shortest real mail was 32
# words (a Tata 1mg promo) and the next was 49, so this fires only on genuinely
# thin input and not on normal mail.
#
# Used for two things, both of which are about not letting a weak read escalate:
#   1. no thin message may contribute a hit to sender reputation
#   2. no thin message may be escalated past Medium risk
THIN_INPUT_WORDS = 34
# Ceiling for a thin read. 60 is the top of the dashboard's Medium band, so a
# message the model barely read can still be flagged for a look but can never
# raise an alarm. Measured: "Hello How are you?" scored risk 72 / High on four
# words.
THIN_INPUT_MAX_RISK = 60
MAX_BATCH_SIZE = 100
# Results paging. Always 50 per page.
#
# There was an adaptive rule here -- 50 up to 200 emails, 100 beyond -- which
# was wrong twice over. It made the page size depend on the FILTERED count, so
# picking a category silently changed how many rows you saw per page, and it
# contradicted the 50-per-page promise. A fixed 50 also means a filtered class
# of 4 renders as one page of 4, which is what the count in the Category
# Distribution strip is promising.
RESULTS_PER_PAGE = 50
DEFAULT_RATE_LIMIT_REQUESTS = 10
DEFAULT_RATE_LIMIT_WINDOW = 60
IST_OFFSET = timezone(timedelta(hours=5, minutes=30))
CATEGORIES_ALL = ['legitimate', 'promotion', 'phishing', 'malware', 'newsletter', 'spam']
# The All / Threats / Safe group. `threat` deliberately excludes promotion and
# newsletter: those are commercial, not malicious, and is_spam treats them as
# threats (a ~76% false rate). Promotion and Newsletter have their own filter
# entries in the category dropdown. Kept as a tuple so the query below can use
# it directly in an IN clause.
THREAT_CATEGORIES = ('phishing', 'malware', 'spam')
VIEW_FILTERS = ('all', 'threat', 'safe')
CHART_LABELS = ['Not Spam', 'Spam', 'Promotion', 'Phishing', 'Malware', 'Newsletter']
CHART_LABELS_ALT = ['Spam', 'Not Spam', 'Promotion', 'Phishing', 'Malware', 'Newsletter']

# Display name + colour per stored category key. Both were previously derived
# independently in each template ('Not Spam' if category == 'legitimate' else
# category|title, and a per-file colour map), which is how the two pages ended
# up able to disagree. One definition now, consumed by server and client.
CATEGORY_DISPLAY_NAMES = {
    'legitimate': 'Not Spam', 'spam': 'Spam', 'phishing': 'Phishing',
    'malware': 'Malware', 'promotion': 'Promotion', 'newsletter': 'Newsletter',
}
CATEGORY_HEX = {
    'legitimate': '#22c55e', 'spam': '#ef4444', 'phishing': '#ff0800',
    'malware': '#6f42c1', 'promotion': '#f97316', 'newsletter': '#0ea5e9',
}
# The same icons _cat_meta() returns (app.py:2286), hoisted to a module constant
# so the Top 5 table can render a category marker without calling a function
# defined hundreds of lines below it.
CATEGORY_ICONS = {
    'legitimate': 'fa-check-circle', 'spam': 'fa-exclamation-triangle',
    'phishing': 'fa-skull-crossbones', 'malware': 'fa-virus',
    'promotion': 'fa-bullhorn', 'newsletter': 'fa-newspaper',
}

# ── App Factory ────────────────────────────────────────────────────────────────
app = Flask(__name__)
_flask_env = os.environ.get('FLASK_ENV', 'development')
app.config.from_object(config[_flask_env])

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Please log in to access this page.'

oauth = init_oauth(app)
db.init_app(app)
migrate = Migrate(app, db)

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


def ensure_model_columns(_db):
    """Add any model-declared column that its table is missing. Returns the names.

    db.create_all() only CREATES absent tables. It never ADDS an absent column to
    a table that already exists, so a database file older than the model diverges
    from it silently -- no error at startup, no warning, just a broken write path
    later.

    That is not hypothetical. Restoring a database backup taken before the
    user_email column was added left sender_reputation and learned_keywords
    without it, and every email save then died on
    `no such column: sender_reputation.user_email`. A 93-email scan reported
    "0 passed, 93 failed" while the results page quietly displayed 36 stale rows
    from the restore, so the scan looked like it had worked.

    Safe by construction: it reads the live schema, adds only columns the model
    already declares and the table actually lacks, and never drops or rewrites
    anything. Existing rows get NULL, which is why the added columns must be
    nullable or backfilled -- user_email is non-nullable in the model, so it is
    added nullable here and backfilled to the sole owner below.
    """
    from sqlalchemy import inspect as _sa_inspect, text as _sa_text

    inspector = _sa_inspect(_db.engine)
    existing_tables = set(inspector.get_table_names())
    added = []

    for table in _db.metadata.sorted_tables:
        if table.name not in existing_tables:
            continue                      # create_all just made it; it is complete
        present = {c['name'] for c in inspector.get_columns(table.name)}
        for col in table.columns:
            if col.name in present:
                continue
            # compile() takes the dialect, not the engine.
            ddl = ('ALTER TABLE %s ADD COLUMN %s %s'
                   % (table.name, col.name,
                      col.type.compile(dialect=_db.engine.dialect)))
            _db.session.execute(_sa_text(ddl))
            added.append('%s.%s' % (table.name, col.name))
            logger.info("Schema self-heal: ADD COLUMN %s", ddl)

    if added:
        _db.session.commit()

    # Backfill non-nullable-in-the-model columns that arrived empty. Reputation
    # and learned keywords are per-account; when only one account exists, every
    # pre-existing row belongs to it.
    if 'sender_reputation.user_email' in added:
        try:
            owners = [r[0] for r in _db.session.execute(
                _sa_text('SELECT DISTINCT user_email FROM emails')
            ) if r[0]]
        except Exception:
            owners = []
        if len(owners) == 1:
            _db.session.execute(_sa_text(
                'UPDATE sender_reputation SET user_email = :u '
                'WHERE user_email IS NULL'), {'u': owners[0]})
            _db.session.execute(_sa_text(
                'UPDATE learned_keywords SET user_email = :u '
                'WHERE user_email IS NULL'), {'u': owners[0]})
            _db.session.commit()
            logger.info("Schema self-heal: backfilled pre-existing rows to %s",
                        owners[0])
        elif len(owners) > 1:
            logger.warning(
                "Schema self-heal: %d accounts in emails but sender_reputation."
                "user_email was empty; leaving those rows NULL. Re-scan to "
                "rebuild them.", len(owners))

    return added

predictor = Predictor()
if predictor.is_trained:
    logger.info("Predictor initialized successfully!")
else:
    logger.warning("Predictor initialized but no models found. Train models first.")

with app.app_context():
    db.create_all()
    _added = ensure_model_columns(db)
    if _added:
        logger.warning("Schema self-heal added %d missing column(s): %s",
                       len(_added), ", ".join(_added))
    else:
        logger.info("Schema self-heal: model and database already agree.")
    logger.info("Database tables created successfully!")


# ── Utility Helpers ───────────────────────────────────────────────────────────

def get_user_timezone():
    return session.get('timezone', 'Asia/Kolkata')


def get_user_locale():
    return session.get('locale', 'en')


def utc_to_ist(dt):
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(IST_OFFSET)


def ist_now():
    return datetime.now(IST_OFFSET)


def seven_days_ago_local():
    """The 7-day cutoff in the SAME frame as Email.date.

    Email.date is stored as naive local wall-clock time (IST, +5:30), because
    that is what Gmail sends. Comparing it against datetime.utcnow() skews the
    window by 5.5 hours, which silently drops emails from the newest 5.5 hours
    of every "last 7 days" window and lets slightly older ones in. Measured on
    the live data: the utcnow() cutoff returned 24 rows and the local cutoff
    22, and an email dated 00:00 on the boundary day was excluded outright.

    Returns a NAIVE datetime, because Email.date is naive. Do not use
    datetime.utcnow() for anything compared against it.
    """
    return datetime.now(IST_OFFSET).replace(tzinfo=None) - timedelta(days=7)


# ── Analytics display windows ────────────────────────────────────────────────
# Three choices on the Analytics page. 'scan' keeps the historical behaviour --
# the single most recent scan, which is what the page has always shown. The two
# date windows cut across scans by Email.date instead, because a user who wants
# "the last 30 days" means that regardless of how the scans happened to fall.
ANALYTICS_WINDOWS = {
    '7d': {'label': 'Last 7 Days', 'days': 7},
    '30d': {'label': 'Last 30 Days', 'days': 30},
    'scan': {'label': 'Last Scan', 'days': None},
}
DEFAULT_ANALYTICS_WINDOW = 'scan'

# Both the Inbox Analytics page and the Threat Console now offer the same three
# windows, so the vocabulary is shared rather than declared per page.
# ANALYTICS_WINDOWS keeps its original name -- it is read in several places and
# renaming it buys nothing.
WINDOW_KINDS = frozenset(('7d', '30d', 'scan'))
DEFAULT_WINDOW = 'scan'

# THREAT_CATEGORIES is already declared at the top of the file with the same
# three values, so it is deliberately NOT redefined here. Measured on live data
# the Threat Console timeline was rendering 23 rows of which 0 were threats --
# reusing this constant is what stops the page listing newsletters under a
# heading about attacks.


def window_start_local(kind):
    """Cutoff for a date window, in the same naive-IST frame as Email.date.

    Returns None for 'scan', which has no date cutoff -- it is bounded by scan_id
    instead. Callers must not treat None as "now", or every row would be filtered
    out and Analytics would read as an empty inbox.
    """
    days = ANALYTICS_WINDOWS[kind]['days']
    if days is None:
        return None
    return datetime.now(IST_OFFSET).replace(tzinfo=None) - timedelta(days=days)


def format_ist(dt, fmt='%Y-%m-%d %I:%M %p IST'):
    dt_ist = utc_to_ist(dt)
    return dt_ist.strftime(fmt) if dt_ist else ''


def format_in_tz(dt, tz_name, fmt='%Y-%m-%d %I:%M %p %Z'):
    if dt is None:
        return ''
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(ZoneInfo(tz_name)).strftime(fmt)


def format_user_tz(dt, fmt='%Y-%m-%d'):
    return format_in_tz(dt, get_user_timezone(), fmt)


def format_user_date(dt):
    if dt is None:
        return ''
    tz_name = get_user_timezone()
    locale_str = get_user_locale()
    try:
        dt_tz = dt.replace(tzinfo=timezone.utc).astimezone(ZoneInfo(tz_name))
        return babel_format_datetime(dt_tz, format='medium', locale=locale_str)
    except Exception:
        return format_in_tz(dt, tz_name, '%d-%m-%Y %I:%M %p')


def now_in_tz(tz_name):
    return datetime.now(ZoneInfo(tz_name))


def now_user_tz():
    return now_in_tz(get_user_timezone())


def get_user_email():
    return session.get('user_info', {}).get('email')


def parse_email_date(date_str):
    if not date_str:
        return None
    try:
        parsed = datetime.fromisoformat(date_str.replace('Z', '+00:00'))
        if parsed.tzinfo is not None:
            return parsed.astimezone(timezone.utc).replace(tzinfo=None)
        return parsed
    except Exception:
        return None


def empty_category_counts():
    return {c: 0 for c in CATEGORIES_ALL}


def sort_category_counts(counts):
    """Category counts ordered most -> fewest for display.

    The plain `sorted(..., key=count, reverse=True)` this replaces left the tie
    order to whatever the input dict happened to be, so categories with equal
    counts -- especially the run of zeros at the end -- came out in a different
    sequence depending on how the counts were built. The client re-sorts the
    same way, and a table whose rows reshuffle on a window change reads as a
    bug even when every number is right.

    Ties break on CATEGORIES_ALL order, which is fixed and shared by both sides.
    """
    order = {c: i for i, c in enumerate(CATEGORIES_ALL)}
    return dict(sorted(counts.items(),
                       key=lambda kv: (-kv[1], order.get(kv[0], len(order)))))


def chart_data_from_counts(counts, labels=None):
    lbl = labels or CHART_LABELS
    # Display labels use 'Not Spam' but the stored counts are keyed 'legitimate'
    label_to_key = {'not spam': 'legitimate'}
    return [int(counts.get(label_to_key.get(l.lower(), l.lower()), 0)) for l in lbl]


def relative_time(dt):
    if dt is None:
        return "N/A"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    secs = (datetime.now(timezone.utc) - dt).total_seconds()
    if secs < 60:
        return "Just now"
    if secs < 3600:
        return f"{int(secs / 60)}m ago"
    if secs < 86400:
        return f"{int(secs / 3600)}h ago"
    return f"{int(secs / 86400)}d ago"


def time_greeting():
    h = now_user_tz().hour
    if 5 <= h < 12:
        return "Good Morning", "🌅"
    if 12 <= h < 17:
        return "Good Afternoon", "☀️"
    if 17 <= h < 21:
        return "Good Evening", "🌆"
    return "Good Night", "🌙"


def risk_level_for_score(score):
    # High starts at 70, matching calculate_urgency_level() in utils/helpers.py.
    # The two scales were 61 (risk) and 70 (urgency), so one email could be
    # reported as "Medium urgency" and "High risk" at the same time. Both now
    # read High 70-100, Medium 41-69, Low 0-40.
    if score >= 70:
        return 'High'
    if score >= 41:
        return 'Medium'
    return 'Low'


def risk_badge_color(level):
    """Bootstrap variant for a risk level.

    Kept even though neither analytics template reads it any more: the
    Inbox Risk Level card that consumed it was removed during the page split, so
    this is now dead. It is a one-line mapping that is likely to be needed again
    if a risk badge is reintroduced, and deleting a public helper is a wider
    change than this task calls for. Flagged rather than silently removed.
    """
    return {'Low': 'success', 'Medium': 'warning', 'High': 'danger'}.get(level, 'secondary')


# ── Template Filters ──────────────────────────────────────────────────────────

@app.context_processor
def inject_request():
    return dict(request=request)


@app.template_filter('utc_to_ist')
def utc_to_ist_filter(dt):
    if dt is None:
        return ''
    return format_user_date(dt)


# ── Timezone / Locale Sync ──────────────────────────────────────────────────

@app.before_request
def sync_timezone_from_cookie():
    tz_cookie = request.cookies.get('tz')
    if tz_cookie:
        tz_val = unquote(tz_cookie)
        try:
            ZoneInfo(tz_val)
            if session.get('timezone') != tz_val:
                session['timezone'] = tz_val
        except Exception:
            pass
    locale_cookie = request.cookies.get('locale')
    if locale_cookie:
        loc_val = unquote(locale_cookie).replace('-', '_')
        if session.get('locale') != loc_val:
            session['locale'] = loc_val


# ── Security Headers ─────────────────────────────────────────────────────────

@app.after_request
def add_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' "
        "https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; style-src 'self' "
        "'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; "
        "img-src 'self' data: https:; font-src 'self' https://cdnjs.cloudflare.com; "
        "connect-src 'self' https://cdnjs.cloudflare.com"
    )
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    return response


# ── Rate Limiting ─────────────────────────────────────────────────────────────

rate_limit_storage = {}
rate_limit_lock = threading.Lock()


def check_rate_limit(ip, endpoint, max_req=DEFAULT_RATE_LIMIT_REQUESTS, window=DEFAULT_RATE_LIMIT_WINDOW, cooldown=False):
    key = f"{ip}:{endpoint}"
    now = datetime.utcnow()
    with rate_limit_lock:
        if key not in rate_limit_storage:
            rate_limit_storage[key] = []
        cutoff = now - timedelta(seconds=window)
        rate_limit_storage[key] = [t for t in rate_limit_storage[key] if t > cutoff]
        if len(rate_limit_storage[key]) >= max_req:
            reset = (now + timedelta(seconds=window)) if cooldown else (min(rate_limit_storage[key]) + timedelta(seconds=window))
            return False, 0, reset
        rate_limit_storage[key].append(now)
        return True, max_req - len(rate_limit_storage[key]), None


def rate_limit(max_req=10, window=60, cooldown=False):
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            ip = request.remote_addr or 'unknown'
            ep = request.endpoint or 'unknown'
            allowed, remaining, reset_time = check_rate_limit(ip, ep, max_req, window, cooldown)
            if not allowed:
                secs = max(int((reset_time - datetime.utcnow()).total_seconds()), 1) if reset_time else window
                resp = jsonify({'error': 'Rate limit exceeded', 'retry_after': secs})
                resp.status_code = 429
                resp.headers['Retry-After'] = str(secs)
                return resp
            resp = f(*args, **kwargs)
            if hasattr(resp, 'headers'):
                resp.headers['X-RateLimit-Remaining'] = str(remaining)
            return resp
        return wrapped
    return decorator


# ── Trusted senders ──────────────────────────────────────────────────────────

# Senders that deliver real infrastructure mail: cloud storage shares, account
# security notices, transactional mail, developer platforms. They are still
# classified by the model, but they are exempt from the reputation penalty,
# because a single bad prediction about Google Drive was enough to blacklist the
# entire sender permanently.
TRUSTED_SENDER_DOMAINS = frozenset({
    'google.com', 'googlemail.com', 'gmail.com', 'googleusercontent.com',
    'microsoft.com', 'microsoftonline.com', 'outlook.com', 'office365.com',
    'live.com', 'hotmail.com', 'sharepoint.com', 'microsoftonline.net',
    'apple.com', 'icloud.com', 'me.com', 'itunes.com',
    'amazon.com', 'amazonaws.com', 'amazon.in',
    'adobe.com', 'atlassian.net', 'slack.com', 'zoom.us', 'dropbox.com',
    'github.com', 'gitlab.com', 'okta.com', 'auth0.com', 'twilio.com',
    'salesforce.com', 'hubspot.com', 'zendesk.com', 'servicenow.com',
    'notion.so', 'asana.com', 'trello.com', 'intercom.io', 'mailchimp.com',
    'sendgrid.net', 'postmarkapp.com', 'stripe.com',
})


def is_trusted_sender(sender_email):
    """True if the sender's domain is known infrastructure mail.

    This suppresses only the *reputation* penalty. It does not override the model
    and it does not suppress the keyword boost, so a genuine phishing message that
    spoofs one of these domains is still scored on its content.
    """
    if not sender_email or '@' not in sender_email:
        return False
    domain = sender_email.rsplit('@', 1)[-1].strip().lower()
    return any(domain == d or domain.endswith('.' + d)
               for d in TRUSTED_SENDER_DOMAINS)


# ── Sender Reputation ─────────────────────────────────────────────────────────

def update_sender_reputation(sender_email, category, urgency_score, db_session=None,
                             model_word_count=None, *, user_email: str):
    """Fold one message into a sender's reputation.

    Scoped to one account. Reputation is built by judging a sender from one
    user's own mail; leaving it shared let one account's scan silently move
    another account's risk scores. user_email is keyword-only and required so
    that a caller cannot forget it and fall back to a global row -- which is
    what previously happened.

    `model_word_count` is the length of the string the classifier actually read.
    When it is below THIN_INPUT_WORDS the message is still counted in
    total_emails -- it really did arrive -- but it never contributes a
    phishing/malware/spam hit, because the model had less text than any row in
    its training set and the class it returned is not evidence.

    Measured case this exists for: two personal messages reading "Hi" and
    "Hello How are you?" were classified phishing at 36% and 91% confidence, and
    drove that sender to 2 hits out of 2 messages, reputation_score 100.0. Two
    four-word messages are not a hostile-sender signal.
    """
    session = db_session or db.session
    thin = (model_word_count is not None and model_word_count < THIN_INPUT_WORDS)
    rep = session.query(SenderReputation).filter_by(
        sender_email=sender_email, user_email=user_email).first()
    if not rep:
        rep = SenderReputation(
            sender_email=sender_email, user_email=user_email,
            reputation_score=0.0, risk_level='Low',
            total_emails=0, phishing_count=0, malware_count=0,
            spam_count=0, high_urgency_count=0,
        )
        session.add(rep)

    if rep.last_seen and rep.total_emails > 0:
        months = (datetime.utcnow() - rep.last_seen).days / 30.0
        # BUG E FIX (part 2): only decay after a real gap. A monthly sender used to be
        # multiplied by 0.95 every message, and int(1 * 0.95) == 0 destroyed every count
        # within ~3 months while total_emails kept growing, so the denominator inflated
        # and the ratio decayed to 0. round() instead of int() also stops 0.4 -> 0.
        if months >= 3:
            decay = max(0.5, 1.0 - 0.05 * months)
            rep.phishing_count = max(0, round(rep.phishing_count * decay))
            rep.malware_count = max(0, round(rep.malware_count * decay))
            rep.spam_count = max(0, round(rep.spam_count * decay))
            rep.high_urgency_count = max(0, round(rep.high_urgency_count * decay))

    rep.total_emails += 1
    if thin:
        # Counted above as delivered, not counted below as hostile.
        pass
    elif category == 'phishing':
        rep.phishing_count += 1
    elif category == 'malware':
        rep.malware_count += 1
    elif category == 'spam':
        rep.spam_count += 1
    if urgency_score >= 70 and not thin:
        rep.high_urgency_count += 1
    rep.last_seen = datetime.utcnow()

    raw = rep.phishing_count * 4 + rep.malware_count * 4 + rep.spam_count * 2 + rep.high_urgency_count
    max_possible = rep.total_emails * 4
    rep.reputation_score = min((raw / max_possible) * 100, 100.0) if max_possible > 0 else 0

    # BUG E FIX (part 1): the old gate was `total_emails >= 3`, so ONE misclassified
    # email in three gave raw=4, max=12, score=33 -> 'Medium' -> a permanent +10 risk
    # on every future email from that sender. That is how real senders such as
    # care@emaila.1mg.com and info@connect.netmeds.com got flagged.
    # Require BOTH a minimum sample and a minimum absolute hit count, so a single
    # misfire can never cross a threshold and a small sample can never look bad.
    MIN_SAMPLES = 10
    MIN_ABS_HITS = 2
    abs_hits = rep.phishing_count + rep.malware_count + rep.spam_count

    if rep.total_emails >= MIN_SAMPLES and abs_hits >= MIN_ABS_HITS:
        if rep.reputation_score < 20:
            rep.risk_level = 'Low'
        elif rep.reputation_score < 50:
            rep.risk_level = 'Medium'
        else:
            rep.risk_level = 'High'
    else:
        rep.risk_level = 'Low'

    return rep.reputation_score, rep.risk_level


def prune_deleted_emails(gmail_client, user_email, session=None):
    """Drop stored rows for mail the user has since deleted.

    THE OBVIOUS VERSION IS WRONG, and the reason matters. The obvious
    implementation deletes every stored row whose id is not in the current
    fetch. Both scan paths call get_recent_emails(max_results=50), so "absent
    from the fetch" overwhelmingly means "older than the newest 50", not
    "deleted" -- that version would silently destroy the user's entire
    history on the first scan that ran.

    So instead of inferring deletion from absence, ask Gmail directly which of
    the ids we actually hold are in Trash, and delete only those. An id that
    Gmail confirms is in Trash is proof; an id we did not fetch is not.

    Returns the number of rows removed. Never raises: a failure here must not
    take down a scan that otherwise succeeded.
    """
    sess = session or db.session
    try:
        trashed = gmail_client.get_trashed_ids()
        # None means the question could not be answered (auth error, network).
        # Pruning on that would be acting on ignorance -- skip entirely.
        if trashed is None:
            logger.warning("Skipping prune: could not list trashed ids from Gmail")
            return 0

        stored_ids = {row[0] for row in sess.query(Email.id)
                      .filter_by(user_email=user_email).all()}
        if not stored_ids:
            return 0

        # Intersect with what we store, so a large Trash cannot widen the delete.
        doomed = stored_ids & trashed
        if not doomed:
            return 0

        removed = 0
        for row in sess.query(Email).filter(
                Email.user_email == user_email,
                Email.id.in_(doomed)).all():
            sess.delete(row)
            removed += 1
        sess.commit()
        logger.info("Pruned %d deleted email(s) no longer in the mailbox for %s",
                    removed, user_email)
        return removed
    except Exception as e:
        sess.rollback()
        logger.warning("Prune of deleted emails failed, keeping stored rows: %s", e)
        return 0


# ── Analysis Service (shared by sync + async) ─────────────────────────────────

def _persist_signal_evidence(session, email_id, user_email, domain_signal,
                             attachment_info):
    """Stage advisory signal rows. The caller's commit writes them atomically."""
    try:
        domain = (domain_signal or {}).get('domain') or ''
        if domain:
            row = DomainReputation.query.filter_by(
                user_email=user_email, domain=domain).first()
            if row is None:
                row = DomainReputation(user_email=user_email, domain=domain)
                session.add(row)
            row.auth_spf = domain_signal.get('spf') or 'none'
            row.auth_dkim = domain_signal.get('dkim') or 'none'
            row.auth_dmarc = domain_signal.get('dmarc') or 'none'
            row.mx = domain_signal.get('mx')
            row.age_days = domain_signal.get('age_days')
            row.received_ips = domain_signal.get('received_ips') or []
            row.domain_boost = int(domain_signal.get('domain_boost') or 0)
            row.status = domain_signal.get('status') or 'unavailable'
            row.reasons = domain_signal.get('reasons') or []
            row.checked_at = datetime.utcnow()
        for finding in (attachment_info or {}).get('findings') or []:
            filename = finding.get('filename')
            if not filename:
                continue
            row = AttachmentScan.query.filter_by(
                user_email=user_email, email_id=email_id,
                filename=filename).first()
            if row is None:
                row = AttachmentScan(user_email=user_email, email_id=email_id,
                                     filename=filename)
                session.add(row)
            row.extension = finding.get('extension')
            row.status = finding.get('status') or 'unavailable'
            row.executable = bool(finding.get('executable'))
            row.script = bool(finding.get('script'))
            row.lure = bool(finding.get('lure'))
            row.signal_boost = int(attachment_info.get('attachment_boost') or 0)
            row.snippet = (attachment_info.get('snippet') or '')[:300]
            classified = next(
                (c for c in (attachment_info.get('classifications') or [])
                 if c.get('filename') == filename), {})
            row.category = classified.get('category')
            row.confidence = classified.get('confidence')
            row.risk_score = classified.get('risk_score')
    except Exception as e:
        logger.warning('Could not stage signal evidence for %r: %s', email_id, e)


def _load_attachment_data(gmail_client, emails):
    """Fetch bytes for supported, bounded attachments.

    shortcut: opt-in via SCAN_ATTACHMENTS; a full-body pipeline should replace
    this per-file GET when scans grow past a few dozen messages.
    """
    for email in emails:
        loaded = []
        for ref in (email.get('attachments') or [])[:5]:
            filename = str(ref.get('filename') or '').lower()
            if not filename.endswith(('.pdf', '.docx', '.txt')):
                continue
            if int(ref.get('size') or 0) > 2_000_000:
                continue
            data = gmail_client.get_attachment(email['id'], ref['attachmentId'])
            if data:
                loaded.append({**ref, 'data': data})
        email['attachments'] = loaded


def _prepare_email_data(emails):
    """Build the model input and the per-email metadata.

    The string handed to the classifier goes through prepare_for_model(), which is
    the same function models/roberta_train.py and models/evaluate.py apply to
    every training row. One definition, so there is no train/serve gap to reason
    about.

    200 words, not the previous 130. The corpus maximum is 137 words and the
    training cap is 150, so 130 was sitting BELOW the training distribution and
    was truncating real body text that the model had been trained to read in
    full. A real Gmail body is 300-600 words; uncapped, it truncates down to its
    unsubscribe footer and classifies worse than the snippet did. 200 is past
    where any body text stops being the message.

    metadata['body'] keeps the FULL uncapped text so the stored record and the UI
    still see everything.
    """
    texts, metadata = [], []
    domain_cache = {}
    # DNS/RDAP per email was adding ~40s to a 70-email scan. Header checks are
    # free, so they always run; network checks are opt-in via SCAN_DOMAIN_INTEL.
    domain_network = os.environ.get('SCAN_DOMAIN_INTEL', '').strip().lower() in (
        '1', 'true', 'yes')
    for i, em in enumerate(emails):
        full_body = em.get('body', '') or em.get('snippet', '')
        subject = em.get('subject', '') or ''
        # The sender goes in here so the classifier sees it, exactly as the
        # trainer saw it in the sender_email column. Same function, same
        # keyword, so train and serve cannot drift apart silently.
        model_text = prepare_for_model(f"{subject} {full_body}".strip(),
                                       sender=em.get('sender'))
        texts.append(model_text)
        # Local signal evidence. Both helpers are neutral on failure, so a
        # missing DNS answer or unreadable file cannot change a verdict here.
        headers = em.get('headers') or []
        domain_signal = analyze_domain(em.get('sender'), headers,
                                       cache=domain_cache, network=domain_network)
        attachment_refs = em.get('attachments') or []
        attachment_findings = (analyze_attachments(attachment_refs)
                               if attachment_refs else
                               {'count': 0, 'scanned': 0, 'findings': [],
                                'snippet': '', 'prepared_text': '',
                                'attachment_boost': 0, 'status': 'empty',
                                'reasons': []})
        # Each readable file is classified through the same predictor as the
        # body. Images have no extracted text, so they stay unclassified.
        attachment_findings['classifications'] = classify_attachments(
            attachment_findings['findings'], predictor=predictor)
        metadata.append({
            'index': i,
            'id': em.get('id', f'email_{i}'),
            'subject': subject or 'No Subject',
            'sender': em.get('sender', 'Unknown'),
            'date': em.get('date', ''),
            'date_obj': parse_email_date(em.get('date', '')),
            'snippet': em.get('snippet', ''),
            'body': full_body,
            'label_ids': em.get('label_ids') or [],
            # The exact string the classifier saw, kept so the thin-input
            # guards below measure the model's input rather than re-deriving a
            # different one from the full body. `body` is uncapped; this is not.
            'model_text': model_text,
            'headers': headers,
            'domain_signal': domain_signal,
            'attachment_findings': attachment_findings,
        })
    return texts, metadata


def _process_single_email(metadata, prediction, user_email, db_session=None,
                          scan_id=None):
    sess = db_session or db.session
    # Local signal evidence is advisory: it is stored, shown and capped, but
    # never decides a category on its own.
    domain_signal = metadata.get('domain_signal') or analyze_domain(
        metadata.get('sender'), metadata.get('headers') or [])
    attachment_info = metadata.get('attachment_findings') or {}
    _persist_signal_evidence(sess, metadata['id'], user_email,
                             domain_signal, attachment_info)
    cat = prediction['category']
    risk_score = prediction['risk_score']
    is_spam = prediction['is_spam']
    risk_level = prediction['risk_level']
    confidence = prediction['confidence']
    category_info = predictor.get_category_info(cat)

    # How much text the classifier actually read. Used by both thin-input
    # guards below. Falls back to the full body if a caller did not supply
    # model_text, so the guards can never silently switch off.
    model_text = metadata.get('model_text')
    if model_text is None:
        # Must pass the sender for the same reason the primary path does: this
        # string is what the thin-input guard measures, and if it differed from
        # the string the classifier actually read, the word count would be
        # measuring a different message.
        model_text = prepare_for_model(
            f"{metadata.get('subject', '')} {metadata.get('body', metadata.get('snippet', ''))}".strip(),
            sender=metadata.get('sender'))
    model_word_count = len(model_text.split())
    thin_input = model_word_count < THIN_INPUT_WORDS

    urgency = calculate_urgency(metadata['subject'], metadata.get('body', metadata['snippet']), metadata['sender'])

    try:
        record = Email.get_or_create(sess, metadata['id'], user_email)
        # Cache invalidation: if a re-scan changed the classification, the
        # cached AI explanation no longer matches — drop it so the next
        # open regenerates it from the fresh prediction.
        if record.ai_explanation and record.category and record.category != cat:
            record.ai_explanation = None
            record.ai_explanation_generated_at = None
        record.subject = str(metadata['subject'])[:500]
        record.sender = str(metadata['sender'])[:255]
        # The body was never written. Every stored row had an empty `body` column
        # even when the fetch produced one, which made it impossible to audit why
        # a message had been classified a certain way. Full text, not the capped
        # model input, so the UI and any review can still read the whole message.
        record.body = str(metadata.get('body') or '')[:20000]
        record.snippet = str(metadata['snippet'])[:1000]
        record.date = metadata.get('date_obj')
        # Persist the labels so a stored row records which mailbox it came from.
        _labels = metadata.get('label_ids') or []
        record.label_ids = ','.join(str(x) for x in _labels[:20])[:255] if _labels else None
        # Stamped every scan, so a re-scan of the same message moves it into the
        # new scope rather than leaving it visible in both.
        record.scan_id = scan_id
        record.category = cat
        record.is_spam = is_spam
        record.risk_score = risk_score
        record.risk_level = risk_level
        record.confidence = confidence
        record.urgency_score = urgency['urgency_score']
        record.urgency_level = urgency['urgency_level']
        record.updated_at = datetime.utcnow()
        record.risk_breakdown = {}
        record.explanation_summary = ""

        record.risk_score = apply_adaptive_keyword_boost(
            metadata['subject'], metadata.get('body', metadata['snippet']), record.risk_score, sess,
            user_email=user_email
        )

        sender_risk = 'Low'
        if metadata['sender']:
            _, sender_risk = update_sender_reputation(
                metadata['sender'], cat, urgency['urgency_score'], sess,
                model_word_count=model_word_count, user_email=user_email)
            # TRUSTED_SENDER: a confirmed legitimate infrastructure sender never gets
            # a reputation penalty. drive-shares-dm-noreply@google.com reached
            # reputation 100.0 / High, which added +20 to every subsequent Drive
            # share even though the model itself was only ~74% confident.
            if is_trusted_sender(metadata['sender']):
                sender_risk = 'Low'
        record.risk_level = risk_level_for_score(record.risk_score)

        # BOOST STACK CAP. The two boosts below used to be applied independently and
        # then summed, so a model that was only 63% certain could be pushed to 100:
        #     "Share request for DS.pdf" -> base 63, keyword +20, sender +20, urgency +20
        # The boosts are now combined into a single penalty with its own ceiling, and
        # the total is clamped so the result stays meaningful.
        matched_kw = get_matched_learned_keywords(metadata['subject'], metadata.get('body', metadata['snippet']), sess, user_email=user_email)
        flags = []
        base_score = risk_score
        ml_score = int(confidence)
        urg_boost = min(urgency['urgency_score'], 30)
        kw_boost = min(record.risk_score - risk_score, 20)
        snd_boost = 0
        domain_boost = min(int(domain_signal.get('domain_boost') or 0), 10)
        attachment_boost = min(int(attachment_info.get('attachment_boost') or 0), 10)

        if confidence > 80:
            flags.append('ml_high_confidence')
        if urgency['urgency_level'] == 'High':
            flags.append('urgency_detected')
        if sender_risk in ['Medium', 'High']:
            flags.append('historical_sender_risk')
            snd_boost = 10 if sender_risk == 'Medium' else 20
        if matched_kw:
            flags.append('learned_keyword_match')
        if domain_boost:
            flags.append('domain_signal')
        if attachment_boost:
            flags.append('attachment_signal')

        # Combined ceiling: at most 20 points of hand-written heuristics, whatever
        # the individual sources claim — signals included. They must not become
        # a second, unchecked boost stack.
        COMBINED_BOOST_CAP = 20
        combined = min(kw_boost + snd_boost + urg_boost + domain_boost
                       + attachment_boost, COMBINED_BOOST_CAP)
        record.risk_score = min(base_score + combined, 100)

        # THIN INPUT CLAMP. Applied last, after the boosts, so nothing can push
        # a weak read past Medium.
        #
        # The model's own base_risk for phishing is 80 and for malware 85, so a
        # confident read scales straight into the High band. On four words of
        # text that number is an extrapolation, not a measurement. Measured:
        # "Hello How are you?" -> phishing 0.91 -> risk 72 / High, and the
        # sender was then recorded as a confirmed phisher.
        #
        # This does NOT refuse to classify and does NOT hide the email. The
        # category is still stored for the audit trail, the risk is still shown,
        # it just cannot raise an alarm on text the model has never seen the
        # length of.
        thin_input_capped = False
        if thin_input and record.risk_score > THIN_INPUT_MAX_RISK:
            thin_input_capped = True
            record.risk_score = THIN_INPUT_MAX_RISK
            # Zeroing `combined` is what keeps the breakdown honest: the block
            # below derives all three components from it, so they come out at
            # zero rather than claiming boosts that no longer applied.
            combined = 0
        # Report the capped total in the breakdown, not the individual raw values,
        # so the breakdown explains the number that was actually stored.
        remaining = combined
        breakdown_domain = min(domain_boost, remaining)
        remaining -= breakdown_domain
        breakdown_attachment = min(attachment_boost, remaining)
        remaining -= breakdown_attachment
        breakdown_kw = min(kw_boost, remaining)
        remaining -= breakdown_kw
        breakdown_snd = min(snd_boost, remaining)
        remaining -= breakdown_snd
        breakdown_urg = remaining
        record.risk_level = risk_level_for_score(record.risk_score)

        if thin_input_capped:
            # Flag before the breakdown is built so the flag appears in it. The
            # human-readable summary is written after generate_explanation_summary
            # below, which would otherwise overwrite anything set here.
            flags.append('thin_input_risk_capped')

        record.risk_breakdown = build_risk_breakdown(
            base_score, ml_score, breakdown_urg, breakdown_kw, breakdown_snd,
            matched_kw, flags,
            domain_boost=breakdown_domain,
            attachment_boost=breakdown_attachment,
            domain_evidence=domain_signal,
            attachment_findings=attachment_info,
        )
        record.explanation_summary = generate_explanation_summary(
            record.risk_breakdown, cat, urgency['urgency_level'],
            metadata['subject'], metadata.get('body', metadata['snippet']), confidence
        )
        if thin_input_capped:
            # Say why the number is lower than the model's own read. Without this
            # the stored risk simply disagrees with the category and nothing on
            # screen explains the gap.
            record.explanation_summary = (
                'This message is only %d words, which is shorter than anything '
                'the model was trained on, so its risk was capped at Medium '
                'instead of being escalated to High. The category shown is the '
                'model\'s read, not a confirmed judgement.'
                % model_word_count)

        if cat in ['phishing', 'malware'] and not thin_input:
            # Gated for the same reason as the reputation counter. A four-word
            # message classified phishing would otherwise teach the system that
            # its words are phishing vocabulary, and those words then boost every
            # future message that contains them. "Hello How are you?" is enough
            # to poison a common-word list.
            cnt = learn_keywords_from_email(metadata['subject'], metadata.get('body', metadata['snippet']), cat, sess, confidence, user_email=user_email)
            if cnt > 0:
                logger.info(f"Learned {cnt} keywords from {cat} email")
        elif cat in ['phishing', 'malware']:
            logger.info(
                f"Skipped keyword learning: {model_word_count} words is below "
                f"THIN_INPUT_WORDS={THIN_INPUT_WORDS}")

        return {
            'id': metadata['id'], 'subject': metadata['subject'], 'sender': metadata['sender'],
            'date': metadata['date'], 'snippet': metadata['snippet'], 'category': cat,
            'category_info': category_info, 'is_spam': is_spam,
            'risk_score': record.risk_score, 'risk_level': record.risk_level,
            'confidence': confidence, 'urgency_score': urgency['urgency_score'],
            'urgency_level': urgency['urgency_level'], 'risk_breakdown': record.risk_breakdown,
            'explanation_summary': record.ai_explanation or record.explanation_summary,
            'spam_probability': confidence if is_spam else max(0, 100 - confidence),
        }
    except Exception as e:
        logger.error(
            f"DB error processing email #{metadata.get('index', '?') + 1} "
            f"subject={metadata.get('subject')!r} sender={metadata.get('sender')!r}: {e}"
        )
        sess.rollback()
        return None


def _ensure_refresh_token(token, user_email):
    if not token.get('refresh_token'):
        store = OAuthStore.query.get(user_email)
        if store and store.refresh_token:
            token['refresh_token'] = store.refresh_token
    return token


# ── Scan scope (date period + how many) ───────────────────────────────────────
# One resolver for both scan paths, so the Start Analysis button and the
# /analyze_emails route can never drift apart on what "the last 7 days, 25
# emails" means.
SCAN_PERIODS = ('7d', '30d', 'month', 'custom')
# No user-facing email count any more. The modal used to offer 10/25/50 and the
# server rejected anything outside that set, which meant "Last 7 days" meant
# "at most 50 of the last 7 days" -- a cap the period label never mentioned.
# Every period now takes everything in its window. This is the runaway guard for
# "all of 2019", not a limit the user chooses.
SCAN_UNCAPPED_MAX = 500
_DATE_RE = re.compile(r'^\d{4}-\d{2}-\d{2}$')


def build_scan_query(period='30d', from_date=None, to_date=None):
    """Turn a period choice into a Gmail search string.

    '-in:trash' is always first and is not optional: the Trash fix must not be
    bypassable by choosing a period, or deleted mail would come back the moment
    a user picked 'Custom'.

    Presets use Gmail's own relative operators rather than dates computed in
    Python. That removes any clock-skew question and makes 'this month' genuinely
    calendar-aware instead of a synonym for 'last 30 days'.

    Custom uses before:<to>+1 day, because Gmail's before: is EXCLUSIVE. Passing
    the user's chosen end date unmodified silently drops messages sent on the
    final day they selected, which is the day people most want to see.
    """
    q = '-in:trash'

    if period == '7d':
        q += ' newer_than:7d'
    elif period == '30d':
        q += ' newer_than:30d'
    elif period == 'month':
        q += ' after:%d/%d/01' % (datetime.utcnow().year, datetime.utcnow().month)
    elif period == 'custom':
        if from_date:
            q += ' after:%s' % from_date
        if to_date:
            try:
                end = datetime.strptime(to_date, '%Y-%m-%d') + timedelta(days=1)
                q += ' before:%s' % end.strftime('%Y/%m/%d')
            except ValueError:
                q += ' before:%s' % to_date
    return q


def validate_scan_scope(data):
    """Return (period, from_date, to_date, max_count, error_message).

    Rejects rather than silently defaulting. A scan that quietly analysed the
    wrong window is worse than one that says so.

    Order matters and was wrong the first time: the count check used to run
    BEFORE the custom branch, so a client sending max_count: null for a custom
    range was resolved to SCAN_UNCAPPED_MAX and then rejected because 500 is not
    one of 10/25/50 -- every custom range 400'd.
    """
    period = (data or {}).get('period', '30d')
    from_date = (data or {}).get('from_date') or None
    to_date = (data or {}).get('to_date') or None

    if period not in SCAN_PERIODS:
        return None, None, None, None, 'Unknown period.'

    if period == 'custom':
        for label, val in (('From', from_date), ('To', to_date)):
            if not val:
                return None, None, None, None, '%s date is required for a custom range.' % label
            if not _DATE_RE.match(val):
                return None, None, None, None, '%s date must look like 2026-09-01.' % label
        if from_date > to_date:
            return None, None, None, None, 'The From date is after the To date.'

    # Every period is uncapped now: the modal no longer offers a count, so the
    # scan always takes every email in the chosen window. SCAN_UNCAPPED_MAX is
    # the runaway guard for "all of 2019", not a user-facing limit.
    return period, from_date, to_date, SCAN_UNCAPPED_MAX, None


def describe_empty_scan(period, from_date=None, to_date=None):
    """Explain an empty result in terms of what the user actually asked for.

    "Inbox appears empty" was wrong twice over: the scan is usually filtered,
    and it does not read the whole inbox. Someone who picks a two-day range and
    sees that message goes looking for missing mail rather than a narrow window.
    """
    if period == 'custom' and from_date and to_date:
        return ('No emails between %s and %s. Deleted mail is never included, so '
                'a narrow range can come back empty. Try a wider range.'
                % (from_date, to_date))
    labels = {'7d': 'the last 7 days', '30d': 'the last 30 days',
              'month': 'this month'}
    window = labels.get(period, 'that period')
    return ('No emails in %s. Deleted mail is never included, so a short '
            'period can come back empty. Try a wider period.' % window)


def run_analysis(user_email, oauth_token, progress_callback=None,
                 period='30d', from_date=None, to_date=None, max_count=50,
                 scan_id=None):
    oauth_token = _ensure_refresh_token(oauth_token, user_email)
    gmail_client = GmailClient(oauth_token)
    # No blanket except here on purpose: GmailFetchError must reach the caller,
    # because this path returned "No emails returned from inbox" for an expired
    # token as well as for a real empty result.
    emails = gmail_client.get_recent_emails(
        max_results=max_count, query=build_scan_query(period, from_date, to_date))

    # Attachment bytes are opt-in: the list scan only returns references, and a
    # per-file GET for every message would slow and rate-limit normal scans.
    if os.environ.get('SCAN_ATTACHMENTS', '').strip().lower() in ('1', 'true', 'yes'):
        _load_attachment_data(gmail_client, emails)

    if not emails:
        return None, describe_empty_scan(period, from_date, to_date)

    # After the empty check on purpose: a Gmail failure returns [] and is
    # indistinguishable from an empty mailbox, so pruning on that path would
    # treat a network blip as a mass deletion.
    prune_deleted_emails(gmail_client, user_email)

    if progress_callback:
        progress_callback(15, f'Fetched {len(emails)} emails. Starting AI analysis...')

    texts, metadata = _prepare_email_data(emails)
    results = []
    cat_counts = empty_category_counts()
    total = len(texts)
    passed = 0
    failed = 0
    logger.info(f"[ANALYSIS] Analyzing {total} emails for {user_email}")
    # 10 -> 32. This does NOT reduce GPU work: predict_batch re-slices whatever
    # it is handed into 16-item chunks, so the number of forward passes is the
    # same either way. What it does reduce is the number of Python round-trips
    # into predict_batch, and with it the number of times the TF-IDF vectoriser
    # re-transforms a slice. Small, real, free.
    BATCH = 32

    for batch_start in range(0, len(texts), BATCH):
        batch_texts = texts[batch_start:batch_start + BATCH]
        batch_meta = metadata[batch_start:batch_start + BATCH]

        try:
            batch_preds = predictor.predict_batch(
                batch_texts,
                domain_boosts=[(m.get('domain_signal') or {}).get('domain_boost', 0)
                               for m in batch_meta],
                attachment_boosts=[(m.get('attachment_findings') or {}).get(
                    'attachment_boost', 0) for m in batch_meta],
            )
        except Exception:
            batch_preds = [predictor.predict_single(t) for t in batch_texts]

        for j, meta in enumerate(batch_meta):
            pred = batch_preds[j]
            i = meta['index']
            if progress_callback:
                pct = 15 + int((i / len(texts)) * 75)
                progress_callback(pct, f'Analyzing email {i+1} of {len(texts)}: {meta["subject"][:40]}...')

            result = _process_single_email(meta, pred, user_email, scan_id=scan_id)
            n = i + 1
            if result:
                results.append(result)
                cat_counts[result['category']] += 1
                passed += 1
                logger.info(f"[ANALYSIS] {n} out of {total} — PASS — {result['category']}")
            else:
                failed += 1
                logger.error(f"[ANALYSIS] {n} out of {total} — FAIL — {pred.get('category', 'unknown')}")
                urg = calculate_urgency(meta['subject'], meta.get('body', meta['snippet']), meta['sender'])
                results.append({
                    'id': meta['id'], 'subject': meta['subject'], 'sender': meta['sender'],
                    'date': meta['date'], 'snippet': meta['snippet'],
                    'category': 'legitimate', 'category_info': predictor.get_category_info('legitimate'),
                    'is_spam': False, 'risk_score': 5, 'risk_level': 'Low',
                    'confidence': 50, 'urgency_score': urg['urgency_score'],
                    'urgency_level': urg['urgency_level'], 'spam_probability': 10,
                })
                cat_counts['legitimate'] += 1

    try:
        db.session.commit()
    except Exception as e:
        logger.error(f"Commit failed: {e}")
        db.session.rollback()

    if progress_callback:
        # The message must not claim success it did not have. `results` contains
        # a fallback dict for every email whose database write failed, so
        # len(results) equals the input count even when nothing was stored --
        # which is how a scan that silently saved nothing still reported
        # "Processed 50 emails".
        if failed:
            progress_callback(
                100,
                'Analysis finished with problems: %d of %d could not be saved '
                '(%d stored). See the server log for the database error.'
                % (failed, total, passed))
        else:
            progress_callback(100, f'Analysis complete! Processed {len(results)} emails.')

    logger.info(f"[ANALYSIS] Complete — {passed} passed, {failed} failed, {total} total")

    return results, None


# ── Async Task Tracking ───────────────────────────────────────────────────────

analysis_tasks = {}
analysis_tasks_lock = threading.Lock()


def _update_task(task_id, progress, status, complete=False, error=None):
    with analysis_tasks_lock:
        if task_id in analysis_tasks:
            analysis_tasks[task_id].update({'progress': progress, 'status': status, 'complete': complete})
            if error:
                analysis_tasks[task_id]['error'] = error


def _run_analysis_bg(task_id, oauth_token, user_email, flask_app,
                     period='30d', from_date=None, to_date=None, max_count=50,
                     scan_id=None):
    class _Cancelled(Exception):
        pass

    def check_cancelled():
        with analysis_tasks_lock:
            return analysis_tasks.get(task_id, {}).get('cancelled', False)

    def progress(pct, msg):
        if check_cancelled():
            raise _Cancelled
        _update_task(task_id, pct, msg)

    try:
        _update_task(task_id, 5, 'Connecting to Gmail...')
        try:
            with flask_app.app_context():
                oauth_token = _ensure_refresh_token(oauth_token, user_email)
            gmail_client = GmailClient(oauth_token)
        except Exception as e:
            _update_task(task_id, 0, 'Failed to connect to Gmail', complete=True, error=str(e))
            return

        _update_task(task_id, 10, 'Fetching emails from inbox...')
        try:
            emails = gmail_client.get_recent_emails(
                max_results=max_count, query=build_scan_query(period, from_date, to_date))
        except GmailFetchError as e:
            err = str(e).lower()
            if 'network' in err or 'connection' in err or 'timeout' in err:
                msg = 'Network error - could not reach Gmail. Check your connection.'
            elif 'auth' in err or 'credential' in err or 'token' in err or 'permission' in err:
                msg = 'Gmail rejected the request - your login has expired. Please log out and log in again.'
            else:
                msg = f'Could not fetch emails from Gmail: {e}'
            _update_task(task_id, 0, msg, complete=True, error=msg)
            return

        if not emails:
            # A query that matched nothing is NOT an empty inbox, and saying so
            # sends the user hunting for a problem they do not have. Name the
            # window that came back empty.
            msg = describe_empty_scan(period, from_date, to_date)
            _update_task(task_id, 0, 'No emails found', complete=True, error=msg)
            return

        # Same placement as the sync path: after the empty check, so a failed
        # fetch can never be read as "the user deleted everything".
        with flask_app.app_context():
            prune_deleted_emails(gmail_client, user_email)

        _update_task(task_id, 15, f'Fetched {len(emails)} emails. Starting AI analysis...')

        texts, metadata_list = _prepare_email_data(emails)
        results = []
        cat_counts = empty_category_counts()
        total = len(texts)
        passed = 0
        failed = 0
        logger.info(f"[ANALYSIS] Analyzing {total} emails for {user_email}")
        BATCH = 32   # matches the sync path; see the note there

        with flask_app.app_context():
            for bs in range(0, len(texts), BATCH):
                if check_cancelled():
                    _update_task(task_id, 0, 'Cancelled by user', complete=True)
                    return

                bt = texts[bs:bs + BATCH]
                bm = metadata_list[bs:bs + BATCH]
                try:
                    bp = predictor.predict_batch(bt)
                except Exception:
                    bp = [predictor.predict_single(t) for t in bt]

                for j, meta in enumerate(bm):
                    i = meta['index']
                    if check_cancelled():
                        _update_task(task_id, 0, 'Cancelled by user', complete=True)
                        return
                    pct = 15 + int((i / len(texts)) * 75)
                    _update_task(task_id, pct, f'Analyzing email {i+1}/{len(texts)}: {meta["subject"][:40]}...')

                    result = _process_single_email(meta, bp[j], user_email, db.session, scan_id=scan_id)
                    n = i + 1
                    if result:
                        results.append(result)
                        cat_counts[result['category']] += 1
                        passed += 1
                        logger.info(f"[ANALYSIS] {n} out of {total} — PASS — {result['category']}")
                    else:
                        failed += 1
                        logger.error(f"[ANALYSIS] {n} out of {total} — FAIL — {bp[j].get('category', 'unknown')}")
                        cat_counts['legitimate'] += 1

            if check_cancelled():
                _update_task(task_id, 0, 'Cancelled by user', complete=True)
                return

            try:
                db.session.commit()
            except Exception as e:
                logger.error(f"BG commit failed: {e}")
                db.session.rollback()

        if failed:
            _update_task(task_id, 100,
                         'Analysis finished with problems: %d of %d could not be '
                         'saved (%d stored). Check the server log.'
                         % (failed, total, passed),
                         complete=True)
        else:
            _update_task(task_id, 100, f'Analysis complete! Processed {len(emails)} emails.', complete=True)
        logger.info(f"[ANALYSIS] Complete — {passed} passed, {failed} failed, {total} total")

    except _Cancelled:
        _update_task(task_id, 0, 'Cancelled by user', complete=True)
    except Exception as e:
        logger.error(f"BG task {task_id} failed: {e}")
        _update_task(task_id, 0, 'Analysis failed', complete=True, error=str(e))


# ── User Model ─────────────────────────────────────────────────────────────────

class User(UserMixin):
    def __init__(self, info):
        self.id = info['email']
        self.email = info['email']
        self.name = info['name']
        self.picture = info.get('picture', '')


@login_manager.user_loader
def load_user(user_id):
    info = session.get('user_info')
    if info and info['email'] == user_id:
        return User(info)
    return None


# ── Auth Routes ───────────────────────────────────────────────────────────────

@app.route('/favicon.ico')
def favicon():
    return send_from_directory(os.path.join(app.root_path, 'static', 'img'), 'favicon.ico', mimetype='image/vnd.microsoft.icon')


@app.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return render_template('index.html')


@app.route('/login')
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return render_template('login.html')


@app.route('/auth/<provider>')
def oauth_login(provider):
    if provider != 'google':
        flash('Invalid provider', 'error')
        return redirect(url_for('login'))
    try:
        nonce = secrets.token_urlsafe(32)
        session['oauth_nonce'] = nonce
        client = oauth.create_client('google')
        scheme = 'https' if request.is_secure or request.headers.get('X-Forwarded-Proto') == 'https' else 'http'
        host = request.headers.get('X-Forwarded-Host') or request.host
        return client.authorize_redirect(f"{scheme}://{host}/callback/{provider}", nonce=nonce, access_type='offline')
    except Exception as e:
        logger.error(f"OAuth error: {e}")
        flash('Unable to connect to Google. Please try again.', 'error')
        return redirect(url_for('login'))


@app.route('/callback/<provider>')
def oauth_callback(provider):
    if provider != 'google':
        flash('Invalid provider', 'error')
        return redirect(url_for('login'))
    try:
        client = oauth.create_client('google')
        token = client.authorize_access_token()
        cfg_app = config[_flask_env]
        token['client_id'] = cfg_app.GOOGLE_CLIENT_ID
        token['client_secret'] = cfg_app.GOOGLE_CLIENT_SECRET
        token['token_uri'] = 'https://oauth2.googleapis.com/token'
        resp = client.get('https://www.googleapis.com/oauth2/v2/userinfo', token=token)
        resp.raise_for_status()
        user_info = resp.json()
        if user_info and user_info.get('email'):
            email_addr = user_info['email']
            rt = token.get('refresh_token')
            if rt:
                store = OAuthStore.query.get(email_addr)
                if store:
                    store.refresh_token = rt
                else:
                    db.session.add(OAuthStore(user_email=email_addr, refresh_token=rt))
                db.session.commit()
            session['user_info'] = user_info
            session['oauth_token'] = token
            login_user(User(user_info), remember=True)
            flash(f'Welcome, {user_info.get("name", "User")}!', 'success')
            return redirect(url_for('dashboard'))
        flash('Authentication failed.', 'error')
    except Exception as e:
        logger.error(f"OAuth callback error: {e}")
        flash('Authentication failed. Please try again.', 'error')
    return redirect(url_for('login'))


@app.route('/logout')
@login_required
def logout():
    name = current_user.name if current_user else 'User'
    greeting, emoji = time_greeting()
    hour = now_user_tz().hour
    if 5 <= hour < 12:
        msgs = [f"Goodbye {name}! Have a productive morning!", f"See you later {name}! Enjoy your morning!"]
    elif 12 <= hour < 17:
        msgs = [f"Goodbye {name}! Have a wonderful afternoon!", f"See you {name}! Enjoy the rest of your day!"]
    elif 17 <= hour < 21:
        msgs = [f"Goodbye {name}! Have a relaxing evening!", f"See you {name}! Enjoy your evening!"]
    else:
        msgs = [f"Goodnight {name}! Sweet dreams!", f"Goodbye {name}! Have a restful night!"]

    import random
    logout_user()
    session.clear()
    flash(random.choice(msgs), 'info')
    return redirect(url_for('index'))


# ── Dashboard ─────────────────────────────────────────────────────────────────

def _ollama_status():
    """Check the local Ollama HTTP endpoint. No start, no model download."""
    try:
        response = requests.get(
            os.environ.get('OLLAMA_BASE_URL', 'http://localhost:11434').rstrip('/')
            + '/api/tags', timeout=2)
        return 'ready' if response.status_code == 200 else 'offline'
    except Exception:
        return 'offline'


def _build_service_status():
    """Measured service state only; no invented uptime or performance numbers."""
    gmail = last_fetch_status()
    return {
        'ollama': _ollama_status(),
        'gmail': 'throttled' if gmail['throttled'] else 'ready',
        'retry_after': int(gmail['retry_after'] or 0),
        'failed': int(gmail['failed'] or 0),
    }


@app.route('/dashboard')
@login_required
def dashboard():
    greeting, emoji = time_greeting()
    now = now_user_tz()
    locale_str = get_user_locale()
    try:
        current_time = babel_format_time(now, format='short', locale=locale_str)
        current_date = babel_format_date(now, format='full', locale=locale_str)
    except Exception:
        current_time = now.strftime('%I:%M %p')
        current_date = now.strftime('%A, %B %d, %Y')
    return render_template('dashboard.html', user=current_user, greeting=greeting,
                           greeting_emoji=emoji,
                           current_time=current_time, current_date=current_date,
                           service_status=_build_service_status())


# ── Analytics ─────────────────────────────────────────────────────────────────

def _build_analytics_payload(user_email, window):
    """Everything the Analytics page renders, for one display window.

    One function for both the full page and the fragment route, so the two cannot
    disagree -- the failure mode that produced the original "Analytics said 50,
    Results said 500" bug this file already carries a comment about.

    Returns (payload, error). error is None, 'no_scan' (nothing analysed at all)
    or 'no_data' (the chosen window is empty).
    """
    if window not in ANALYTICS_WINDOWS:
        window = DEFAULT_ANALYTICS_WINDOW
    win = ANALYTICS_WINDOWS[window]
    start = window_start_local(window)

    if window == 'scan':
        scan_id, scan_scope = resolve_scan(user_email)
        if not scan_id:
            return None, 'no_scan'
        q = Email.query.filter_by(user_email=user_email, scan_id=scan_id)
    else:
        # Date windows cut across scans. Dedupe by Email.id keeping the freshest
        # row, because the same Gmail message can be stored under more than one
        # scan_id once someone re-scans -- filtering on date alone would then
        # count it twice and Analytics would disagree with the Results page on
        # the same underlying mail.
        q = Email.query.filter(Email.user_email == user_email,
                               Email.date.isnot(None),
                               Email.date >= start)
        scan_scope = None

    all_rows = q.order_by(Email.updated_at.desc()).all()
    recent = {}
    for e in all_rows:
        if e.id not in recent:
            recent[e.id] = e
    recent = list(recent.values())

    if not recent:
        if window == 'scan':
            return None, 'no_scan'
        return None, 'no_data'

    cat_counts = empty_category_counts()
    for e in recent:
        if e.category in cat_counts:
            cat_counts[e.category] += 1

    # Divide by ALL rows, not just the ones carrying a score. This filtered
    # out rows with a NULL/0 urgency_score, so on the current scan it
    # averaged 42 emails and reported 23.9 while the true mean over all 94
    # is 10.7 -- more than double. A missing score is a zero for a mean,
    # otherwise the average describes only the subset that happened to
    # score, which is not what the card claims.
    avg_urgency = (round(sum(e.urgency_score or 0 for e in recent) / len(recent), 1)
                   if recent else 0)
    # Read the STORED urgency_level rather than re-deciding "High" with a
    # second cutoff. This used >= 70 while the stored level came from
    # calculate_urgency_level(), which called High at 61 -- so an email
    # scoring 61-69 was labelled High on the results page and dropped here.
    # The level is already computed and stored, so read it. Both scales are
    # now High >= 70 / Medium 41-69 / Low 0-40.
    high_urgency = sum(1 for e in recent if e.urgency_level == 'High')

    # Top 5 over the windowed set. It used to apply its own 7-day filter
    # inside a scan-wide list, which made the label and the data two different
    # things; the window is now the single place that decides scope.
    top5 = sorted([e for e in recent if e.urgency_score],
                  key=lambda e: e.urgency_score, reverse=True)[:5]
    top5_data = [{
        'id': e.id, 'subject': e.subject, 'sender': e.sender,
        'date': format_user_date(e.date), 'category': e.category,
        'urgency_score': e.urgency_score or 0, 'urgency_level': e.urgency_level,
        'date_utc': (e.date.isoformat() + 'Z') if e.date else '',
        # Display label + colour so the template and the client never re-derive
        # the 'legitimate' -> 'Not Spam' mapping and risk disagreeing.
        'category_label': CATEGORY_DISPLAY_NAMES.get(e.category, e.category),
        'category_color': CATEGORY_HEX.get(e.category, '#888888'),
        # Icon too, from the same _cat_meta() map the results page uses, so the
        # category marker in this table is the same glyph the rest of the app
        # shows rather than a third hand-maintained mapping.
        'category_icon': CATEGORY_ICONS.get(e.category, 'fa-circle'),
    } for e in top5]

    # Per-band counts, used ONLY to dim the empty bands in the risk-chart legend
    # (the Low / Medium / High key under "Inbox Risk Score"). Bands with nothing
    # in them are dimmed, exactly as a category with a count of 0 is dimmed in
    # the other legends -- otherwise the key advertises a range that has no mail
    # in it and the reader cannot tell which bands are in play.
    #
    # These are counts over ALL mail in the window, which is why this is not the
    # aggregate "Risk Distribution" card that was removed earlier for
    # duplicating the Threat Console's severity chart. No card is drawn from
    # these numbers; they only decide which legend entries look muted.
    #
    # Counted over DAYS, not emails -- see the block below risk_trend_values,
    # which is where the real computation now lives. Keeping it there is the
    # whole fix: the key then counts exactly what the line draws.
    # Bands match risk_level_for_score() at app.py:405.

    # The trend chart buckets follow the window. It was hardcoded to 7 days,
    # so a 30-day selection would have drawn a 7-day chart under a 30-day
    # heading -- the same "label and data disagree" bug as the Top 5 one above.
    # 'Last Scan' is measured from the data for the same reason: the Threat
    # Console already derives its span that way, and two pages resolving the
    # same window differently is how these two drifted apart in the first place.
    today_tz_str = format_user_tz(datetime.utcnow(), '%Y-%m-%d')
    today_tz_dt = datetime.strptime(today_tz_str, '%Y-%m-%d')
    if window == 'scan':
        n_days = _scan_span_days(recent, today_tz_dt)
    else:
        n_days = win['days']
    dates = [(today_tz_dt - timedelta(days=n_days - 1 - i)).strftime('%Y-%m-%d')
             for i in range(n_days)]
    daily_risk = {d: {'total': 0, 'count': 0} for d in dates}
    for e in recent:
        if e.date:
            dk = format_user_tz(e.date, '%Y-%m-%d')
            if dk in daily_risk:
                daily_risk[dk]['total'] += e.risk_score
                daily_risk[dk]['count'] += 1
    risk_trend_values = [round(daily_risk[d]['total'] / daily_risk[d]['count'], 1)
                         if daily_risk[d]['count'] > 0 else 0 for d in dates]

    # Risk band counts, counted over the SAME daily averages the line above
    # plots -- not over individual emails.
    #
    # This was the source of a legend that contradicted its own chart. The old
    # code summed per-email risk_score, so a window could read "Medium (41-69)
    # 2" while the plotted line never once left the Low band. Real case, the
    # 7-day window: one email scored 47 and another 46, both inside 41-69, but
    # those two sat in days of 5 and 3 emails whose averages were 27.0 and 21.0.
    # The line was right and the key was wrong, because they were counting
    # different units.
    #
    # Deriving both from risk_trend_values is the actual fix: there is now one
    # array, and the key cannot drift from the line no matter how the bucketing
    # changes. Days with no mail plot as 0 and are therefore counted as Low,
    # which is what the chart already shows -- no separate empty-day rule.
    risk_band_counts = {
        'low': sum(1 for v in risk_trend_values if 0 <= v <= 40),
        'medium': sum(1 for v in risk_trend_values if 41 <= v <= 69),
        'high': sum(1 for v in risk_trend_values if 70 <= v <= 100),
    }

    # Volume over time, split by category -- the "how much mail, of what kind"
    # question the two existing charts never answer (they show composition as a
    # total and risk as a daily average).
    #
    # Built from the SAME per-day loop as the risk series above, so it is one
    # pass over the windowed rows, not a second query, and the two charts always
    # span exactly the same dates. Zero-count days are kept as 0 rather than
    # dropped, matching the risk line's treatment.
    #
    # The ordering is the point: categories are emitted heaviest-first and
    # Chart.js stacks the FIRST dataset at the bottom, so the dominant category
    # sits on the baseline where it is easiest to read and the thin threat
    # categories stack visibly on top instead of being buried mid-column.
    #
    # The keys are DISPLAY labels, not raw category keys, and that is load
    # bearing. The template's CAT / CAT_META maps and the breakdown table are all
    # keyed by display label ('Not Spam', not 'legitimate'), so keying the volume
    # series by the raw key made every bar fall through to the '#888' fallback and
    # every legend entry render a grey fa-circle. Same values, wrong key.
    _vol = {d: {} for d in dates}
    for e in recent:
        if e.date:
            dk = format_user_tz(e.date, '%Y-%m-%d')
            if dk in _vol:
                _vol[dk][e.category] = _vol[dk].get(e.category, 0) + 1
    _vol_totals = {c: 0 for c in cat_counts}
    for d in dates:
        for c, n in _vol[d].items():
            _vol_totals[c] = _vol_totals.get(c, 0) + n
    # Sort on the raw totals, then translate, so the heaviest-first order is
    # unaffected by the label change.
    #
    # The counts MUST be read with the raw key and the output key translated
    # only at the end. Iterating the already-translated list here looks the part
    # and silently yields all zeros -- `_vol` is keyed by raw category, so a
    # display label finds nothing. That is exactly what happened the first time
    # this was written: an empty chart with a plausible-looking legend.
    _raw_order = sorted(_vol_totals, key=lambda c: (-_vol_totals[c], c))
    _vol_order = [CATEGORY_DISPLAY_NAMES.get(c, c) for c in _raw_order]
    volume_by_category = {
        CATEGORY_DISPLAY_NAMES.get(c, c): [_vol[d].get(c, 0) for d in dates]
        for c in _raw_order
    }

    raw_risk = cat_counts['phishing'] * 3 + cat_counts['malware'] * 3 + cat_counts['spam'] * 2 + high_urgency
    max_possible = len(recent) * 3
    risk_pct = round((raw_risk / max_possible * 100), 1) if max_possible > 0 else 0
    rlevel = risk_level_for_score(risk_pct)

    latest_update = max(e.updated_at for e in recent if e.updated_at)

    # Coverage notice: a date window is a DISPLAY choice, not a scan command.
    # Picking 30 days after a 7-day scan does not fetch more mail. If the account
    # holds no mail older than the window's start, the 30-day view is showing
    # whatever the 7-day scan collected under a 30-day heading -- say so rather
    # than let the number pass as a 30-day measurement.
    #
    # Direction matters: the gap is when data starts AFTER the window opens
    # (data_start > start), i.e. the beginning of the window is unbacked. Data
    # reaching back FURTHER than the window is normal and must stay silent.
    #
    # data_start is the oldest email this account holds ANYWHERE, not the oldest
    # inside `recent` -- `recent` is already filtered to date >= start, so
    # comparing it against start was dead code that could never fire.
    data_start = None
    if window != 'scan':
        data_start = (db.session.query(db.func.min(Email.date))
                      .filter(Email.user_email == user_email,
                              Email.date.isnot(None))
                      .scalar())
    else:
        # The scan window's coverage IS the scan, so its oldest row is the floor.
        data_start = min((e.date for e in recent if e.date), default=None)

    coverage_notice = None
    if start is not None and data_start is not None and data_start > start:
        gap_days = (data_start - start).days
        coverage_notice = (
            'Analysis starts %s, so the first %d day%s of this %s window %s no '
            'analysed mail. Run a %s scan to cover the full period.'
            % (format_user_date(data_start), gap_days,
               '' if gap_days == 1 else 's', win['label'].lower(),
               'has' if gap_days == 1 else 'have',
               win['label'].lower()))

    payload = {
        'total_count': len(recent), 'avg_urgency': avg_urgency,
        'high_urgency_count': high_urgency,
        'category_counts': sort_category_counts(cat_counts),
        # Canonical tie-break order, so the client can reproduce this sort
        # exactly instead of relying on JSON key order.
        'category_order': CATEGORIES_ALL,
        'top_5_high_urgency': top5_data,
        'top_urgency_window_label': win['label'],
        'chart_labels': CHART_LABELS_ALT,
        'chart_data': chart_data_from_counts(cat_counts, CHART_LABELS_ALT),
        'risk_percentage': round(risk_pct, 1), 'risk_level': rlevel,
        # Threat count, matching what the Threat Console reports, so "how many
        # threats" has one answer in the app. The percentage above is the single
        # risk figure -- the Threat Console's old second percentage is gone.
        'threats_found': (cat_counts['phishing'] + cat_counts['malware']
                          + cat_counts['spam']),
        # "Safe" counts Not Spam ONLY. It previously added Newsletter, which made the
        # card claim 17 safe when only 9 were genuinely Not Spam -- a newsletter
        # is bulk mail someone subscribed to, not personal mail that arrived
        # safely. Promotion was already excluded on the same reasoning.
        'safe_count': cat_counts['legitimate'],
        'safe_pct': (round(cat_counts['legitimate'] / len(recent) * 100, 1)
                     if recent else 0.0),
        'risk_trend_dates': dates, 'risk_trend_values': risk_trend_values,
        'risk_band_counts': risk_band_counts,
        # Volume series, heaviest category first (see the block that builds it).
        'volume_dates': dates,
        'volume_categories': _vol_order,
        'volume_by_category': volume_by_category,
        'last_scan_time': format_user_date(latest_update),
        'last_scan_time_utc': latest_update.isoformat() + 'Z',
        'scope_label': describe_scope(scan_scope),
        'window': window,
        'window_label': win['label'],
        'covered_from': format_user_date(data_start) if data_start else None,
        'coverage_notice': coverage_notice,
    }
    return payload, None


def _empty_analytics_payload(window):
    """A complete analytics payload describing a window that holds no mail.

    Both routes used to answer an empty window by redirecting to the DEFAULT
    window. That is worse than showing an empty page: the reader asked for
    "Last 7 Days", was silently handed "Last Scan", and the numbers under the
    heading were not the ones they selected. An empty window now renders as an
    empty window -- same heading, same pill active, zeroed cards, and the page's
    empty states explaining that nothing was analysed for that period.
    """
    win = ANALYTICS_WINDOWS[window]
    cats = empty_category_counts()
    return {
        'total_count': 0, 'avg_urgency': 0, 'high_urgency_count': 0,
        'category_counts': sort_category_counts(cats),
        'category_order': CATEGORIES_ALL,
        'top_5_high_urgency': [], 'top_urgency_window_label': win['label'],
        'chart_labels': CHART_LABELS_ALT,
        'chart_data': chart_data_from_counts(cats, CHART_LABELS_ALT),
        'risk_percentage': 0.0, 'risk_level': 'Low',
        'threats_found': 0, 'safe_count': 0, 'safe_pct': 0.0,
        'risk_trend_dates': [], 'risk_trend_values': [],
        'risk_band_counts': {'low': 0, 'medium': 0, 'high': 0},
        # Volume series has no rows to place, so it is empty rather than a run
        # of zeroes -- the card shows its empty state instead of a flat baseline.
        'volume_dates': [], 'volume_categories': [],
        'volume_by_category': {},
        'last_scan_time': '', 'last_scan_time_utc': '',
        'scope_label': None, 'window': window, 'window_label': win['label'],
        'covered_from': None,
        'coverage_notice': None,
    }

def _build_sender_queue(rows):
    """Group stored emails by sender domain for the review queue.

    Only domains seen at least twice are shown; one message is not a repeat.
    """
    groups = {}

    def field(row, name):
        if isinstance(row, dict):
            return row.get(name)
        return getattr(row, name, None)

    for row in rows:
        domain = extract_sender_domain(field(row, 'sender') or '')
        if not domain:
            continue
        group = groups.setdefault(domain, {
            'domain': domain, 'count': 0, 'threat_count': 0,
            'email_ids': set(), 'last_seen': None,
        })
        group['count'] += 1
        if (field(row, 'category') or '') in ('phishing', 'malware', 'spam'):
            group['threat_count'] += 1
        email_id = field(row, 'id')
        if email_id:
            group['email_ids'].add(str(email_id))
        seen = field(row, 'date') or field(row, 'created_at')
        if seen and (not group['last_seen'] or seen > group['last_seen']):
            group['last_seen'] = seen

    queue = []
    for group in groups.values():
        if group['count'] < 2:
            continue
        group['email_ids'] = sorted(group['email_ids'])
        last = group['last_seen']
        group['last_seen'] = last.isoformat() if hasattr(last, 'isoformat') else str(last or '')
        queue.append(group)
    return sorted(queue, key=lambda item: (item['threat_count'], item['count']),
                  reverse=True)


@app.route('/analytics')
@login_required

def analytics():
    user_email = get_user_email()
    if not user_email:
        flash('Please log in to view analytics.', 'error')
        return redirect(url_for('login'))

    requested = request.args.get('w', DEFAULT_ANALYTICS_WINDOW)
    if requested not in ANALYTICS_WINDOWS:
        # Visible rather than silent: a typo'd or hand-edited URL should not
        # quietly render the default window as if that were what was asked for.
        flash("Unknown analytics window '%s'." % requested, 'error')
        return redirect(url_for('analytics', w=DEFAULT_ANALYTICS_WINDOW))

    data, err = _build_analytics_payload(user_email, requested)
    if err == 'no_scan':
        flash('No analysis results found. Please run the analysis first.', 'info')
        return redirect(url_for('dashboard'))
    if err == 'no_data':
        # Render the requested window as empty rather than redirecting to the
        # default -- see _empty_analytics_payload for why.
        data = _empty_analytics_payload(requested)

    stored_rows = Email.query.filter_by(user_email=user_email).all()
    resp = make_response(render_template(
        'analytics.html', analytics=data,
        analytics_windows=ANALYTICS_WINDOWS,
        sender_queue=_build_sender_queue(stored_rows),
        action_write_access=_has_write_access(user_email)))
    resp.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
    return resp


@app.route('/analytics-fragment')
@login_required
def analytics_fragment():
    """The Analytics numbers and chart series, as JSON, for one window.

    Same reason as results_fragment: changing the window used to be a full page
    navigation. The client fetches this and swaps the cards and charts in place.
    The buttons remain real hrefs underneath, so if fetch() is blocked or this
    route fails the browser navigates normally and the page still works.

    JSON rather than HTML so the client never parses anything; every value the
    template renders is either a number, a string, or a list of those.
    """
    user_email = get_user_email()
    if not user_email:
        return jsonify({'error': 'not_authenticated'}), 401

    window = request.args.get('w', DEFAULT_ANALYTICS_WINDOW)
    if window not in ANALYTICS_WINDOWS:
        return jsonify({'error': 'unknown_window'}), 400

    data, err = _build_analytics_payload(user_email, window)
    if err == 'no_scan':
        return jsonify({'error': 'no_scan'}), 409
    if err == 'no_data':
        return jsonify({'error': 'no_data',
                        'window_label': ANALYTICS_WINDOWS[window]['label']}), 409

    return jsonify(data)


# ── Threat Console ─────────────────────────────────────────────────────────────

@app.route('/admin/threat-console')
@login_required
def threat_console_legacy():
    """Old address for the threat console, kept so bookmarks do not 404.

    Deliberately a redirect rather than a second rule on the view itself: with
    two @app.route lines on one function, url_for() resolves to whichever rule
    registered first, which is the admin path -- so the nav link would keep
    pointing at /admin and the rename would never take effect.
    """
    return redirect(url_for('threat_console'))


# ── Threat Console ─────────────────────────────────────────────────────────────
#
# Scope split with Inbox Analytics:
#   Inbox Analytics  -> "what is in my inbox?"   all six categories
#   Threat Console   -> "what tried to get in?"  phishing / malware / spam only
#
# Neither page now draws the same chart, and "risk" is computed in exactly one
# place (Inbox Analytics). This page deliberately reports COUNTS rather than a
# percentage: a risk rate over a threat-free denominator reads 0% whether the
# user received 94 emails or 3, so it carries no information here.

THREAT_TREND_SERIES = ('Phishing', 'Malware', 'Spam')
THREAT_SEVERITY_BANDS = ('70-100', '41-69', '0-40')


def _scan_span_days(rows, today):
    """How many days the 'Last Scan' axis must cover to hold the scanned mail.

    'Last Scan' has no fixed length: it covers whatever the scan returned. Both
    pages used to hardcode 7 here, so a scan holding an older threat drew EMPTY
    charts directly above a table listing that same threat -- count and charts
    disagreeing, which is the exact defect this split was meant to remove.

    Derived from the rows so the axis always contains every row the page counts.
    Deliberately UNCAPPED. An earlier revision clamped this to 90 days to keep
    the chart readable, which reintroduced the same disagreement in the other
    direction: a 150-day scan reported 3 threats while the charts plotted 1,
    because two threats predated the clamp. Readability is handled in the chart
    options (maxTicksLimit hides labels, not data); silently dropping data to
    make an axis prettier is not a trade worth making.

    The axis is empty-data-cheap -- a key with a zero count per day -- so a long
    span costs a little memory and nothing else.
    """
    stamped = [format_user_tz(r.date, '%Y-%m-%d') for r in rows if r.date]
    if not stamped:
        return 7
    try:
        oldest = datetime.strptime(min(stamped), '%Y-%m-%d')
    except ValueError:
        return 7
    return max(7, (today - oldest).days + 1)


def _threat_date_axis(start, span):
    """Day keys for the trend charts, oldest first.

    `span` is resolved by the caller -- see _scan_span_days for why 'Last Scan'
    cannot use a fixed number of days.
    """
    today = datetime.strptime(format_user_tz(datetime.utcnow(), '%Y-%m-%d'),
                              '%Y-%m-%d')
    span = span or 7
    return [(today - timedelta(days=span - 1 - i)).strftime('%Y-%m-%d')
            for i in range(span)]


def _build_threat_payload(user_email, window):
    """Threat Console data for one window. Returns (payload, error).

    error is None, 'no_scan' (nothing analysed at all) or 'no_data' (the chosen
    window holds nothing).

    Windowing mirrors _build_analytics_payload exactly -- same vocabulary, same
    dedupe by Email.id, same coverage rule -- so the two pages cannot drift the
    way their two risk formulas already had.
    """
    if window not in WINDOW_KINDS:
        window = DEFAULT_WINDOW
    win = ANALYTICS_WINDOWS[window]
    start = window_start_local(window)

    if window == 'scan':
        scan_id, scan_scope = resolve_scan(user_email)
        if not scan_id:
            return None, 'no_scan'
        rows = Email.query.filter_by(user_email=user_email, scan_id=scan_id).all()
    else:
        scan_scope = None
        rows = (Email.query
                .filter(Email.user_email == user_email,
                        Email.date.isnot(None),
                        Email.date >= start)
                .order_by(Email.updated_at.desc()).all())

    # The same Gmail message can be stored under more than one scan_id once the
    # user re-scans; dedupe on the freshest row or a date window would count it
    # twice.
    deduped = {}
    for e in rows:
        deduped.setdefault(e.id, e)
    rows = list(deduped.values())

    if not rows:
        return None, 'no_data'

    # Only threats reach this page. The old route showed every category here,
    # which meant a page titled "Threat Console" listed newsletters.
    threats = [e for e in rows if e.category in THREAT_CATEGORIES]

    counts = {c: 0 for c in THREAT_CATEGORIES}
    for e in threats:
        counts[e.category] += 1
    total_threats = len(threats)

    # Threat counts per day. The scan window has no fixed length, so its span is
    # measured from the data -- otherwise a threat older than 7 days would be
    # counted in the KPI and the table but missing from both charts.
    today = datetime.strptime(format_user_tz(datetime.utcnow(), '%Y-%m-%d'),
                              '%Y-%m-%d')
    span = win['days'] or _scan_span_days(rows, today)
    axis = _threat_date_axis(start, span)
    per_day = {d: {c: 0 for c in THREAT_CATEGORIES} for d in axis}
    for e in threats:
        if not e.date:
            continue
        dk = format_user_tz(e.date, '%Y-%m-%d')
        if dk in per_day:
            per_day[dk][e.category] += 1

    trend_data = {
        'Phishing': [per_day[d]['phishing'] for d in axis],
        'Malware': [per_day[d]['malware'] for d in axis],
        'Spam': [per_day[d]['spam'] for d in axis],
    }

    # Severity bands over the same axis. Bands match risk_level_for_score():
    # High 70-100, Medium 41-69, Low 0-40.
    sev = {d: {b: 0 for b in THREAT_SEVERITY_BANDS} for d in axis}
    for e in threats:
        if not e.date or e.risk_score is None:
            continue
        dk = format_user_tz(e.date, '%Y-%m-%d')
        if dk not in sev:
            continue
        band = ('0-40' if e.risk_score <= 40
                else '41-69' if e.risk_score <= 69 else '70-100')
        sev[dk][band] += 1
    severity_data = {b: [sev[d][b] for d in axis] for b in THREAT_SEVERITY_BANDS}

    # Highest risk first, not merely most recent: a three-day-old phishing email
    # is more worth a user's attention than today's newsletter, and this list is
    # the page's call to action.
    ranked = sorted(threats,
                    key=lambda e: (-(e.risk_score or 0),
                                   e.date if e.date else datetime.min),
                    reverse=False)[:30]
    ranked = [e for e in ranked if e.date is not None] or threats[:30]
    timeline = [{
        'id': e.id,
        'subject': ((e.subject or '')[:40]
                    + ('...' if e.subject and len(e.subject) > 40 else '')),
        'sender': ((e.sender or '')[:30]
                   + ('...' if e.sender and len(e.sender) > 30 else '')),
        'category': e.category,
        # Per-category glyph and colour from the app's own maps, so the TYPE
        # column shows a skull for Phishing and a virus for Malware instead of
        # one generic tag for everything -- and matches the legend and the KPI
        # tile for the same category.
        'category_icon': CATEGORY_ICONS.get(e.category, 'fa-circle'),
        'category_color': CATEGORY_HEX.get(e.category, '#888888'),
        'risk_score': e.risk_score or 0,
        'risk_level': e.risk_level,
        'urgency_level': e.urgency_level,
        'received_at': format_user_date(e.date),
        'received_at_relative': relative_time(e.date),
    } for e in ranked]

    # Coverage: warn when the window opens before the account holds any mail at
    # all, so a 30-day selection over 7 days of data is not read as a 30-day
    # measurement. Same direction as Inbox Analytics (data must start AFTER the
    # window opens for this to mean anything).
    data_start = None
    if window != 'scan':
        data_start = (db.session.query(db.func.min(Email.date))
                      .filter(Email.user_email == user_email,
                              Email.date.isnot(None))
                      .scalar())
    else:
        data_start = min((e.date for e in rows if e.date), default=None)

    coverage_notice = None
    if start is not None and data_start is not None and data_start > start:
        gap = (data_start - start).days
        coverage_notice = (
            'No analysed mail before %s, so the first %d day%s of this %s window '
            '%s no data. Run a %s scan to cover the full period.'
            % (format_user_date(data_start), gap,
               '' if gap == 1 else 's', win['label'].lower(),
               'has' if gap == 1 else 'have', win['label'].lower()))

    latest = max((e.updated_at for e in rows if e.updated_at), default=None)

    payload = {
        'total_threats': total_threats,
        'total_phishing': counts['phishing'],
        'total_malware': counts['malware'],
        'total_spam': counts['spam'],
        'emails_in_window': len(rows),
        'trend_dates': axis,
        'trend_data': trend_data,
        'trend_series': list(THREAT_TREND_SERIES),
        'severity_dates': axis,
        'severity_data': severity_data,
        'severity_bands': list(THREAT_SEVERITY_BANDS),
        'threat_timeline': timeline,
        'window': window,
        'window_label': win['label'],
        'scope_label': describe_scope(scan_scope),
        'coverage_notice': coverage_notice,
        'covered_from': format_user_date(data_start) if data_start else None,
        'last_scan_time': format_user_date(latest) if latest else 'N/A',
        'last_scan_time_utc': latest.isoformat() + 'Z' if latest else None,
    }
    return payload, None


def _empty_threat_payload(window):
    """A complete threat payload for a window that contains no mail at all.

    The zero-threat case (a window full of mail, none of it threatening) is a
    DIFFERENT state and still returns a real payload with a populated axis --
    it has genuine data to show. This one is for a window with nothing in it.

    Rendered rather than redirected, so the reader keeps the window they asked
    for and gets an explanation instead of a silent switch to another period.
    """
    win = ANALYTICS_WINDOWS[window]
    return {
        'total_threats': 0, 'total_phishing': 0, 'total_malware': 0,
        'total_spam': 0, 'emails_in_window': 0,
        'trend_dates': [], 'trend_data': {},
        'trend_series': list(THREAT_TREND_SERIES),
        'severity_dates': [], 'severity_data': {},
        'severity_bands': list(THREAT_SEVERITY_BANDS),
        'threat_timeline': [],
        'window': window, 'window_label': win['label'],
        'scope_label': None, 'coverage_notice': None, 'covered_from': None,
        'last_scan_time': 'N/A', 'last_scan_time_utc': None,
    }


@app.route('/threat-console')
@login_required
def threat_console():
    # There is no admin role in this app. This page was always scoped to the
    # signed-in user by the filter_by below; only the /admin/ prefix implied
    # otherwise. Canonical address is /threat-console.
    user_email = get_user_email()
    if not user_email:
        flash('Session expired. Please login first.', 'error')
        return redirect(url_for('login'))

    window = request.args.get('w', DEFAULT_WINDOW)
    if window not in WINDOW_KINDS:
        flash("Unknown period '%s'. Showing the last scan." % window, 'error')
        return redirect(url_for('threat_console', w=DEFAULT_WINDOW))

    try:
        data, err = _build_threat_payload(user_email, window)
        if err == 'no_scan':
            flash('No analysis results found. Please run the analysis first.',
                  'error')
            return redirect(url_for('dashboard'))
        if err == 'no_data':
            # Render the requested window as empty. This branch used to re-call
            # _build_threat_payload, get (None, 'no_data') straight back, and so
            # always fell through to a redirect to the default window -- meaning
            # asking for a quiet period showed a different period's threats.
            data = _empty_threat_payload(window)

        resp = make_response(render_template(
            'threat_console.html',
            threat_data=data,
            threat_windows=ANALYTICS_WINDOWS,
            window_kinds=sorted(WINDOW_KINDS)))
        resp.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
        return resp
    except Exception as e:
        flash(f'Error loading threat console: {e}', 'error')
        return redirect(url_for('dashboard'))


@app.route('/threat-console-fragment')
@login_required
def threat_console_fragment():
    """Threat Console numbers and chart series as JSON, for the window swap.

    Same contract as /analytics-fragment: one payload builder serves both the
    full page and this route, so the two cannot disagree.
    """
    user_email = get_user_email()
    if not user_email:
        return jsonify({'error': 'not_authenticated'}), 401

    window = request.args.get('w', DEFAULT_WINDOW)
    if window not in WINDOW_KINDS:
        return jsonify({'error': 'unknown_window'}), 400

    data, err = _build_threat_payload(user_email, window)
    if err:
        return jsonify({'error': err,
                        'window_label': ANALYTICS_WINDOWS[window]['label']}), 409
    return jsonify(data)




# ── Results Page ───────────────────────────────────────────────────────────────

def _email_to_dict(e):
    return {
        'id': e.id, 'subject': e.subject, 'sender': e.sender,
        'date': format_user_tz(e.date, '%d-%m-%Y %I:%M %p'),
        'sortable_date': format_user_tz(e.date, '%Y-%m-%d %H:%M:%S'),
        'date_utc': (e.date.isoformat() + 'Z') if e.date else '',
        'snippet': e.snippet, 'category': e.category,
        'category_info': predictor.get_category_info(e.category) if e.category else None,
        'is_spam': e.is_spam, 'risk_score': e.risk_score or 0, 'risk_level': e.risk_level,
        'confidence': e.confidence or 0.0, 'urgency_score': e.urgency_score or 0,
        'urgency_level': e.urgency_level,
        'risk_breakdown': e.risk_breakdown or {},
        'explanation_summary': e.ai_explanation or e.explanation_summary,
        'spam_probability': e.confidence if e.is_spam else max(0, 100 - (e.confidence or 0)),
    }


def paginate(query, page):
    """Page a query at a fixed 50 rows and clamp out-of-range pages.

    total_pages, page, has_prev and has_next were computed in results_page and
    then never passed to the template, so `{% if total_pages and total_pages > 1 %}`
    was always false and the results page rendered no pagination controls at all.
    A 500-email scan showed its first 50 and nothing else.

    The page size is a constant, not derived from the total. That matters when a
    category filter is active: picking Spam must show all 4 spams on one page,
    not switch the page size because 4 happens to be under some threshold.

    One helper for both read pages so they cannot drift apart again.
    """
    total = query.count()
    size = RESULTS_PER_PAGE
    if total == 0:
        return [], dict(total=0, total_pages=0, page=1, page_size=size,
                        has_prev=False, has_next=False)
    total_pages = max(1, (total + size - 1) // size)
    page = max(1, min(page, total_pages))       # ?page=99 on 2 pages -> page 2
    rows = query.offset((page - 1) * size).limit(size).all()
    return rows, dict(total=total, total_pages=total_pages, page=page,
                      page_size=size, has_prev=page > 1, has_next=page < total_pages)


def resolve_scan(user_email):
    """The scan id to render, and its scope dict.

    Order: the session copy, then the durable scan_sessions row, then the newest
    scan that actually has rows.

    This exists because current_scan_id lived only in the Flask session. Closing
    the browser or opening a new tab discarded it, and /results and /last-scan
    both redirected to the dashboard with "No scan has been run in this session"
    while the emails were still sitting in the database. The session is kept as
    the fast path so a live request never touches this table.

    Returns (scan_id, scope) or (None, None). Rehydrates the session on the way
    out so later code in the same request can keep reading the old key.

    Every candidate is VALIDATED against the emails table. An earlier version
    returned the session's scan_id unchecked, and because re-scans prune older
    rows a session could hold an id that no longer had any emails -- the views
    then took their `if not rows` branch and bounced back to the dashboard even
    though the database was full.
    """
    def _has_rows(sid):
        if not sid:
            return False
        try:
            return Email.query.filter_by(
                user_email=user_email, scan_id=sid).first() is not None
        except Exception:
            db.session.rollback()
            return False

    scan_id = session.get('current_scan_id')
    if scan_id and _has_rows(scan_id):
        return scan_id, session.get('scan_scope')
    # Stale or missing: fall through and re-resolve.

    row = ScanSession.recall(user_email)
    if row is not None:
        session['current_scan_id'] = row.scan_id
        if row.scope_json:
            try:
                session['scan_scope'] = row.to_dict()['scope']
            except Exception:
                pass
        return row.scan_id, session.get('scan_scope')

    # Last resort: the newest scan that actually has rows. This is what makes the
    # pages work at all after a restart, instead of bouncing to the dashboard.
    try:
        newest = (Email.query
                  .filter(Email.user_email == user_email, Email.scan_id.isnot(None))
                  .order_by(Email.updated_at.desc()).first())
    except Exception:
        db.session.rollback()
        newest = None
    if newest is not None and newest.scan_id:
        session['current_scan_id'] = newest.scan_id
        return newest.scan_id, session.get('scan_scope')
    return None, session.get('scan_scope')


def describe_scope(scope):
    """Human label for what the last scan covered, e.g. 'Last 30 days'."""
    if not scope:
        return None
    period = scope.get('period')
    f, t = scope.get('from_date'), scope.get('to_date')
    if period == 'custom' and f and t:
        return 'Custom %s to %s Emails' % (f, t)
    return {'7d': 'Last 7 days Emails', '30d': 'Last 30 days Emails',
            'month': 'This month Emails'}.get(period)


def _build_results_summary(results):
    # The summary must describe the WHOLE scan, never one page of it. It used to
    # be built from the 50 rows currently on screen, which is why a 500-email
    # scan reported "50 Total Emails" and why the numbers would have changed as
    # you paged. Callers now pass every row in the scan.
    if not results:
        return None
    cats = empty_category_counts()
    for r in results:
        if r['category'] in cats:
            cats[r['category']] += 1
    # Threats are counted the way the Threats BUTTON filters them
    # (category in THREAT_CATEGORIES), NOT by the is_spam flag.
    #
    # is_spam is true for every category except legitimate, so counting it put
    # all 273 Promotions and 22 Newsletters inside the Threats total. The card
    # read 315 while clicking Threats listed 20, which made the card look wrong
    # rather than making the two disagree.
    #
    # This drives both the "Threats" card and the "Threat Rate" card, because
    # spam_percentage below derives from the same count. Scoped to the results
    # and last-scan pages: those are the only callers of this function, and
    # results.html is the only reader of these two keys.
    spam_count = sum(1 for r in results
                     if r['category'] in THREAT_CATEGORIES)
    high_risk = sum(1 for r in results if r['risk_score'] >= 70)
    high_urg = sum(1 for r in results if r.get('urgency_level') == 'High')
    med_urg = sum(1 for r in results if r.get('urgency_level') == 'Medium')
    return {
        'total_emails': len(results), 'spam_emails': spam_count,
        'legitimate_emails': cats['legitimate'],
        'spam_percentage': round((spam_count / len(results)) * 100, 2),
        'risk_percentage': round((high_risk / len(results) * 100), 1),
        'chart_labels': CHART_LABELS, 'chart_data': chart_data_from_counts(cats),
        'categories': cats, 'analysis_date': format_user_tz(datetime.utcnow(), '%d-%m-%Y %I:%M %p'),
        'analysis_date_utc': datetime.utcnow().isoformat() + 'Z',
        'processing_time': 0, 'critical_threats': 0, 'high_risk_threats': high_risk,
        'total_threats': high_risk, 'high_urgency_emails': high_urg, 'medium_urgency_emails': med_urg,
    }


@app.route('/results')
@login_required
def results_page():
    user_email = get_user_email()
    if not user_email:
        flash('Please log in to view results.', 'error')
        return redirect(url_for('login'))

    try:
        cat_filter = request.args.get('category', 'all')
        sort_by = request.args.get('sort', 'date')
        page = max(request.args.get('page', 1, type=int), 1)
        # 'all' shows everything ever analysed; anything else shows one scan.
        scope = request.args.get('scope', 'current')
        # The All / Threats / Safe group, now applied server-side. An
        # unrecognised value falls back to 'all' rather than silently
        # returning an empty page.
        view_filter = request.args.get('view', 'all')
        if view_filter not in VIEW_FILTERS:
            view_filter = 'all'

        # TWO QUERIES ON PURPOSE.
        #
        # base_query is scan-scoped but UNFILTERED and backs every statistic:
        # the tiles, the Category Distribution card and the page count. query
        # adds the category filter and backs only the email list.
        #
        # They used to be the same query, so the moment you picked a category
        # the summary was rebuilt from that category alone and every other
        # category displayed 0. The breakdown has to stay stable while you
        # filter, otherwise you cannot tell where you are.
        base_query = Email.query.filter_by(user_email=user_email)
        if scope != 'all':
            scan_id, _scope = resolve_scan(user_email)
            if scan_id:
                base_query = base_query.filter(Email.scan_id == scan_id)
            else:
                # No scan has run AND none is remembered. Showing every
                # historical row would be the old confusing behaviour, so say so.
                flash('No scan has been run in this session. Run an analysis first.',
                      'info')
                return redirect(url_for('dashboard'))

        query = base_query
        if cat_filter != 'all' and cat_filter in CATEGORIES_ALL:
            query = query.filter(Email.category == cat_filter)

        # The All / Threats / Safe group. This used to be a client-side
        # display:none loop over the rows already in the DOM, which is blind to
        # every page except the current one -- the same defect the category
        # dropdown had. It is a real filter now, so it has to be applied here
        # where the whole scan is visible.
        #
        # `threat` is category-driven rather than is_spam: is_spam is
        # `category != 'legitimate'`, which counts every newsletter and
        # promotion as a threat. That definition is still parked, but routing
        # through it here would make the button disagree with the Category
        # Distribution counts directly above it.
        if view_filter == 'threat':
            query = query.filter(Email.category.in_(THREAT_CATEGORIES))
        elif view_filter == 'safe':
            query = query.filter(Email.category == 'legitimate')

        if sort_by == 'urgency':
            query = query.order_by(Email.urgency_score.desc())
        else:
            query = query.order_by(Email.date.desc())

        # Statistics come from base_query (the whole scan, category filter ignored).
        # The list below comes from query (filtered, one page).
        all_rows = base_query.all()
        scan_total = len(all_rows)
        rows, meta = paginate(query, page)

        # ONLY an empty SCAN is fatal. An empty FILTER is a valid answer.
        #
        # The guard used to be `if not rows`, where rows is the filtered page
        # slice -- so picking a category with zero emails (Phishing, Malware or
        # Spam on most inboxes) was indistinguishable from "the scan is empty".
        # The view then flashed "No emails in this scan. Run a wider analysis",
        # which was also factually wrong -- the scan had 24 emails -- and
        # redirected to the dashboard, throwing the user out of a page they had
        # not left. The zero-match case now renders in place instead.
        if scan_total == 0:
            flash('This scan returned no emails. Try a wider date range.', 'info')
            return redirect(url_for('dashboard'))

        results = [_email_to_dict(e) for e in rows]
        summary = _build_results_summary([_email_to_dict(e) for e in all_rows])
        # With a category filter the list is a subset, so the pager's denominator
        # must be the filtered total rather than the scan total.
        meta['total'] = query.count()
        return render_template('results.html', results=results, summary=summary,
                               current_category=cat_filter, current_sort=sort_by,
                               current_scope=scope, current_view=view_filter,
                               scan_total=scan_total,
                               scope_label=describe_scope(session.get('scan_scope')),
                               action_write_access=_has_write_access(),
                               **meta)
    except Exception as e:
        logger.error(f"Error in results_page: {e}")
        flash(f'Error loading results: {e}', 'error')
        return redirect(url_for('dashboard'))


def _cat_meta():
    """Icon, label and colour per category, for the client-side label swap."""
    return {
        'all': ['fa-tag', 'All Categories', ''],
        'spam': ['fa-exclamation-triangle', 'Spam', 'var(--color-spam)'],
        'phishing': ['fa-skull-crossbones', 'Phishing', 'var(--color-phishing)'],
        'malware': ['fa-virus', 'Malware', 'var(--color-malware)'],
        'promotion': ['fa-bullhorn', 'Promotion', 'var(--color-promotion)'],
        'newsletter': ['fa-newspaper', 'Newsletter', 'var(--color-newsletter)'],
        'legitimate': ['fa-check-circle', 'Not Spam', 'var(--color-legitimate)'],
    }


@app.route('/results-fragment')
@login_required
def results_fragment():
    """The parts of the results view that change when you filter or paginate.

    Filter and page links used to be ordinary navigations, so every click threw
    the page away and re-rendered it. The client fetches this instead and swaps
    in the row list, the pager and the count line, leaving the header, the
    summary tiles and the category breakdown untouched -- those describe the
    whole scan and do not depend on the filter.

    JSON rather than HTML so the client needs no parser. The links stay real
    hrefs underneath, so if this request fails the browser navigates normally
    and the page still works.
    """
    user_email = get_user_email()
    if not user_email:
        return jsonify({'error': 'not_authenticated'}), 401

    cat_filter = request.args.get('category', 'all')
    sort_by = request.args.get('sort', 'date')
    view_filter = request.args.get('view', 'all')
    if view_filter not in VIEW_FILTERS:
        view_filter = 'all'
    page = max(request.args.get('page', 1, type=int), 1)

    scan_id, _scope = resolve_scan(user_email)
    if not scan_id:
        return jsonify({'error': 'no_scan'}), 409

    try:
        query = Email.query.filter_by(user_email=user_email, scan_id=scan_id)
        if cat_filter != 'all' and cat_filter in CATEGORIES_ALL:
            query = query.filter(Email.category == cat_filter)
        if view_filter == 'threat':
            query = query.filter(Email.category.in_(THREAT_CATEGORIES))
        elif view_filter == 'safe':
            query = query.filter(Email.category == 'legitimate')
        if sort_by == 'urgency':
            query = query.order_by(Email.urgency_score.desc())
        else:
            query = query.order_by(Email.date.desc())

        rows, meta = paginate(query, page)

        # A filter that matches NOTHING is a valid answer, not an error, so this
        # returns 200 with an empty body. It used to return 404, and the client's
        # catch treats any non-200 as a reason to fall back to
        # window.location.href -- which is precisely the full page reload the
        # filter was supposed to avoid.
        #
        # The genuinely-fatal cases keep their status codes so the client can
        # tell them apart: no_scan (409) means the scan is gone, and
        # not_authenticated (401) means the login expired.
        rows_html = ''
        cards_html = ''
        if rows:
            # Markup comes from the SAME Jinja macros the full page uses
            # (email_row / email_card in _email_row_macro.html), rendered through
            # the small _email_rows_fragment.html template.
            #
            # BOTH parts are needed. Swapping only the desktop table left the
            # mobile card grid showing the UNFILTERED list, so on a phone the
            # cards and the pager disagreed -- with Phishing selected the table
            # read "No phishing emails in this scan" while 24 cards sat below it.
            # Found by looking at the page on a narrow viewport.
            #
            # Two earlier approaches were tried and both are wrong:
            #   * template.module.email_row -- .module renders the whole template,
            #     and results.html extends base.html which needs `current_user`
            #     from Flask-Login's context processor. That raised
            #     UndefinedError and this endpoint returned 500.
            #   * rebuilding the row in JavaScript -- it drifted at once, printing
            #     the raw category slug and an unrounded confidence.
            both = [_email_to_dict(r) for r in rows]
            rows_html = render_template('_email_rows_fragment.html',
                                        part='rows', emails=both)
            cards_html = render_template('_email_rows_fragment.html',
                                         part='cards', emails=both)
        return jsonify({
            'rows_html': rows_html,
            'cards_html': cards_html,
            'meta': meta,
            'cat_meta': _cat_meta(),
            'view': view_filter,
            'sort': sort_by,
        })
    except Exception as e:
        logger.error(f"Error in results_fragment: {e}")
        return jsonify({'error': 'server_error'}), 500


@app.route('/last-scan')
@login_required
def last_scan_page():
    user_email = get_user_email()
    if not user_email:
        flash('Please log in to view results.', 'error')
        return redirect(url_for('login'))

    try:
        scan_id, _scope = resolve_scan(user_email)
        if not scan_id:
            flash('No scan has been run in this session. Run an analysis first.', 'info')
            return redirect(url_for('dashboard'))

        page = max(request.args.get('page', 1, type=int), 1)
        # Same three params as /results, so the filter controls and pager work
        # identically on both pages -- they render the same template.
        cat_filter = request.args.get('category', 'all')
        sort_by = request.args.get('sort', 'date')
        view_filter = request.args.get('view', 'all')
        if view_filter not in VIEW_FILTERS:
            view_filter = 'all'

        query = Email.query.filter_by(user_email=user_email, scan_id=scan_id)
        if cat_filter != 'all' and cat_filter in CATEGORIES_ALL:
            query = query.filter(Email.category == cat_filter)
        if view_filter == 'threat':
            query = query.filter(Email.category.in_(THREAT_CATEGORIES))
        elif view_filter == 'safe':
            query = query.filter(Email.category == 'legitimate')

        if sort_by == 'urgency':
            query = query.order_by(Email.urgency_score.desc())
        else:
            query = query.order_by(Email.date.desc())

        all_rows = Email.query.filter_by(user_email=user_email,
                                         scan_id=scan_id).all()
        scan_total = len(all_rows)
        rows, meta = paginate(query, page)

        # Same rule as results_page: only an empty SCAN is fatal. A filter that
        # matches nothing renders in place with an empty list, because the user
        # is still on the results page and should not be thrown to the dashboard.
        if scan_total == 0:
            flash('This scan returned no emails. Try a wider date range.', 'info')
            return redirect(url_for('dashboard'))

        # Summary covers the whole scan, the list below is one page of it.
        results = [_email_to_dict(e) for e in rows]
        summary = _build_results_summary([_email_to_dict(e) for e in all_rows])
        if summary:
            # all_rows[0], not rows[0]: rows is the FILTERED page slice and is
            # empty when a category filter matches nothing, so rows[0] raised
            # IndexError -- caught by the handler below, which redirected to the
            # dashboard with a misleading "Error loading results" flash.
            scan_ts = all_rows[0].updated_at or datetime.utcnow()
            summary['analysis_date'] = format_user_tz(scan_ts, '%d-%m-%Y %I:%M %p')
            summary['analysis_date_utc'] = scan_ts.isoformat() + 'Z'

        meta['total'] = query.count()
        return render_template('results.html', results=results, summary=summary,
                               current_category=cat_filter, current_sort=sort_by,
                               page_title='Last Scan Results', is_last_scan=True,
                               current_scope='current', current_view=view_filter,
                               scan_total=scan_total,
                               scope_label=describe_scope(session.get('scan_scope')),
                               action_write_access=_has_write_access(),
                               **meta)
    except Exception as e:
        logger.error(f"Error in last_scan_page: {e}")
        flash(f'Error loading results: {e}', 'error')
        return redirect(url_for('dashboard'))


# ── Email Analysis (sync) ─────────────────────────────────────────────────────

@app.route('/analyze_emails')
@login_required
@rate_limit(max_req=10, window=60)
def analyze_emails():
    oauth_token = session.get('oauth_token')
    if not oauth_token:
        flash('OAuth token not found. Please login again.', 'error')
        return redirect(url_for('login'))

    user_email = get_user_email()
    if not user_email:
        flash('Session expired. Please login again.', 'error')
        return redirect(url_for('login'))

    try:
        start = datetime.now()
        try:
            results, err = run_analysis(user_email, oauth_token)
        except GmailFetchError as e:
            # run_analysis deliberately lets this propagate rather than
            # reporting an empty inbox, so the route has to translate it. Without
            # this it landed in the generic handler below as a red 500.
            err_text = str(e).lower()
            if 'credential' in err_text or 'auth' in err_text or 'token' in err_text:
                flash('Gmail rejected the request - your login has expired. '
                      'Please log out and log in again.', 'error')
            elif 'network' in err_text or 'timeout' in err_text:
                flash('Could not reach Gmail. Check your connection and try again.', 'error')
            else:
                flash('Could not fetch emails from Gmail: %s' % e, 'error')
            return redirect(url_for('dashboard'))
        if err:
            flash(f'Analysis issue: {err}', 'warning')
            return redirect(url_for('dashboard'))

        total_time = (datetime.now() - start).seconds
        high_risk = sum(1 for r in results if r['risk_level'] == 'High')

        if high_risk > 0:
            flash(f'Analysis complete! Found {high_risk} high-risk emails.', 'warning')
        else:
            flash(f'Analysis complete! All {len(results)} emails analyzed successfully.', 'success')

        return redirect(url_for('results_page'))
    except Exception as e:
        logger.error(f"Error in analyze_emails: {e}")
        flash(f'Error analyzing emails: {e}', 'error')
        return redirect(url_for('dashboard'))


# ── API Routes ────────────────────────────────────────────────────────────────

@app.route('/api/analyze_text', methods=['POST'])
@login_required
@rate_limit(max_req=10, window=60)
def analyze_text():
    try:
        if not request.is_json:
            return jsonify({'error': 'Content-Type must be application/json'}), 415
        data = request.get_json()
        if not data:
            return jsonify({'error': 'Invalid JSON data'}), 400
        text = (data.get('text', '') or '').strip()
        if not text:
            return jsonify({'error': 'No text provided'}), 400
        if len(text) > MAX_INPUT_LENGTH:
            return jsonify({'error': f'Text too long. Maximum {MAX_INPUT_LENGTH} characters.'}), 400

        # How much readable text is actually here. isalpha() counts accented
        # letters as letters and rejects emoji, which is the behaviour we want.
        letter_count = sum(1 for ch in text if ch.isalpha())
        word_count = len(text.split())

        # Refuse rather than invent a category. See MIN_LETTERS_TO_JUDGE.
        #
        # This returns NO category, NO risk_score and NO probabilities on
        # purpose. The client must branch on judgeable before rendering; if it
        # fell through to the normal renderer it would hit
        # `data.category || 'legitimate'` and paint a green "Not Spam" card,
        # which is a worse lie than the one being replaced.
        if letter_count <= MIN_LETTERS_TO_JUDGE:
            return jsonify({
                'judgeable': False,
                'letter_count': letter_count,
                'word_count': word_count,
                'message': 'Not enough text to analyse',
                'detail': (
                    'That was %d letter%s and %d word%s. Paste a few sentences '
                    'of the email and we will check it.'
                    % (letter_count, '' if letter_count == 1 else 's',
                       word_count, '' if word_count == 1 else 's')
                ),
            })

        start = datetime.now()
        try:
            pred = predictor.predict_single(text)
        except Exception:
            return jsonify({'error': 'Model temporarily unavailable'}), 503

        # State B: judge it, but say out loud how little there was. There is no
        # reliable model-side signal for this -- vocabulary coverage and the
        # top-1/top-2 margin were both measured and neither separates a right
        # answer from a wrong one -- so the count of readable text is the only
        # honest basis available.
        note = None
        if letter_count <= SHORT_INPUT_LETTERS:
            note = ('Only %d word%s and %d letters. That is a very short piece '
                    'of text, so treat this result with some care.'
                    % (word_count, '' if word_count == 1 else 's', letter_count))

        result = {
            'judgeable': True,
            'letter_count': letter_count,
            'word_count': word_count,
            'note': note,
            'category': pred['category'], 'category_info': predictor.get_category_info(pred['category']),
            'is_spam': pred['is_spam'], 'risk_score': pred['risk_score'], 'risk_level': pred['risk_level'],
            'confidence': pred['confidence'],
            'probabilities': {k: v * 100 for k, v in pred['probabilities'].items()},
            'spam_probability': pred['confidence'] if pred['is_spam'] else max(0, 100 - pred['confidence']),
            'analysis_time': round((datetime.now() - start).total_seconds(), 2),
        }
        return jsonify(result)
    except Exception:
        return jsonify({'error': 'Analysis failed'}), 500


@app.route('/bulk_analyze', methods=['GET', 'POST'])
@login_required
@rate_limit(max_req=5, window=60)
def bulk_analyze():
    if request.method == 'GET':
        return render_template('bulk_analyze.html')
    try:
        if not request.is_json:
            return jsonify({'error': 'Content-Type must be application/json'}), 415
        data = request.get_json()
        if not data:
            return jsonify({'error': 'Invalid JSON data'}), 400
        texts = data.get('texts', [])
        if not texts or not isinstance(texts, list):
            return jsonify({'error': 'No texts provided'}), 400
        if len(texts) > MAX_BATCH_SIZE:
            return jsonify({'error': f'Batch too large. Maximum {MAX_BATCH_SIZE} texts.'}), 400

        start = datetime.now()
        results, threat_ct = [], 0
        for i, text in enumerate(texts):
            if not text.strip():
                continue
            try:
                pred = predictor.predict_single(text)
                if pred['risk_level'] in ['Critical', 'High']:
                    threat_ct += 1
                results.append({
                    'index': i, 'text': text[:100] + '...' if len(text) > 100 else text,
                    'category': pred['category'], 'category_info': predictor.get_category_info(pred['category']),
                    'is_spam': pred['is_spam'], 'risk_score': pred['risk_score'],
                    'risk_level': pred['risk_level'], 'confidence': pred['confidence'],
                })
            except Exception:
                continue

        spam_ct = sum(1 for r in results if r['is_spam'])
        return jsonify({
            'results': results,
            'summary': {
                'total_analyzed': len(results), 'spam_detected': spam_ct,
                'legitimate': len(results) - spam_ct,
                'spam_percentage': round((spam_ct / len(results)) * 100, 2) if results else 0,
                'analysis_time': round((datetime.now() - start).total_seconds(), 2),
                'threat_count': threat_ct, 'critical_count': 0,
            }
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/status')
@login_required
def api_status():
    return jsonify({
        'api_version': '2.0',
        'model_status': 'active' if predictor.is_trained else 'inactive',
        'supported_categories': predictor.categories,
        'risk_levels': ['Low', 'Medium', 'High'],
        'endpoints': {
            'analyze_text': '/api/analyze_text', 'bulk_analyze': '/bulk_analyze',
            'start_analysis': '/api/start_analysis', 'status': '/api/status',
        }
    })


@app.route('/health')
def health_check():
    return jsonify({
        'status': 'healthy', 'timestamp': datetime.now(timezone.utc).isoformat(),
        'model_loaded': predictor.is_trained, 'risk_assessment': 'active'
    })


@app.route('/set-timezone')
def set_timezone():
    tz = request.args.get('tz', '')
    if tz:
        try:
            ZoneInfo(tz)
            session['timezone'] = tz
        except Exception:
            pass
    locale = request.args.get('locale', '')
    if locale:
        locale = locale.replace('-', '_')
        session['locale'] = locale
    return '', 204


@app.route('/api/last_scan')
@login_required
@rate_limit(max_req=30, window=60)
def api_last_scan():
    user_email = get_user_email()
    if not user_email:
        return jsonify({'error': 'User not found'}), 401
    try:
        recent = Email.query.filter_by(user_email=user_email).order_by(Email.created_at.desc()).limit(50).all()
        if not recent:
            return jsonify({'has_results': False, 'message': 'No scan results found.'})

        scan_time = recent[0].created_at or datetime.utcnow()
        threats = sum(1 for e in recent if e.is_spam)
        high_risk = sum(1 for e in recent if e.risk_level in ['High', 'Critical'])

        email_list = [{
            'subject': (e.subject or 'No Subject')[:60] + ('...' if e.subject and len(e.subject) > 60 else ''),
            'sender': (e.sender or 'Unknown')[:40] + ('...' if e.sender and len(e.sender) > 40 else ''),
            'category': e.category or 'legitimate', 'risk_level': e.risk_level or 'Low',
            'risk_score': e.risk_score or 0, 'urgency_level': e.urgency_level or 'Low',
        } for e in recent]

        return jsonify({
            'has_results': True,
            'scan_time': format_user_date(scan_time),
            'total_emails': len(recent), 'threats_found': threats, 'high_risk_count': high_risk,
            'emails': email_list,
        })
    except Exception:
        return jsonify({'error': 'Failed to load scan results'}), 500


# ── Email View ─────────────────────────────────────────────────────────────────

def _resolve_explanation(record, subject, body, category, confidence, sender):
    """Return (text, available). Never falls back to the short summary here.

    The detail view shows a retry state when unavailable; a cached long story
    is reused until the category changes and invalidates it.
    """
    if record.ai_explanation:
        return record.ai_explanation, True
    text = generate_ai_explanation(
        subject, body, category, confidence, sender=sender,
        variant_key=str(record.id),
        risk_breakdown=record.risk_breakdown or {},
        domain_evidence=(record.risk_breakdown or {}).get('domain_evidence'),
        attachment_findings=(record.risk_breakdown or {}).get('attachment_findings'),
    )
    if not text:
        return None, False
    record.ai_explanation = text
    record.ai_explanation_generated_at = datetime.utcnow()
    return text, True


@app.route('/email/<email_id>')
@login_required
@rate_limit(max_req=20, window=60)
def view_email(email_id):
    is_ajax = request.headers.get('X-Requested-With') == 'XMLHttpRequest'

    def err_resp(msg, code):
        if is_ajax:
            return jsonify({'error': msg}), code
        flash(msg, 'error')
        return redirect(url_for('results_page'))

    try:
        if not email_id or not isinstance(email_id, str):
            return err_resp('Invalid email ID', 400)
        email_id = str(escape(email_id)).strip()
        if not email_id:
            return err_resp('Invalid email ID', 400)

        user_email = get_user_email()
        if not user_email:
            return err_resp('Please log in', 401)

        record = Email.query.filter_by(id=email_id, user_email=user_email).first()
        if not record:
            return err_resp('Email not found', 404)

        oauth_token = session.get('oauth_token')
        if not oauth_token:
            return err_resp('OAuth token not found. Please login again.', 401)

        try:
            oauth_token = _ensure_refresh_token(oauth_token, user_email)
            gmail_client = GmailClient(oauth_token)
        except Exception:
            return err_resp('Unable to connect to Gmail', 500)

        try:
            full = gmail_client.get_full_email(email_id)
        except Exception:
            return err_resp('Unable to load email content', 500)

        if not full:
            return err_resp('Email content not found', 404)

        analysis = {
            'category': record.category,
            'category_info': predictor.get_category_info(record.category) if record.category else None,
            'is_spam': record.is_spam, 'risk_score': record.risk_score or 0,
            'risk_level': record.risk_level, 'confidence': record.confidence or 0.0,
            'urgency_score': record.urgency_score or 0, 'urgency_level': record.urgency_level,
            'risk_breakdown': record.risk_breakdown or {}, 'explanation_summary': record.explanation_summary,
        }

        email_data = {
            'id': full['id'], 'subject': full['subject'], 'sender': full['sender'],
            'sender_display': full['sender_display'],
            'date': format_user_date(record.date) if record.date else full['date'],
            'date_utc': record.date.isoformat() + 'Z' if record.date else '',
            'to': full['to'], 'cc': full['cc'],
            'body_html': sanitize_email_html(full['body_html']),
            'body_text': full['body_text'], 'body_type': full['body_type'], 'snippet': full['snippet'],
        }

        # AI explanation is generated ONCE per email and cached in the DB.
        # On failure the detail view shows a retry state only; it never shows
        # the short rule-based summary as if it were the AI explanation.
        ai_text, ai_available = _resolve_explanation(
            record,
            email_data.get('subject', ''),
            email_data.get('body_text', email_data.get('snippet', '')),
            analysis.get('category', 'unknown'),
            analysis.get('confidence', 0.0),
            full.get('sender_display') or record.sender or '',
        )
        analysis['explanation_summary'] = ai_text or ''
        analysis['ai_available'] = ai_available
        if ai_available:
            try:
                db.session.commit()
            except Exception:
                db.session.rollback()
                logger.warning('Failed to cache AI explanation for email %s', email_id)

        # Action panel context. Undo tokens are read from the undo table, never
        # from the audit row's consent token, so a used token cannot be replayed.
        action_rows = []
        try:
            owner = get_user_email()
            for row in list_audit(owner):
                if row.get('email_id') != email_id:
                    continue
                undo = ActionUndo.query.filter_by(audit_id=row['id'],
                                                  state='active').first()
                row['undo_token'] = undo.token if undo else None
                action_rows.append(row)
            write_access = _action_client(owner) is not None
        except Exception as e:
            logger.warning('Could not build action panel: %s', e)
            write_access = False

        if is_ajax:
            return jsonify({'success': True, 'email': email_data, 'analysis': analysis,
                            'write_access': write_access, 'audit_rows': action_rows})
        return render_template('email_view.html', email=email_data, analysis=analysis,
                               user=current_user, action_write_access=write_access,
                               action_audit_rows=action_rows)
    except Exception as e:
        logger.error(f"Error in view_email: {e}")
        return err_resp('An error occurred while loading the email', 500)


# ── Async Analysis API ────────────────────────────────────────────────────────

@app.route('/api/start_analysis', methods=['POST'])
@login_required
@rate_limit(max_req=5, window=60, cooldown=True)
def start_analysis():
    oauth_token = session.get('oauth_token')
    user_email = get_user_email()
    if not oauth_token or not user_email:
        return jsonify({'error': 'Authentication required. Please login again.'}), 401

    # Scan scope. The body is optional so an older cached page that sends nothing
    # still gets exactly the previous behaviour rather than a 400.
    scope = request.get_json(silent=True) or {}
    period, from_date, to_date, max_count, err = validate_scan_scope(scope)
    if err:
        return jsonify({'error': err}), 400

    task_id = secrets.token_urlsafe(8)
    # Identifies this run. Stored rows carry it so /results and /last-scan can
    # show the scan the user just chose rather than every email ever analysed.
    scan_id = secrets.token_hex(8)
    session['current_scan_id'] = scan_id
    # The human-readable half of the scope, so Results, Last Scan and Analytics
    # can all say what was scanned without re-deriving it from a query string.
    scope = {'period': period, 'from_date': from_date,
             'to_date': to_date, 'max_count': max_count}
    session['scan_scope'] = scope
    # Also write it outside the session. The session copy is lost on browser
    # restart, which used to send /results and /last-scan straight back to the
    # dashboard even though the emails were in the database.
    ScanSession.remember(get_user_email(), scan_id, scope)
    with analysis_tasks_lock:
        analysis_tasks[task_id] = {
            'progress': 0, 'status': 'Initializing...', 'user_email': user_email,
            'complete': False, 'cancelled': False, 'error': None,
            'timestamp': datetime.now().timestamp(),
            'scan_id': scan_id,
            'scope': {'period': period, 'from_date': from_date,
                      'to_date': to_date, 'max_count': max_count},
        }

    t = threading.Thread(target=_run_analysis_bg,
                         args=(task_id, oauth_token, user_email, app,
                               period, from_date, to_date, max_count, scan_id),
                         daemon=True)
    t.start()
    logger.info(f"Started async analysis task {task_id} for user {user_email} "
                f"(period={period}, count={max_count}, scan={scan_id})")
    return jsonify({'task_id': task_id, 'status': 'started', 'scan_id': scan_id,
                    'scope': {'period': period, 'max_count': max_count},
                    'message': f'Poll /api/analysis_status/{task_id}'})


@app.route('/api/cancel_analysis/<task_id>', methods=['POST'])
@login_required
def cancel_analysis(task_id):
    user_email = get_user_email()
    if not user_email:
        return jsonify({'error': 'Not authenticated'}), 401

    with analysis_tasks_lock:
        task = analysis_tasks.get(task_id)
    if not task:
        return jsonify({'error': 'Task not found'}), 404
    if task.get('user_email') != user_email:
        return jsonify({'error': 'Unauthorized'}), 403
    if task.get('complete'):
        return jsonify({'status': 'already_complete'})

    with analysis_tasks_lock:
        if task_id in analysis_tasks:
            analysis_tasks[task_id]['cancelled'] = True
            analysis_tasks[task_id]['status'] = 'Cancelling...'
    return jsonify({'status': 'cancelled', 'message': 'Cancellation requested.'})


@app.route('/api/analysis_status/<task_id>')
@login_required
@rate_limit(max_req=600, window=60)
def analysis_status(task_id):
    with analysis_tasks_lock:
        task = analysis_tasks.get(task_id)
    if not task:
        return jsonify({'error': 'Task not found'}), 404

    user_email = get_user_email()
    if task.get('user_email') != user_email:
        return jsonify({'error': 'Unauthorized'}), 403

    return jsonify({
        'task_id': task_id, 'progress': task.get('progress', 0),
        'status': task.get('status', 'Unknown'), 'complete': task.get('complete', False),
        'error': task.get('error'),
    })


@app.route('/api/service_status', methods=['GET'])
@login_required
def service_status():
    """Current Ollama and Gmail state, for the Dashboard Retry controls."""
    return jsonify(_build_service_status())


@app.route('/api/regenerate_explanation/<email_id>', methods=['POST'])
@login_required
def regenerate_explanation(email_id):
    """Drop the cached explanation and try again. Failure stays explicit."""
    record = Email.query.filter_by(id=email_id,
                                   user_email=get_user_email()).first_or_404()
    record.ai_explanation = None
    record.ai_explanation_generated_at = None
    text, available = _resolve_explanation(
        record, record.subject or '', record.body or record.snippet or '',
        record.category or 'unknown', record.confidence or 0.0,
        record.sender or '')
    if not available:
        db.session.rollback()
        return jsonify({'ok': False, 'reason': 'ai_unavailable'}), 503
    try:
        db.session.commit()
    except Exception:
        db.session.rollback()
        return jsonify({'ok': False, 'reason': 'cache_failed'}), 500
    return jsonify({'ok': True, 'explanation': text})


# ── Mail actions: review, consent, execute, undo, audit ────────────────────────

_ACTION_CONSEQUENCES = {
    'label': 'Adds a label to this message. Reversible.',
    'quarantine': 'Moves this message to Spam and out of the inbox. Reversible.',
    'block_sender': 'Creates a Gmail filter sending future mail from this sender to Spam. Reversible.',
    'delete': 'Schedules deletion for 24 hours from now. Must be confirmed by typing DELETE.',
}
_VALID_ACTIONS = frozenset(_ACTION_CONSEQUENCES)


def _action_client(user_email):
    """Gmail write adapter, or None when the token lacks write scope."""
    token = _ensure_refresh_token(session.get('oauth_token') or {}, user_email)
    scopes = set(str(token.get('scope', '')).split())
    if 'https://www.googleapis.com/auth/gmail.modify' not in scopes:
        return None
    return GmailActionClient(GmailClient(token))


def _has_write_access(user_email=None):
    """Safe check for UI state. Never raises into a page render."""
    try:
        return _action_client(user_email or get_user_email()) is not None
    except Exception:
        return False


def _action_payload(data):
    action = str(data.get('action') or '')
    email_id = str(data.get('email_id') or '')
    target = str(data.get('target') or '')
    if action not in _VALID_ACTIONS or not email_id or not target:
        return None
    return action, email_id, target


@app.route('/actions/review', methods=['POST'])
@login_required
def action_review():
    data = request.get_json(silent=True) or {}
    parsed = _action_payload(data)
    if parsed is None:
        return jsonify({'ok': False, 'reason': 'invalid_action'}), 400
    action, email_id, target = parsed
    user_email = get_user_email()
    row = Email.query.filter_by(id=email_id, user_email=user_email).first()
    return jsonify({'ok': True, 'review': {
        'user_email': user_email, 'email_id': email_id,
        'subject': row.subject if row else '', 'action': action,
        'target': target, 'reason': str(data.get('reason') or ''),
        'consequences': _ACTION_CONSEQUENCES[action],
        'requires_confirmation': action == 'delete',
        'undo_available': True,
    }})


@app.route('/actions/consent', methods=['POST'])
@login_required
def action_consent():
    data = request.get_json(silent=True) or {}
    parsed = _action_payload(data)
    if parsed is None:
        return jsonify({'ok': False, 'reason': 'invalid_action'}), 400
    action, email_id, target = parsed
    token = request_consent(get_user_email(), email_id, action, target,
                            str(data.get('reason') or ''))
    return jsonify({'ok': True, 'token': token})


@app.route('/actions/execute', methods=['POST'])
@login_required
def action_execute():
    data = request.get_json(silent=True) or {}
    client = _action_client(get_user_email())
    if client is None:
        return jsonify({'ok': False, 'reason': 'write_access_required'}), 403
    result = execute_action(str(data.get('token') or ''), client,
                            confirm_text=str(data.get('confirm_text') or ''))
    return jsonify(result), (200 if result['ok'] else 400)


@app.route('/actions/undo', methods=['POST'])
@login_required
def action_undo():
    data = request.get_json(silent=True) or {}
    client = _action_client(get_user_email())
    if client is None:
        return jsonify({'ok': False, 'reason': 'write_access_required'}), 403
    result = undo_action(str(data.get('token') or ''), client)
    return jsonify(result), (200 if result['ok'] else 400)


@app.route('/actions/audit', methods=['GET'])
@login_required
def action_audit():
    return jsonify({'ok': True, 'rows': list_audit(get_user_email())})


# ── Error Handlers ─────────────────────────────────────────────────────────────

@app.errorhandler(404)
def not_found(e):
    return render_template('404.html'), 404

@app.errorhandler(500)
def internal_error(e):
    return render_template('500.html'), 500

@app.errorhandler(403)
def forbidden(e):
    return render_template('403.html'), 403


# ── Main ───────────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    logger.info("Starting SpamProtection Flask App...")
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False, use_reloader=False)
