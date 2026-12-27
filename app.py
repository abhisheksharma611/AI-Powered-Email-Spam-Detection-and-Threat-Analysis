import os
import re
import json
import importlib.util
import click
import requests
import logging
import warnings
import secrets
import threading
from collections import OrderedDict
from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo
from babel import Locale
from babel.dates import format_datetime as babel_format_datetime, format_date as babel_format_date, format_time as babel_format_time
from functools import wraps
from hmac import compare_digest
from ipaddress import ip_address
from email.utils import parseaddr
from markupsafe import escape
from urllib.parse import urlsplit

from flask import Flask, render_template, session, redirect, url_for, request, jsonify, flash, send_from_directory, make_response
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from flask_session import Session
from flask_migrate import Migrate
from sqlalchemy import text


from config import config
from utils.auth import init_oauth
from utils.gmail_client import (GmailClient, prepare_for_model, GmailFetchError,
                                last_fetch_status)
from utils.ai_explanation import (generate_ai_explanation, generate_ai_summary,
                                  OLLAMA_BASE_URL, OLLAMA_MODEL)
from utils.domain_intel import analyze_domain, extract_sender_domain
from utils.attachment_intel import (analyze_attachments, classify_attachments,
                                    attachment_model_boost, IMAGE_EXTENSIONS,
                                    MAX_ATTACHMENTS, MAX_ATTACHMENT_BYTES,
                                    MAX_TOTAL_ATTACHMENT_BYTES)
from utils.risk import risk_band_for_score, risk_level_for_score
from utils.mail_actions import (GmailActionClient, request_consent,
                                execute_action, undo_action, list_audit,
                                cancel_pending_actions,
                                cancel_scheduled_delete, run_due_deletes,
                                CONFIRM_TEXT)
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
# is deliberately NOT applied to /api/start_analysis.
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
# newsletter: those are commercial, not malicious, and is_spam is false for both.
# Promotion and Newsletter have their own filter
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
    'unclassified': 'Unclassified',
}
CATEGORY_HEX = {
    'legitimate': '#22c55e', 'spam': '#ef4444', 'phishing': '#ff0800',
    'malware': '#6f42c1', 'promotion': '#f97316', 'newsletter': '#0ea5e9',
    'unclassified': '#64748b',
}
# The same icons _cat_meta() returns (app.py:2286), hoisted to a module constant
# so the Top 5 table can render a category marker without calling a function
# defined hundreds of lines below it.
CATEGORY_ICONS = {
    'legitimate': 'fa-check-circle', 'spam': 'fa-exclamation-triangle',
    'phishing': 'fa-skull-crossbones', 'malware': 'fa-virus',
    'promotion': 'fa-bullhorn', 'newsletter': 'fa-newspaper',
    'unclassified': 'fa-circle-question',
}

# ── App Factory ────────────────────────────────────────────────────────────────
app = Flask(__name__)
_flask_env = os.environ.get('FLASK_ENV', 'development')
app.config.from_object(config[_flask_env])
Session(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Please log in to access this page.'


@login_manager.unauthorized_handler
def _unauthorized():
    """Pages redirect to login; API calls get an honest 401 JSON answer.

    Without this, an expired or deleted session made /api/* and /actions/*
    follow the redirect and return the login HTML with status 200, which the
    front-end then parses as if it were a JSON result.
    """
    wants_json = (
        request.path.startswith(('/api/', '/actions/'))
        or request.headers.get('X-Requested-With') == 'XMLHttpRequest'
        or request.accept_mimetypes.best == 'application/json')
    if wants_json:
        return jsonify({'ok': False, 'error': 'Authentication required',
                        'reason': 'login_required'}), 401
    flash(login_manager.login_message, 'error')
    return redirect(url_for('login'))

oauth = init_oauth(app)
db.init_app(app)
migrate = Migrate(app, db)

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


predictor = Predictor()
if predictor.is_trained:
    logger.info("Predictor initialized successfully!")
else:
    logger.warning("Predictor initialized but no models found. Train models first.")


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


def _trusted_proxy_peer():
    peer = request.remote_addr or ''
    return peer in app.config.get('TRUSTED_PROXY_IPS', ())


def _client_ip():
    if not _trusted_proxy_peer():
        return request.remote_addr or 'unknown'
    forwarded = request.headers.get('X-Forwarded-For', '')
    for candidate in reversed(forwarded.split(',')):
        try:
            address = ip_address(candidate.strip())
        except ValueError:
            return request.remote_addr or 'unknown'
        if str(address) not in app.config.get('TRUSTED_PROXY_IPS', ()):
            return str(address)
    return request.remote_addr or 'unknown'


def _forwarded_request_origin():
    if not _trusted_proxy_peer():
        return request.scheme, request.host
    scheme = request.scheme
    forwarded_scheme = request.headers.get('X-Forwarded-Proto', '').split(',')[0].strip().lower()
    if forwarded_scheme in ('http', 'https'):
        scheme = forwarded_scheme
    host = request.host
    forwarded_host = request.headers.get('X-Forwarded-Host', '').split(',')[0].strip()
    if forwarded_host:
        try:
            parsed = urlsplit('//' + forwarded_host)
            parsed.port
            if (parsed.hostname and not parsed.username and not parsed.password
                    and not parsed.path and not parsed.query and not parsed.fragment):
                host = forwarded_host
        except ValueError:
            pass
    return scheme, host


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


def _analytics_category_key(category):
    return category if category in CATEGORIES_ALL else 'unclassified'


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

def get_csrf_token():
    token = session.get('_csrf_token')
    if not token:
        token = secrets.token_urlsafe(32)
        session['_csrf_token'] = token
    return token


app.jinja_env.globals['csrf_token'] = get_csrf_token


@app.context_processor
def inject_request():
    return dict(request=request, csrf_token=get_csrf_token)


@app.before_request
def validate_csrf():
    if request.method not in ('POST', 'PUT', 'PATCH', 'DELETE'):
        return None
    if not current_user.is_authenticated:
        return None
    expected = session.get('_csrf_token') or ''
    payload = request.get_json(silent=True)
    payload_csrf = payload.get('csrf_token', '') if isinstance(payload, dict) else ''
    provided = (request.headers.get('X-CSRF-Token') or
                request.form.get('csrf_token') or payload_csrf or '')
    if not expected or not provided or not compare_digest(str(expected), str(provided)):
        return jsonify({'ok': False, 'reason': 'csrf_invalid'}), 400
    return None


@app.template_filter('utc_to_ist')
def utc_to_ist_filter(dt):
    if dt is None:
        return ''
    return format_user_date(dt)


# ── Security Headers ─────────────────────────────────────────────────────────

@app.after_request
def add_security_headers(response):
    if request.path.startswith(('/actions/', '/email/')):
        response.headers['Cache-Control'] = 'no-store'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' "
        "https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; style-src 'self' "
        "'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; "
        "style-src-elem 'self' 'unsafe-inline' https://cdn.jsdelivr.net "
        "https://cdnjs.cloudflare.com; style-src-attr 'unsafe-inline'; "
        "img-src 'self' data: https:; font-src 'self' https://cdnjs.cloudflare.com; "
        "connect-src 'self' https://cdnjs.cloudflare.com https://cdn.jsdelivr.net"
    )
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    return response


# ── Rate Limiting ─────────────────────────────────────────────────────────────

rate_limit_storage = OrderedDict()
rate_limit_lock = threading.Lock()
rate_limit_last_cleanup = datetime.utcnow()


def check_rate_limit(ip, endpoint, max_req=DEFAULT_RATE_LIMIT_REQUESTS, window=DEFAULT_RATE_LIMIT_WINDOW, cooldown=False):
    global rate_limit_last_cleanup
    key = f"{ip}:{endpoint}"
    now = datetime.utcnow()
    with rate_limit_lock:
        if now - rate_limit_last_cleanup >= timedelta(seconds=DEFAULT_RATE_LIMIT_WINDOW):
            cutoff = now - timedelta(seconds=DEFAULT_RATE_LIMIT_WINDOW)
            for stored_key, timestamps in list(rate_limit_storage.items()):
                active = [stamp for stamp in timestamps if stamp > cutoff]
                if active:
                    rate_limit_storage[stored_key] = active
                else:
                    rate_limit_storage.pop(stored_key, None)
            rate_limit_last_cleanup = now

        if key not in rate_limit_storage:
            capacity = max(1, int(app.config.get('RATE_LIMIT_MAX_KEYS', 4096)))
            while len(rate_limit_storage) >= capacity:
                rate_limit_storage.popitem(last=False)
            rate_limit_storage[key] = []
        rate_limit_storage.move_to_end(key)
        cutoff = now - timedelta(seconds=window)
        timestamps = [t for t in rate_limit_storage.get(key, []) if t > cutoff]
        rate_limit_storage[key] = timestamps
        if len(timestamps) >= max_req:
            reset = (now + timedelta(seconds=window)) if cooldown else (min(timestamps) + timedelta(seconds=window))
            return False, 0, reset
        timestamps.append(now)
        return True, max_req - len(timestamps), None


def rate_limit(max_req=10, window=60, cooldown=False):
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            ip = _client_ip()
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
                             attachment_info, strict=False):
    """Stage advisory signal rows. The caller's commit writes them atomically."""
    try:
        domain = (domain_signal or {}).get('domain') or ''
        if domain:
            row = session.query(DomainReputation).filter_by(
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
            row = session.query(AttachmentScan).filter_by(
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
            row.snippet = (finding.get('snippet') or
                           attachment_info.get('snippet') or '')[:300]
            classified = next(
                (c for c in (attachment_info.get('classifications') or [])
                 if c.get('filename') == filename), {})
            row.category = classified.get('category')
            row.confidence = classified.get('confidence')
            row.risk_score = classified.get('risk_score')
    except Exception as e:
        logger.warning('Could not stage signal evidence for %r: %s', email_id, e)
        if strict:
            raise


def _load_attachment_data(gmail_client, emails):
    """Fetch supported bytes within per-file and per-email budgets."""
    for email in emails:
        retained = []
        total_bytes = 0
        for ref in (email.get('attachments') or [])[:MAX_ATTACHMENTS]:
            item = dict(ref)
            filename = str(item.get('filename') or '').lower()
            try:
                declared_size = int(item.get('size') or 0)
            except (TypeError, ValueError):
                declared_size = 0
            item['size'] = declared_size

            extension = os.path.splitext(filename)[1]
            if item.get('inline'):
                data = item.get('data') or b''
                if not data:
                    item['load_status'] = 'failed'
                elif len(data) > MAX_ATTACHMENT_BYTES:
                    item['load_status'] = 'skipped_size'
                    item.pop('data', None)
                elif len(data) > MAX_TOTAL_ATTACHMENT_BYTES - total_bytes:
                    item['load_status'] = 'skipped_total_limit'
                    item.pop('data', None)
                else:
                    item['load_status'] = 'loaded'
                    total_bytes += len(data)
                retained.append(item)
                continue

            if extension not in ('.pdf', '.docx', '.txt') and extension not in IMAGE_EXTENSIONS:
                item['load_status'] = 'metadata_only'
            elif declared_size > MAX_ATTACHMENT_BYTES:
                item['load_status'] = 'skipped_size'
            elif declared_size > MAX_TOTAL_ATTACHMENT_BYTES - total_bytes:
                item['load_status'] = 'skipped_total_limit'
            else:
                try:
                    data = gmail_client.get_attachment(
                        email['id'], item['attachmentId'])
                except TimeoutError:
                    item['load_status'] = 'timeout'
                    item['load_reason'] = 'timeout'
                except Exception as exc:
                    # One unreadable file must not erase analysis of the others.
                    reason = str(exc)[:120] or type(exc).__name__
                    logger.warning('Attachment fetch failed for %s/%s: %s',
                                   email.get('id'), item.get('filename'), reason)
                    item['load_status'] = 'failed'
                    item['load_reason'] = reason
                else:
                    if not data:
                        item['load_status'] = 'failed'
                        item['load_reason'] = (
                            getattr(gmail_client, 'last_attachment_error', None)
                            or 'no_data')
                    elif len(data) > MAX_ATTACHMENT_BYTES:
                        item['load_status'] = 'skipped_size'
                    elif len(data) > MAX_TOTAL_ATTACHMENT_BYTES - total_bytes:
                        item['load_status'] = 'skipped_total_limit'
                    else:
                        item['data'] = data
                        item['load_status'] = 'loaded'
                        total_bytes += len(data)
            retained.append(item)
        email['attachments'] = retained


def _finalize_attachment_info(info):
    heuristic = int(info.get('heuristic_attachment_boost',
                             info.get('attachment_boost') or 0) or 0)
    model = attachment_model_boost(info)
    info['heuristic_attachment_boost'] = heuristic
    info['attachment_model_boost'] = model
    info['attachment_boost'] = min(heuristic + model, 10)
    return info


def _inspect_email_attachments(full_email, gmail_client):
    """Load and inspect one message's files without returning file bytes."""
    _load_attachment_data(gmail_client, [full_email])
    refs = full_email.get('attachments') or []
    info = analyze_attachments(refs)
    info['classifications'] = classify_attachments(
        info['findings'], predictor=predictor)
    return _finalize_attachment_info(info)


def _public_attachment_refs(findings, classifications=None):
    fields = ('filename', 'mime_type', 'size', 'extension', 'load_status',
              'load_reason', 'status', 'executable', 'script', 'lure', 'reason',
              'validated', 'image_format', 'image_width', 'image_height')
    classified = {row.get('filename'): row for row in (classifications or [])}
    rows = []
    for finding in findings or []:
        item = {key: finding.get(key) for key in fields if key in finding}
        classification = classified.get(finding.get('filename')) or {}
        for key in ('category', 'confidence', 'risk_score', 'risk_contribution'):
            if key in classification:
                item[key] = classification[key]
        rows.append(item)
    return rows


def _refreshed_signal_breakdown(breakdown, key, evidence, risk_score,
                                source='user_refresh', risk_after=None):
    refreshed = dict(breakdown or {})
    refreshed[key] = evidence
    state = dict(refreshed.get('signal_refresh') or {})
    checked_at = datetime.utcnow().isoformat() + 'Z'
    state[key + '_checked_at'] = checked_at
    state['source'] = source
    if key == 'attachment_findings' and risk_after is not None:
        state['risk_score_status'] = 'recomputed'
        state['risk_score_before_refresh'] = risk_score
        state['risk_score_after_refresh'] = risk_after
    else:
        state['risk_score_status'] = 'not_recomputed'
        state['risk_score_at_refresh'] = risk_score
    refreshed['signal_refresh'] = state
    return refreshed


def _attachment_evidence_fingerprint(info):
    fields = ('status', 'scanned', 'attachment_boost', 'attachment_model_boost',
              'urgency_score', 'findings', 'classifications')
    return json.dumps({key: info.get(key) for key in fields},
                      sort_keys=True, default=str)


def _invalidate_attachment_explanation(record, info):
    previous = (record.risk_breakdown or {}).get('attachment_findings')
    if (record.ai_explanation and previous is not None
            and _attachment_evidence_fingerprint(previous)
            != _attachment_evidence_fingerprint(info)):
        record.ai_explanation = None
        record.ai_explanation_generated_at = None


def _recompute_attachment_risk(record, info, subject, body, sender):
    previous = dict(record.risk_breakdown or {})
    before = int(record.risk_score or 0)
    old_boosts = {key: int(previous.get(key) or 0) for key in (
        'domain_boost', 'attachment_boost', 'keyword_boost', 'sender_boost',
        'urgency_boost')}
    base = previous.get('model_base_score', previous.get('base_score'))
    if base is None:
        base = max(0, before - sum(old_boosts.values()))
    base = int(base)
    attachment_boost = min(int(info.get('attachment_boost') or 0), 10)
    urgency = calculate_urgency(
        subject, '%s %s' % (body or '', info.get('text') or ''), sender)
    urgency_boost = min(int(urgency['urgency_score']), 30)
    combined = min(sum(old_boosts.values()) - old_boosts['attachment_boost']
                   - old_boosts['urgency_boost'] + attachment_boost
                   + urgency_boost, 20)
    remaining = combined
    domain_boost = min(old_boosts['domain_boost'], remaining)
    remaining -= domain_boost
    applied_attachment = min(attachment_boost, remaining)
    remaining -= applied_attachment
    keyword_boost = min(old_boosts['keyword_boost'], remaining)
    remaining -= keyword_boost
    sender_boost = min(old_boosts['sender_boost'], remaining)
    remaining -= sender_boost
    applied_urgency = remaining
    risk_score = min(base + combined, 100)
    flags = list(previous.get('flags') or [])
    if 'thin_input_risk_capped' in flags:
        risk_score = min(risk_score, THIN_INPUT_MAX_RISK)
    if applied_attachment and 'attachment_signal' not in flags:
        flags.append('attachment_signal')
    if urgency['urgency_level'] == 'High' and 'urgency_detected' not in flags:
        flags.append('urgency_detected')
    refreshed = dict(previous)
    refreshed.update({
        'base_score': base,
        'domain_boost': domain_boost,
        'attachment_boost': applied_attachment,
        'keyword_boost': keyword_boost,
        'sender_boost': sender_boost,
        'urgency_boost': applied_urgency,
        'final_score': risk_score,
        'flags': flags,
        'attachment_findings': info,
    })
    record.risk_score = risk_score
    record.risk_level = risk_level_for_score(risk_score)
    record.urgency_score = urgency['urgency_score']
    record.urgency_level = urgency['urgency_level']
    return refreshed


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
                                'snippet': '', 'text': '', 'prepared_text': '',
                                'attachment_boost': 0, 'attachment_model_boost': 0,
                                'urgency_score': 0, 'status': 'empty',
                                'reasons': []})
        # Each readable file is classified through the same predictor as the
        # body. Images have no extracted text, so they stay unclassified.
        attachment_findings['classifications'] = classify_attachments(
            attachment_findings['findings'], predictor=predictor)
        _finalize_attachment_info(attachment_findings)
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
    savepoint = sess.begin_nested()
    # Local signal evidence is advisory: it is stored, shown and capped, but
    # never decides a category on its own.
    domain_signal = metadata.get('domain_signal') or analyze_domain(
        metadata.get('sender'), metadata.get('headers') or [])
    attachment_info = _finalize_attachment_info(
        metadata.get('attachment_findings') or {})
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

    urgency = calculate_urgency(
        metadata['subject'],
        '%s %s' % (metadata.get('body', metadata['snippet']),
                   attachment_info.get('text') or ''),
        metadata['sender'])

    try:
        record = Email.get_or_create(sess, metadata['id'], user_email)
        # Cache invalidation: if a re-scan changed the classification, the
        # cached AI explanation no longer matches — drop it so the next
        # open regenerates it from the fresh prediction.
        if record.ai_explanation and record.category and record.category != cat:
            record.ai_explanation = None
            record.ai_explanation_generated_at = None
        _invalidate_attachment_explanation(record, attachment_info)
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

        breakdown_base = record.risk_score if thin_input_capped else base_score
        record.risk_breakdown = build_risk_breakdown(
            breakdown_base, ml_score, breakdown_urg, breakdown_kw, breakdown_snd,
            matched_kw, flags,
            domain_boost=breakdown_domain,
            attachment_boost=breakdown_attachment,
            domain_evidence=domain_signal,
            attachment_findings=attachment_info,
        )
        record.risk_breakdown['model_base_score'] = base_score
        record.risk_breakdown['model_source'] = prediction.get('model_source')
        record.risk_breakdown['model_degraded'] = prediction.get('degraded', False)
        record.risk_breakdown['guard_applied'] = bool(prediction.get('guard_applied'))
        if prediction.get('guard_applied'):
            record.risk_breakdown['guard_evidence'] = prediction['guard_applied']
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

        savepoint.commit()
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
        if savepoint.is_active:
            savepoint.rollback()
        return None


def _ensure_refresh_token(token, user_email):
    prepared = dict(token or {})
    if not prepared.get('refresh_token'):
        store = OAuthStore.query.get(user_email)
        if store and store.refresh_token:
            prepared['refresh_token'] = store.refresh_token
    prepared['client_id'] = app.config['GOOGLE_CLIENT_ID']
    prepared['client_secret'] = app.config['GOOGLE_CLIENT_SECRET']
    prepared['token_uri'] = 'https://oauth2.googleapis.com/token'
    return prepared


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


def _predict_batch_for_metadata(texts, metadata):
    """Predict one batch without dropping per-email signal evidence on fallback."""
    domain_boosts = [(item.get('domain_signal') or {}).get('domain_boost', 0)
                     for item in metadata]
    attachment_boosts = [(item.get('attachment_findings') or {}).get(
        'attachment_boost', 0) for item in metadata]
    try:
        return predictor.predict_batch(
            texts, domain_boosts=domain_boosts,
            attachment_boosts=attachment_boosts)
    except Exception as exc:
        logger.warning('Batch prediction failed; retrying one email at a time: %s', exc)
        return [
            predictor.predict_single(
                text, domain_boost=domain_boosts[index],
                attachment_boost=attachment_boosts[index])
            for index, text in enumerate(texts)
        ]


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

    # Supported bytes stay bounded; deployments can opt out when Gmail quota
    # requires a metadata-only scan.
    if os.environ.get('SCAN_ATTACHMENTS', '1').strip().lower() not in ('0', 'false', 'no'):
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

        batch_preds = _predict_batch_for_metadata(batch_texts, batch_meta)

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
                results.append({
                    'id': meta['id'], 'subject': meta['subject'], 'sender': meta['sender'],
                    'date': meta['date'], 'snippet': meta['snippet'],
                    'error': 'This email could not be saved. No classification was stored.',
                })

    if progress_callback:
        progress_callback(95, 'Saving scan results...')
    try:
        db.session.commit()
    except Exception as exc:
        logger.error("Commit failed: %s", exc)
        db.session.rollback()
        message = 'The analysis could not be saved. No scan results were stored.'
        if progress_callback:
            progress_callback(100, message)
        return [], message

    error = None
    if failed:
        error = ('%d of %d emails could not be saved; %d were stored. '
                 'See the server log for the database error.'
                 % (failed, total, passed))

    if progress_callback:
        if error:
            progress_callback(100, 'Analysis finished with problems: ' + error)
        else:
            progress_callback(100, f'Analysis complete! Processed {len(results)} emails.')

    logger.info(f"[ANALYSIS] Complete — {passed} passed, {failed} failed, {total} total")

    return results, error


# ── Async Task Tracking ───────────────────────────────────────────────────────

analysis_tasks = {}
analysis_tasks_lock = threading.Lock()


def _prune_analysis_tasks_locked(now=None):
    now = now or datetime.utcnow().timestamp()
    retention = max(60, int(app.config.get('ANALYSIS_TASK_RETENTION_SECONDS', 3600)))
    for task_id, task in list(analysis_tasks.items()):
        if task.get('complete') and now - float(task.get('timestamp') or 0) >= retention:
            analysis_tasks.pop(task_id, None)


def _prune_analysis_tasks():
    with analysis_tasks_lock:
        _prune_analysis_tasks_locked()


def _reserve_analysis_task_slot_locked():
    _prune_analysis_tasks_locked()
    capacity = max(1, int(app.config.get('MAX_ANALYSIS_TASKS', 1000)))
    while len(analysis_tasks) >= capacity:
        terminal = [task_id for task_id, task in analysis_tasks.items()
                    if task.get('complete')]
        if not terminal:
            return False
        oldest = min(terminal, key=lambda task_id: analysis_tasks[task_id].get(
            'finished_at') or analysis_tasks[task_id].get('timestamp') or 0)
        analysis_tasks.pop(oldest, None)
    return True


def _analysis_task_capacity_available():
    with analysis_tasks_lock:
        return _reserve_analysis_task_slot_locked()


def _store_analysis_task(task_id, task):
    with analysis_tasks_lock:
        if not _reserve_analysis_task_slot_locked():
            return False
        analysis_tasks[task_id] = task
        return True


def _update_task(task_id, progress, status, complete=False, error=None):
    with analysis_tasks_lock:
        if task_id in analysis_tasks:
            analysis_tasks[task_id].update({'progress': progress, 'status': status, 'complete': complete})
            if complete:
                analysis_tasks[task_id]['finished_at'] = datetime.utcnow().timestamp()
            if error:
                analysis_tasks[task_id]['error'] = error
        _prune_analysis_tasks_locked()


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
        progress(5, 'Connecting to Gmail...')
        progress(10, 'Fetching emails from inbox...')
        with flask_app.app_context():
            results, error = run_analysis(
                user_email, oauth_token, progress_callback=progress,
                period=period, from_date=from_date, to_date=to_date,
                max_count=max_count, scan_id=scan_id)
        if error:
            status = 'No emails found' if results is None else 'Analysis finished with problems'
            _update_task(task_id, 0, status, complete=True, error=error)
        else:
            _update_task(task_id, 100, 'Analysis complete!', complete=True)
    except GmailFetchError as exc:
        message = str(exc)
        lowered = message.lower()
        if 'network' in lowered or 'connection' in lowered or 'timeout' in lowered:
            message = 'Network error - could not reach Gmail. Check your connection.'
        elif 'auth' in lowered or 'credential' in lowered or 'token' in lowered or 'permission' in lowered:
            message = 'Gmail rejected the request - your login has expired. Please log out and log in again.'
        _update_task(task_id, 0, 'Could not fetch emails', complete=True, error=message)
    except _Cancelled:
        _update_task(task_id, 0, 'Cancelled by user', complete=True)
    except Exception as exc:
        logger.error("BG task %s failed: %s", task_id, exc)
        _update_task(task_id, 0, 'Analysis failed', complete=True, error=str(exc))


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
        scheme, host = _forwarded_request_origin()
        authorize_params = {'access_type': 'offline'}
        if request.args.get('prompt') == 'consent':
            authorize_params['prompt'] = 'consent'
        return client.authorize_redirect(
            f"{scheme}://{host}/callback/{provider}", nonce=nonce,
            **authorize_params)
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
            session['oauth_token'] = {
                key: token[key] for key in (
                    'access_token', 'refresh_token', 'token_type', 'scope',
                    'expires_at') if key in token
            }
            session.permanent = True
            login_user(User(user_info), remember=True)
            flash(f'Welcome, {user_info.get("name", "User")}!', 'success')
            return redirect(url_for('dashboard'))
        flash('Authentication failed.', 'error')
    except Exception as e:
        logger.error(f"OAuth callback error: {e}")
        flash('Authentication failed. Please try again.', 'error')
    return redirect(url_for('login'))


@app.route('/logout', methods=['POST'])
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
    """Check that Ollama is serving the configured model; never start it."""
    try:
        response = requests.get(OLLAMA_BASE_URL + '/api/tags', timeout=2)
        if response.status_code != 200:
            return 'offline'
        models = {row.get('name') for row in response.json().get('models', [])}
        return 'ready' if OLLAMA_MODEL in models else 'model_missing'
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
                           current_time=current_time, current_date=current_date)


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
        key = _analytics_category_key(e.category)
        cat_counts[key] = cat_counts.get(key, 0) + 1

    # Divide by ALL rows, not just the ones carrying a score. This filtered
    # out rows with a NULL/0 urgency_score, so on the current scan it
    # averaged 42 emails and reported 23.9 while the true mean over all 94
    # is 10.7 -- more than double. A missing score is a zero for a mean,
    # otherwise the average describes only the subset that happened to
    # score, which is not what the card claims.
    avg_urgency = (round(sum(e.urgency_score or 0 for e in recent) / len(recent), 1)
                   if recent else 0)
    # Read the stored level, which uses the shared High >= 70 / Medium 41-69 /
    # Low 0-40 thresholds.
    high_urgency = sum(1 for e in recent if e.urgency_level == 'High')

    # Top 5 over the windowed set. It used to apply its own 7-day filter
    # inside a scan-wide list, which made the label and the data two different
    # things; the window is now the single place that decides scope.
    top5 = sorted([e for e in recent if e.urgency_score],
                  key=lambda e: e.urgency_score, reverse=True)[:5]
    top5_data = [{
        'id': e.id, 'subject': e.subject, 'sender': e.sender,
        'date': format_user_date(e.date),
        'category': _analytics_category_key(e.category),
        'urgency_score': e.urgency_score or 0, 'urgency_level': e.urgency_level,
        'date_utc': (e.date.isoformat() + 'Z') if e.date else '',
        # Display label + colour so the template and the client never re-derive
        # the 'legitimate' -> 'Not Spam' mapping and risk disagreeing.
        'category_label': CATEGORY_DISPLAY_NAMES[_analytics_category_key(e.category)],
        'category_color': CATEGORY_HEX[_analytics_category_key(e.category)],
        # Icon too, from the same _cat_meta() map the results page uses, so the
        # category marker in this table is the same glyph the rest of the app
        # shows rather than a third hand-maintained mapping.
        'category_icon': CATEGORY_ICONS[_analytics_category_key(e.category)],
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
    # Bands use the shared risk-level thresholds.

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
        level.lower(): sum(1 for v in risk_trend_values
                           if risk_level_for_score(v) == level)
        for level in ('Low', 'Medium', 'High')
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
                key = _analytics_category_key(e.category)
                _vol[dk][key] = _vol[dk].get(key, 0) + 1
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

    category_order = CATEGORIES_ALL + (['unclassified'] if cat_counts.get('unclassified') else [])
    chart_labels = CHART_LABELS_ALT + (['Unclassified'] if cat_counts.get('unclassified') else [])

    payload = {
        'total_count': len(recent), 'avg_urgency': avg_urgency,
        'high_urgency_count': high_urgency,
        'category_counts': sort_category_counts(cat_counts),
        # Canonical tie-break order, so the client can reproduce this sort
        # exactly instead of relying on JSON key order.
        'category_order': category_order,
        'top_5_high_urgency': top5_data,
        'top_urgency_window_label': win['label'],
        'chart_labels': chart_labels,
        'chart_data': chart_data_from_counts(cat_counts, chart_labels),
        'risk_percentage': round(risk_pct, 1), 'risk_level': rlevel,
        # Threat count, matching what the Threat Console reports, so "how many
        # threats" has one answer in the app. The percentage above is the single
        # risk figure -- the Threat Console's old second percentage is gone.
        'threats_found': (cat_counts['phishing'] + cat_counts['malware']
                          + cat_counts['spam']),
        'threat_counts': {category: cat_counts[category]
                          for category in THREAT_CATEGORIES},
        'guard_escalations': sum(
            1 for e in recent
            if isinstance(e.risk_breakdown, dict)
            and e.risk_breakdown.get('guard_applied')),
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
        'threats_found': 0,
        'threat_counts': {category: 0 for category in THREAT_CATEGORIES},
        'guard_escalations': 0,
        'safe_count': 0, 'safe_pct': 0.0,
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
        if hasattr(last, 'isoformat'):
            group['last_seen'] = format_user_tz(last, '%d-%m-%Y %I:%M %p')
        else:
            text = str(last or '')
            try:
                parsed = datetime.fromisoformat(text)
                group['last_seen'] = format_user_tz(parsed, '%d-%m-%Y %I:%M %p')
            except ValueError:
                group['last_seen'] = text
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
        analytics_windows=ANALYTICS_WINDOWS))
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
        band = risk_band_for_score(e.risk_score)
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

        stored_rows = Email.query.filter_by(user_email=user_email).all()
        resp = make_response(render_template(
            'threat_console.html',
            threat_data=data,
            threat_windows=ANALYTICS_WINDOWS,
            window_kinds=sorted(WINDOW_KINDS),
            sender_queue=_build_sender_queue(stored_rows),
            action_write_access=_has_write_access(user_email)))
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


def resolve_scan(user_email, allow_empty=False):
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

    Candidates are validated against stored emails unless allow_empty is true.
    Result views opt in so a completed zero-email scan has a meaningful empty
    state instead of looking like no scan ever ran.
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

    row = ScanSession.recall(user_email, allow_empty=allow_empty)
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
    # Historical is_spam values included non-threat bulk mail. Threat totals use
    # categories so old rows cannot inflate the card or disagree with its filter.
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
            scan_id, _scope = resolve_scan(user_email, allow_empty=True)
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
        # Category-driven so historical is_spam values cannot count bulk mail as
        # a threat or make this filter disagree with the category distribution.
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

        # An empty scan and an empty filter both render in place. Redirecting an
        # empty all-history view made the Run Analysis empty state unreachable.

        results = [_email_to_dict(e) for e in rows]
        summary = _build_results_summary([_email_to_dict(e) for e in all_rows])
        # With a category filter the list is a subset, so the pager's denominator
        # must be the filtered total rather than the scan total.
        meta['total'] = query.count()
        return render_template('results.html', results=results, summary=summary,
                               current_category=cat_filter, current_sort=sort_by,
                               current_scope=scope, current_view=view_filter,
                               scan_total=scan_total,
                               action_states=_action_state_map(
                                   user_email, _row_ids(results)),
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

    scope = request.args.get('scope', 'current')
    if scope != 'all':
        scan_id, _scope = resolve_scan(user_email, allow_empty=True)
        if not scan_id:
            return jsonify({'error': 'no_scan'}), 409

    try:
        query = Email.query.filter_by(user_email=user_email)
        if scope != 'all':
            query = query.filter(Email.scan_id == scan_id)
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
            fragment_states = _action_state_map(get_user_email(),
                                                [row['id'] for row in both])
            rows_html = render_template('_email_rows_fragment.html',
                                        part='rows', emails=both,
                                        action_states=fragment_states)
            cards_html = render_template('_email_rows_fragment.html',
                                         part='cards', emails=both,
                                         action_states=fragment_states)
        return jsonify({
            'rows_html': rows_html,
            'cards_html': cards_html,
            'meta': meta,
            'cat_meta': _cat_meta(),
            'view': view_filter,
            'sort': sort_by,
            'scope': scope,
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
        scan_id, _scope = resolve_scan(user_email, allow_empty=True)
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

        # Empty scans and zero-match filters both keep the user on this page.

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
                               action_states=_action_state_map(
                                   get_user_email(), _row_ids(results)),
                               scope_label=describe_scope(session.get('scan_scope')),
                               action_write_access=_has_write_access(),
                               **meta)
    except Exception as e:
        logger.error(f"Error in last_scan_page: {e}")
        flash(f'Error loading results: {e}', 'error')
        return redirect(url_for('dashboard'))


# ── Email Analysis (sync) ─────────────────────────────────────────────────────

@app.route('/analyze_emails', methods=['POST'])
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
            pred = predictor.predict_single(prepare_for_model(text))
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
            'model_source': pred.get('model_source', 'unknown'),
            'degraded': pred.get('model_source') != 'roberta+ensemble',
            'guard_applied': pred.get('guard_applied'),
            'probabilities': {k: v * 100 for k, v in pred['probabilities'].items()},
            'spam_probability': pred['confidence'] if pred['is_spam'] else max(0, 100 - pred['confidence']),
            'analysis_time': round((datetime.now() - start).total_seconds(), 2),
        }
        return jsonify(result)
    except Exception:
        return jsonify({'error': 'Analysis failed'}), 500


def _runtime_health():
    roberta_ready = bool(getattr(predictor, 'roberta_healthy', False))
    ensemble_ready = getattr(predictor, 'ensemble_model', None) is not None
    model_ready = bool(predictor.is_trained and (roberta_ready or ensemble_ready))
    full_fusion = roberta_ready and ensemble_ready
    model_status = 'active' if full_fusion else ('degraded' if model_ready else 'unavailable')

    database_ready = True
    try:
        db.session.execute(text('SELECT 1'))
    except Exception as exc:
        database_ready = False
        db.session.rollback()
        logger.error('Database readiness check failed: %s', exc)

    attachment_parsers = {
        name: importlib.util.find_spec(name) is not None
        for name in ('pypdf', 'docx')
    }
    parsers_ready = all(attachment_parsers.values())
    core_ready = database_ready and model_ready
    ready = core_ready and parsers_ready
    return {
        'status': 'healthy' if ready and full_fusion else ('degraded' if core_ready else 'unhealthy'),
        'ready': ready,
        'database': {'ready': database_ready},
        'gmail': last_fetch_status(),
        'classifier': {
            'ready': model_ready,
            'status': model_status,
            'full_fusion': full_fusion,
            'roberta_ready': roberta_ready,
            'ensemble_ready': ensemble_ready,
        },
        'attachment_parsers': attachment_parsers,
        'optional_services': {
            'dns': importlib.util.find_spec('dns') is not None,
            'explanation': 'configured_not_probed',
        },
    }


@app.route('/api/status')
@login_required
def api_status():
    health = _runtime_health()
    return jsonify({
        'api_version': '2.0',
        'model_status': health['classifier']['status'],
        'ready': health['ready'],
        'degraded': health['status'] == 'degraded',
        'gmail': 'throttled' if health['gmail']['throttled'] else 'ready',
        'retry_after': int(health['gmail']['retry_after'] or 0),
        'gmail_failed': int(health['gmail']['failed'] or 0),
        'services': health,
        'supported_categories': predictor.categories,
        'risk_levels': ['Low', 'Medium', 'High'],
        'endpoints': {
            'analyze_text': '/api/analyze_text',
            'start_analysis': '/api/start_analysis', 'status': '/api/status',
        }
    })


@app.route('/health')
def health_check():
    health = _runtime_health()
    return jsonify({
        **health,
        'live': True,
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'model_loaded': health['classifier']['ready'],
        'risk_assessment': 'active' if health['ready'] else 'unavailable',
    })


@app.route('/set-timezone', methods=['POST'])
def set_timezone():
    # The base template posts this on every page load. For anonymous
    # visitors there is nothing to remember, and bouncing them through
    # @login_required queued a "Please log in" flash that leaked onto the
    # page after the next successful login. Answer quietly instead.
    if not get_user_email():
        return '', 204
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({'ok': False, 'reason': 'invalid_preferences'}), 400

    tz = payload.get('tz')
    locale = payload.get('locale')
    if tz is None and locale is None:
        return jsonify({'ok': False, 'reason': 'invalid_preferences'}), 400
    if tz is not None:
        if not isinstance(tz, str) or not tz.strip():
            return jsonify({'ok': False, 'reason': 'invalid_timezone'}), 400
        tz = tz.strip()
        try:
            ZoneInfo(tz)
        except Exception:
            return jsonify({'ok': False, 'reason': 'invalid_timezone'}), 400
    if locale is not None:
        if not isinstance(locale, str) or not locale.strip() or len(locale) > 32:
            return jsonify({'ok': False, 'reason': 'invalid_locale'}), 400
        try:
            locale = str(Locale.parse(locale.strip().replace('-', '_'), sep='_'))
        except Exception:
            return jsonify({'ok': False, 'reason': 'invalid_locale'}), 400

    if tz is not None:
        session['timezone'] = tz
    if locale is not None:
        session['locale'] = locale
    return jsonify({'ok': True, 'timezone': get_user_timezone(),
                    'locale': get_user_locale()})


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
        threats = sum(1 for e in recent if e.category in THREAT_CATEGORIES)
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
    body = body or record.snippet or ''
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

        try:
            attachment_info = _inspect_email_attachments(full, gmail_client)
        except Exception as exc:
            logger.warning('Attachment inspection failed for %s: %s', email_id, exc)
            refs = full.get('attachments') or []
            attachment_info = {
                'count': len(refs), 'scanned': 0,
                'findings': [dict(ref, status='unavailable') for ref in refs],
                'snippet': '', 'prepared_text': '', 'attachment_boost': 0,
                'status': 'unavailable' if refs else 'empty',
                'reasons': ['Attachment inspection failed; no threat assumed'],
                'classifications': [],
            }
        risk_before = int(record.risk_score or 0)
        breakdown = _recompute_attachment_risk(
            record, attachment_info, full.get('subject') or record.subject or '',
            full.get('body_text') or full.get('snippet') or record.body or '',
            full.get('sender') or record.sender or '')
        breakdown = _refreshed_signal_breakdown(
            breakdown, 'attachment_findings', attachment_info, risk_before,
            source='detail_view', risk_after=record.risk_score)
        _invalidate_attachment_explanation(record, attachment_info)
        record.risk_breakdown = breakdown
        record.updated_at = datetime.utcnow()
        analysis = {
            'category': record.category,
            'category_info': predictor.get_category_info(record.category) if record.category else None,
            'is_spam': record.is_spam, 'risk_score': record.risk_score or 0,
            'risk_level': record.risk_level, 'confidence': record.confidence or 0.0,
            'urgency_score': record.urgency_score or 0, 'urgency_level': record.urgency_level,
            'risk_breakdown': breakdown, 'explanation_summary': record.explanation_summary,
        }

        email_data = {
            'id': full['id'], 'subject': full['subject'], 'sender': full['sender'],
            'sender_display': full['sender_display'],
            'date': format_user_date(record.date) if record.date else full['date'],
            'date_utc': record.date.isoformat() + 'Z' if record.date else '',
            'to': full['to'], 'cc': full['cc'],
            'body_html': sanitize_email_html(full['body_html']),
            'body_text': full['body_text'], 'body_type': full['body_type'], 'snippet': full['snippet'],
            'attachments': _public_attachment_refs(
                attachment_info.get('findings'),
                attachment_info.get('classifications')),
        }

        # AI explanation is generated ONCE per email and cached in the DB.
        # On failure the detail view shows a retry state only; it never shows
        # the short rule-based summary as if it were the AI explanation.
        ai_text, ai_available = _resolve_explanation(
            record,
            email_data.get('subject', ''),
            email_data.get('body_text') or email_data.get('snippet') or record.snippet or '',
            analysis.get('category', 'unknown'),
            analysis.get('confidence', 0.0),
            full.get('sender_display') or record.sender or '',
        )
        analysis['explanation_summary'] = ai_text or ''
        analysis['ai_available'] = ai_available
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()
            logger.warning('Failed to save refreshed evidence for email %s', email_id)

        if is_ajax:
            return jsonify({'success': True, 'email': email_data, 'analysis': analysis})
        return render_template('email_view.html', email=email_data, analysis=analysis,
                               user=current_user)
    except Exception as e:
        logger.error(f"Error in view_email: {e}")
        return err_resp('An error occurred while loading the email', 500)


def _detail_gmail_client():
    token = session.get('oauth_token')
    if not token:
        return None
    return GmailClient(_ensure_refresh_token(token, get_user_email()))


@app.route('/email/<email_id>/domain/recheck', methods=['POST'])
@login_required
@rate_limit(max_req=5, window=60, cooldown=True)
def recheck_email_domain(email_id):
    user_email = get_user_email()
    record = Email.query.filter_by(id=email_id, user_email=user_email).first()
    if not record:
        return jsonify({'ok': False, 'reason': 'not_found',
                        'error': 'Email not found'}), 404
    try:
        client = _detail_gmail_client()
        full = client.get_full_email(email_id) if client else None
    except Exception:
        full = None
    if not full:
        return jsonify({'ok': False, 'reason': 'gmail_unavailable',
                        'error': 'Unable to load current message headers from Gmail'}), 502

    signal = analyze_domain(full.get('sender') or record.sender,
                            full.get('headers') or [], network=True, cache={})
    breakdown = _refreshed_signal_breakdown(
        record.risk_breakdown or {}, 'domain_evidence', signal,
        record.risk_score or 0)
    try:
        _persist_signal_evidence(db.session, email_id, user_email, signal,
                                 None, strict=True)
        record.risk_breakdown = breakdown
        record.updated_at = datetime.utcnow()
        db.session.commit()
    except Exception:
        db.session.rollback()
        logger.exception('Domain recheck persistence failed for %s', email_id)
        return jsonify({'ok': False, 'reason': 'persistence_failed',
                        'error': 'Domain evidence could not be saved'}), 500
    return jsonify({'ok': True, 'domain_evidence': signal,
                    'signal_refresh': breakdown['signal_refresh'],
                    'message': 'Domain evidence refreshed; risk score was not recomputed.'})


@app.route('/email/<email_id>/attachments/retry', methods=['POST'])
@login_required
@rate_limit(max_req=5, window=60, cooldown=True)
def retry_email_attachments(email_id):
    user_email = get_user_email()
    record = Email.query.filter_by(id=email_id, user_email=user_email).first()
    if not record:
        return jsonify({'ok': False, 'reason': 'not_found',
                        'error': 'Email not found'}), 404
    try:
        client = _detail_gmail_client()
        full = client.get_full_email(email_id) if client else None
        if not full:
            raise RuntimeError('Gmail content unavailable')
        attachment_info = _inspect_email_attachments(full, client)
    except Exception:
        return jsonify({'ok': False, 'reason': 'gmail_unavailable',
                        'error': 'Unable to load current attachments from Gmail'}), 502

    risk_before = int(record.risk_score or 0)
    breakdown = _recompute_attachment_risk(
        record, attachment_info, full.get('subject') or record.subject or '',
        full.get('body_text') or full.get('snippet') or record.body or '',
        full.get('sender') or record.sender or '')
    breakdown = _refreshed_signal_breakdown(
        breakdown, 'attachment_findings', attachment_info, risk_before,
        risk_after=record.risk_score)
    _invalidate_attachment_explanation(record, attachment_info)
    try:
        _persist_signal_evidence(db.session, email_id, user_email, None,
                                 attachment_info, strict=True)
        record.risk_breakdown = breakdown
        record.updated_at = datetime.utcnow()
        db.session.commit()
    except Exception:
        db.session.rollback()
        logger.exception('Attachment retry persistence failed for %s', email_id)
        return jsonify({'ok': False, 'reason': 'persistence_failed',
                        'error': 'Attachment evidence could not be saved'}), 500
    return jsonify({
        'ok': True, 'attachment_findings': attachment_info,
        'attachments': _public_attachment_refs(
            attachment_info.get('findings'), attachment_info.get('classifications')),
        'signal_refresh': breakdown['signal_refresh'],
        'risk_score': record.risk_score, 'risk_level': record.risk_level,
        'urgency_score': record.urgency_score,
        'urgency_level': record.urgency_level,
        'message': 'Attachments rechecked; risk and urgency were recomputed.',
    })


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
    # The human-readable half of the scope, so Results, Last Scan and Analytics
    # can all say what was scanned without re-deriving it from a query string.
    scope = {'period': period, 'from_date': from_date,
             'to_date': to_date, 'max_count': max_count}
    stored = _store_analysis_task(task_id, {
        'progress': 0, 'status': 'Initializing...', 'user_email': user_email,
        'complete': False, 'cancelled': False, 'error': None,
        'timestamp': datetime.now().timestamp(),
        'scan_id': scan_id, 'scope': scope,
    })
    if not stored:
        return jsonify({'error': 'Analysis capacity reached. Try again later.'}), 503

    session['current_scan_id'] = scan_id
    session['scan_scope'] = scope
    # Also write it outside the session. The session copy is lost on browser
    # restart, which used to send /results and /last-scan straight back to the
    # dashboard even though the emails were in the database.
    ScanSession.remember(get_user_email(), scan_id, scope)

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
        _prune_analysis_tasks_locked()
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
        _prune_analysis_tasks_locked()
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


@app.route('/api/summarize_email/<email_id>', methods=['POST'])
@login_required
def summarize_email(email_id):
    """Return a short summary without changing the cached explanation."""
    record = Email.query.filter_by(id=email_id,
                                   user_email=get_user_email()).first_or_404()
    subject = record.subject or ''
    body = record.body or record.snippet or ''
    sender = record.sender or ''
    attachment_info = ((record.risk_breakdown or {}).get(
        'attachment_findings') or {})
    # Summaries must describe current attachment content, not stale stored facts.
    try:
        client = _detail_gmail_client()
        full = client.get_full_email(email_id) if client else None
        if full:
            subject = full.get('subject') or subject
            body = (full.get('body_text') or full.get('snippet') or body)
            sender = full.get('sender') or sender
            if full.get('attachments'):
                attachment_info = _inspect_email_attachments(full, client)
    except Exception as exc:
        logger.warning('Summary attachment inspection failed for %s: %s',
                       email_id, exc)
    summary = generate_ai_summary(
        subject, body, record.category or 'unknown', sender=sender,
        attachment_findings=attachment_info)
    if not summary:
        return jsonify({'ok': False, 'reason': 'ai_unavailable'}), 503
    sender_address = _sender_address(sender)
    sender_domain = extract_sender_domain(sender_address) or 'unknown'
    sender_label = sender_address or sender or 'Unknown sender'
    return jsonify({
        'ok': True,
        'summary': summary,
        'meta': {
            'sender': sender_label,
            'sender_domain': sender_domain,
            'category': record.category or 'unknown',
            'attachment_count': len(attachment_info.get('findings') or []),
        },
    })


# ── Mail actions: review, consent, execute, undo, audit ────────────────────────

_ACTION_CONSEQUENCES = {
    'label': 'Adds the Threat label to each selected message. Reversible for 24 hours.',
    'quarantine': 'Moves each selected message to Spam and out of the inbox. Reversible for 24 hours.',
    'block_sender': ('Creates one Gmail filter per selected sender or domain; '
                     'future mail is archived out of the Inbox, not marked as Spam. '
                     'Reversible for 24 hours.'),
    'delete': 'Moves each selected message to Trash now and schedules permanent deletion after 24 hours. Undo restores it during that window; Cancel stops the purge but leaves it in Trash. Type DELETE to confirm.',
}
_VALID_ACTIONS = frozenset(_ACTION_CONSEQUENCES)
MAX_ACTION_EMAILS = 100
ACTION_REVIEW_MINUTES = 30


def _action_client(user_email):
    """Gmail write adapter, or None when the token lacks write scope."""
    token = _ensure_refresh_token(session.get('oauth_token') or {}, user_email)
    scopes = set(str(token.get('scope', '')).split())
    if 'https://www.googleapis.com/auth/gmail.modify' not in scopes:
        return None
    return GmailActionClient(GmailClient(token))


def _worker_action_client(user_email):
    store = OAuthStore.query.get(user_email)
    if not store or not store.refresh_token:
        return None
    token = _ensure_refresh_token({
        'refresh_token': store.refresh_token,
        'scope': 'https://www.googleapis.com/auth/gmail.modify',
    }, user_email)
    return GmailActionClient(GmailClient(token))


def _has_write_access(user_email=None):
    """Safe check for UI state. Never raises into a page render."""
    try:
        return _action_client(user_email or get_user_email()) is not None
    except Exception:
        return False


def _sender_address(sender):
    address = parseaddr(str(sender or ''))[1].strip()
    if address.count('@') != 1 or any(char in address for char in '\r\n'):
        return ''
    return address


def _get_action_review(token, user_email):
    reviews = session.get('_action_reviews') or {}
    key = str(token or '')
    review = reviews.get(key)
    if not review or review.get('user_email') != user_email:
        return None
    if datetime.now(timezone.utc).timestamp() - review['created_at'] > (
            ACTION_REVIEW_MINUTES * 60):
        reviews.pop(key, None)
        session['_action_reviews'] = reviews
        return None
    return review


@app.route('/actions/review', methods=['POST'])
@login_required
def action_review():
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    action = str(data.get('action') or '')
    if action not in _VALID_ACTIONS:
        return jsonify({'ok': False, 'reason': 'invalid_action'}), 400
    email_ids = data.get('email_ids')
    if email_ids is None:
        email_ids = [data.get('email_id')]
    if not isinstance(email_ids, list):
        return jsonify({'ok': False, 'reason': 'invalid_selection'}), 400
    email_ids = list(dict.fromkeys(str(value or '') for value in email_ids))
    if not email_ids or len(email_ids) > MAX_ACTION_EMAILS or not all(email_ids):
        return jsonify({'ok': False, 'reason': 'invalid_selection'}), 400
    user_email = get_user_email()
    rows = Email.query.filter(
        Email.id.in_(email_ids), Email.user_email == user_email).all()
    by_id = {row.id: row for row in rows}
    if len(rows) != len(email_ids):
        return jsonify({'ok': False, 'reason': 'email_not_found'}), 404

    if action == 'block_sender':
        block_scope = str(data.get('block_scope') or 'senders')
        if block_scope not in ('senders', 'domains'):
            return jsonify({'ok': False, 'reason': 'invalid_action'}), 400
        targets = {}
        for email_id in email_ids:
            row = by_id[email_id]
            address = _sender_address(row.sender)
            if not address:
                return jsonify({'ok': False, 'reason': 'sender_unavailable'}), 400
            domain = extract_sender_domain(address)
            target = '@' + domain if block_scope == 'domains' else address
            if not target:
                return jsonify({'ok': False, 'reason': 'sender_unavailable'}), 400
            targets.setdefault(target, email_id)
        items = [{'email_id': email_id, 'action': action, 'target': target}
                 for target, email_id in targets.items()]
    else:
        items = [{'email_id': email_id, 'action': action,
                  'target': 'Threat' if action == 'label' else email_id}
                 for email_id in email_ids]

    token = secrets.token_urlsafe(24)
    display_targets = ([item['target'] for item in items[:5]]
                       if action == 'block_sender' else [{
                           'label': 'Threat label',
                           'quarantine': 'Spam, out of Inbox',
                           'delete': 'Trash now; permanent delete after 24 hours',
                       }[action]])
    review = {
        'review_token': token, 'user_email': user_email, 'action': action,
        'email_ids': email_ids, 'items': items,
        'messages': [{
            'email_id': row.id,
            'subject': (row.subject or '(no subject)')[:500],
            'sender': row.sender or '',
        } for row in (by_id[email_id] for email_id in email_ids)],
        'targets': display_targets,
        'item_count': len(items),
        'consequences': _ACTION_CONSEQUENCES[action],
        'requires_confirmation': action == 'delete',
        'undo_available': True,
        'cancellable': action == 'delete',
        'created_at': datetime.now(timezone.utc).timestamp(),
    }
    reviews = session.get('_action_reviews') or {}
    cutoff = review['created_at'] - ACTION_REVIEW_MINUTES * 60
    reviews = {key: value for key, value in reviews.items()
               if value.get('created_at', 0) >= cutoff}
    while len(reviews) >= 20:
        reviews.pop(next(iter(reviews)))
    reviews[token] = review
    session['_action_reviews'] = reviews
    return jsonify({'ok': True, 'review': review})


@app.route('/actions/consent', methods=['POST'])
@login_required
def action_consent():
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    user_email = get_user_email()
    review = _get_action_review(data.get('review_token'), user_email)
    if review is None:
        return jsonify({'ok': False, 'reason': 'review_not_found'}), 404
    request_key = str(data.get('request_key') or '')
    if not 8 <= len(request_key) <= 100:
        return jsonify({'ok': False, 'reason': 'request_key_required'}), 400
    if review['action'] == 'delete' and str(data.get('confirm_text') or '') != CONFIRM_TEXT:
        return jsonify({'ok': False, 'reason': 'confirmation_required'}), 400
    items = []
    for index, item in enumerate(review['items']):
        reviewed = dict(item)
        reviewed['request_key'] = ('%s:%d' % (request_key, index))[:128]
        items.append(reviewed)
    try:
        tokens = request_consent(user_email, items, reason='Reviewed selection')
    except ValueError as exc:
        return jsonify({'ok': False, 'reason': str(exc)}), 400
    return jsonify({'ok': True, 'tokens': tokens,
                    'token': tokens[0] if len(tokens) == 1 else None})


@app.route('/actions/execute', methods=['POST'])
@login_required
def action_execute():
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    user_email = get_user_email()
    client = _action_client(user_email)
    if client is None:
        return jsonify({'ok': False, 'reason': 'write_access_required'}), 403
    result = execute_action(
        str(data.get('token') or ''), user_email, client,
        confirm_text=str(data.get('confirm_text') or ''))
    status = 200 if result['ok'] else (
        409 if result.get('reason') == 'action_in_progress' else
        404 if result.get('reason') == 'consent_required' else 400)
    return jsonify(result), status


@app.route('/actions/undo', methods=['POST'])
@login_required
def action_undo():
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    client = _action_client(get_user_email())
    if client is None:
        return jsonify({'ok': False, 'reason': 'write_access_required'}), 403
    result = undo_action(str(data.get('token') or ''), get_user_email(), client)
    status = 200 if result['ok'] else (
        404 if result.get('reason') == 'undo_unavailable' else 400)
    return jsonify(result), status


@app.route('/actions/cancel', methods=['POST'])
@login_required
def action_cancel():
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    try:
        audit_id = int(data.get('audit_id'))
    except (TypeError, ValueError):
        return jsonify({'ok': False, 'reason': 'invalid_action'}), 400
    result = cancel_scheduled_delete(audit_id, get_user_email())
    status = 200 if result['ok'] else (
        404 if result.get('reason') == 'delete_not_found' else 409)
    return jsonify(result), status


@app.route('/actions/cancel_pending', methods=['POST'])
@login_required
def action_cancel_pending():
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    tokens = data.get('tokens')
    if not isinstance(tokens, list):
        return jsonify({'ok': False, 'reason': 'invalid_action'}), 400
    return jsonify(cancel_pending_actions(tokens, get_user_email()))


@app.route('/actions/audit', methods=['GET'])
@login_required
def action_audit():
    response = jsonify({'ok': True, 'rows': list_audit(get_user_email())})
    response.headers['Cache-Control'] = 'no-store'
    return response


def _row_ids(rows):
    """Email ids from ORM objects or the dict form the views also use."""
    return [row['id'] if isinstance(row, dict) else row.id for row in rows]


def _action_state_map(user_email, email_ids):
    """Newest undo row per email, as plain dicts for the toolbar and rows.

    active  -> undo_token present, expired False, done False
    expired -> no token, expired True (window over, still undo-less)
    used    -> no token, done True
    """
    states = {}
    ids = [email_id for email_id in email_ids if email_id][:200]
    if not ids:
        return states
    rows = (ActionUndo.query
            .filter(ActionUndo.user_email == user_email,
                    ActionUndo.email_id.in_(ids))
            .order_by(ActionUndo.created_at.desc(), ActionUndo.id.desc())
            .all())
    now = datetime.utcnow()
    # Was the row re-analysed after the action was taken? The scan upserts the
    # same Email row, so a newer updated_at than the undo row means the
    # displayed analysis no longer belongs to the scan the user actioned.
    updated = dict(db.session.query(Email.id, Email.updated_at).filter(
        Email.user_email == user_email, Email.id.in_(ids)).all())
    for row in rows:
        if row.email_id in states:
            continue  # newest row per email wins
        expired = bool(row.expires_at and row.expires_at <= now)
        active = row.state == 'active' and not expired
        email_updated = updated.get(row.email_id)
        states[row.email_id] = {
            'action': row.action,
            'done': not active,
            'expired': expired and row.state == 'active',
            'stale_scan': bool(row.created_at and email_updated
                               and email_updated > row.created_at),
            'undo_token': row.token if active else None,
            'expires_at': row.expires_at.isoformat() if row.expires_at else None,
        }
    return states


@app.route('/actions/state', methods=['GET'])
@login_required
def action_state():
    """Per-email action state for the results toolbar.

    An email that was already actioned must offer its undo instead of the
    same action again; an expired undo is reported without a token so the
    toolbar can say "already done" instead of silently re-offering it.
    """
    ids = [part for part in (request.args.get('email_ids') or '').split(',')
           if part]
    response = jsonify({'ok': True,
                        'states': _action_state_map(get_user_email(), ids)})
    response.headers['Cache-Control'] = 'no-store'
    return response


@app.cli.group('mail-actions')
def mail_actions_cli():
    """Durable mailbox-action worker commands."""


@mail_actions_cli.command('run-due')
def mail_actions_run_due():
    """Permanently purge consented trash whose 24-hour delay has elapsed."""
    with app.app_context():
        summary = run_due_deletes(_worker_action_client)
    click.echo(json.dumps(summary, sort_keys=True))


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
