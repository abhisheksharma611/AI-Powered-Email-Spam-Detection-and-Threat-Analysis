import os
import re
import requests
import logging
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)

# ── Local Ollama (active — gemma2:2b only) ─────────────────────────────
OLLAMA_BASE_URL = os.environ.get('OLLAMA_BASE_URL', 'http://localhost:11434').rstrip('/')
OLLAMA_MODEL = os.environ.get('OLLAMA_MODEL', 'gemma2:2b')
OLLAMA_TIMEOUT = int(os.environ.get('OLLAMA_TIMEOUT', '90'))
OLLAMA_NUM_CTX = int(os.environ.get('OLLAMA_NUM_CTX', '4096'))
# Target output: about 70 words (verdict + URL check + advice).
# num_predict is a hard ceiling; the prompt aims near 70, _cap_words pins it.
# 190, not 100: a 70-word answer runs about 95-115 tokens, so a 100-token
# ceiling truncated the closing action sentence on the longer runs -- the one
# line the reader most needs. The request used to hardcode 190 here while this
# variable sat unread, so the knob was dead: .env and the README both
# advertised a value that never reached Ollama.
OLLAMA_NUM_PREDICT = int(os.environ.get('OLLAMA_NUM_PREDICT', '300'))
# Model stays in VRAM only 5 min after last explanation (no background run).
OLLAMA_KEEP_ALIVE = os.environ.get('OLLAMA_KEEP_ALIVE', '5m')

# ── Category groups: drive the safety-critical branch of the prompt ─────────
# The old prompt said "Safe mail means no action needed" as a flat instruction,
# and four of the seven models tested copied that phrase verbatim onto PHISHING
# and MALWARE emails (qwen2.5:1.5b said it on the malware row). The condition
# has to be explicit and machine-checkable, which is what these two sets do.
THREAT_CATEGORIES = frozenset({'phishing', 'malware', 'spam'})
SAFE_CATEGORIES = frozenset({'legitimate', 'not spam', 'promotion', 'newsletter'})


def is_threat_category(category: str) -> bool:
    c = (category or '').strip().lower()
    return c in THREAT_CATEGORIES or c not in SAFE_CATEGORIES


# ── System prompt, version B (evidence-first) ──────────────────────────────
# Rewritten 2026-10-13 after benchmarking 7 models x 10 real emails.
#
# Why the old one leaked: (a) "Safe mail means no action needed" was stated
# unconditionally, so models applied it to threats; (b) "you MUST write each
# domain name" applied even when the email had no links, so llama3.2:3b
# invented 'langchain-community.tk' that was not in the email; (c) "Sentence 1/2/3"
# was advice, not a contract, so nothing stopped a CoT-trained model narrating
# its own reasoning (minicpm5-2b leaked on 6 of 7 cases).
#
# B fixes all three: the model SELECTS from server-extracted FACTS instead of
# recalling them (so a domain is either supplied or explicitly "none"), the
# safe/threat branch is spelled out per category, and the output contract is
# explicit. Trust-but-verify still applies -- see _validate_output.
#
# 2026-10-20: this system prompt said "exactly three sentences" while the
# user prompt said "Write FOUR to six sentences". The model had to pick one and
# the outcomes diverged: gemma2:2b landed on 69 words and kept the action
# sentence, gemma3:1b followed the user prompt and ran to 122 words, which
# tripped the 110-word _cap_words ceiling in 89% of runs and truncated the
# closing action -- the one line the reader most needs. Both halves now say
# three sentences, and the user prompt says to fold the five content items
# into those three rather than one sentence each.
_SYSTEM_PROMPT = (
    "You are an email security analyst. Explain one classification to a "
    "non-technical inbox owner in four to five sentences, about 120 to 160 "
    "words in total.\n"
    "Output ONLY those sentences. No preamble, no lists, no bullet "
    "points, no markdown, no restating these rules."
)

_USER_PROMPT_TEMPLATE = """VERDICT: {category} at {confidence:.0f}% confidence.

FACTS (use these; invent nothing beyond them):
- Sender: {sender}
- Subject: {subject}
- Body excerpt: {body}
- Links: {links}
- Call to action: {cta}
- Domain check: {domain_facts}
- Attachments: {attachment_facts}
- Risk components: {risk_facts}

Write four to five sentences of plain English for a non-technical inbox owner,
about 120 to 160 words in total.

Required content, in this order -- these are what to COVER, not one sentence
each. Fold them into the sentences above. The action for the reader must be
LAST; if a sentence is going to be dropped, it is never that one.
1. State the verdict: this email is {category}, judged {confidence:.0f}% confident.
2. Explain WHY, in your own words, using specifics from the FACTS above. Quote or
   name the concrete thing that gives it away - the exact claim it makes, the
   exact thing it asks you to do, the exact wording it uses. Do NOT write generic
   filler like "the email is suspicious" or "it contains no links". Each email is
   different, so your wording must be too.
3. If Links is not "none", name the listed domains and say whether the sender
   name in the FACTS matches that domain. If Links IS "none", do NOT claim the
   email has no links or no call to action unless the Call to action line also
   says none - many marketing emails hide their links in buttons.
4. If Call to action is not "none", say exactly what the email wants you to do.
5. Explain the Domain check in plain words. If it says "unavailable", say no
   threat is assumed from missing DNS data.
6. If Attachments is not "none", say what was found. Never claim a file is safe
   just because text extraction failed.
7. End with the action for the reader: {action}

Rules:
- Never call a threat email safe.
- Never invent a domain, quote or detail that is not in the FACTS.
- Write like a person explaining it to a colleague, not like a form being filled
  in. Vary your sentence openings; do not begin every sentence the same way.
- Output only the explanation."""

# The action sentence is decided HERE, server-side, not offered to the model as a
# choice. Presenting both branches in the prompt was the bug: the model took the
# threat branch for ordinary promotion mail and told the user to "delete the
# email". A 1.5B model reliably follows an instruction and unreliably picks the
# right one, so the branch must not be a decision left open.
#
# Wording is a ROTATION rather than one fixed string. "No action is needed and
# the email can stay in the inbox" repeated verbatim on every safe email read as
# boilerplate and was called out as generic; four variants give the safe path
# some variety without handing the choice back to the model.
_ACTION_THREAT = (
    "tell the reader not to click any links, not reply, not open any "
    "attachment, and to delete it."
)
_ACTION_SAFE_VARIANTS = (
    "say the reader can leave this one alone; it needs no action.",
    "say this is safe mail and there is nothing the reader needs to do about it.",
    "say no response is needed and the email can just be left where it is.",
    "say the reader can archive or ignore it, since there is nothing to act on.",
)
_ACTION_SAFE = _ACTION_SAFE_VARIANTS[0]


def _pick_action(category: str, variant_key: str = '') -> str:
    """Threat vs safe action, decided server-side, with rotation on the safe path.

    `variant_key` (the email id) keeps the choice stable for one email, so a
    re-generation does not flip the wording between page loads.
    """
    if is_threat_category(category):
        return _ACTION_THREAT
    if not variant_key:
        return _ACTION_SAFE_VARIANTS[0]
    idx = sum(bytearray(str(variant_key).encode('utf-8'))) % len(_ACTION_SAFE_VARIANTS)
    return _ACTION_SAFE_VARIANTS[idx]

_URL_RE = re.compile(r'https?://\S+|www\.\S+|\S+\.(com|net|org|io|tk|ru|xyz|top|info|biz)\S*', re.IGNORECASE)


def _extract_domains(text: str) -> list:
    """Clean domain names from raw URLs (no tracking junk passed to model)."""
    from urllib.parse import urlparse
    domains = []
    for m in _URL_RE.finditer(text or ''):
        raw = m.group(0)
        url = raw if raw.startswith('http') else 'http://' + raw
        try:
            host = urlparse(url).hostname or ''
        except Exception:
            host = ''
        host = host.lower().lstrip('www.')
        if host and host not in domains:
            domains.append(host)
    return domains[:5]


_SENDER_DOMAIN_RE = re.compile(
    r'^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$')


def _sender_address_domain(sender: str) -> str:
    """The domain of the mail's actual From: address -- never the display name.

    Added 2026-10-20. The allowed-domain set decides what counts as a
    hallucination, and it was built from subject + body only. But the sender
    string is ALSO a fact handed to the model in the FACTS block, so a model
    that names the sender's own domain is quoting us, not inventing it.

    Measured consequence of getting this wrong: on the PayPal spoof
    (donotreply@paypal.com, no extractable URL in the body) the model said
    "the sender donotreply@paypal.com asks you to verify your identity" --
    exactly right -- and _validate_output rejected it as
    `invented_domain:paypal.com`, so the reader got the rule-based fallback
    instead of the explanation. That hit 2 of the 3 threat emails in the live
    inbox and cost gemma3:1b 3 of 18 benchmark runs.

    The display name is deliberately excluded. It is attacker-controlled
    ("PayPal Support <support@evil.com>"), so a brand name in it must never
    widen the allowed set -- only the real address may. Returns '' when the
    sender carries no usable address.
    """
    s = (sender or '').strip()
    if not s:
        return ''
    m = re.search(r'<([^>]+)>', s)          # Google <no-reply@accounts.google.com>
    addr = (m.group(1) if m else s).strip()
    if '@' not in addr:
        return ''
    domain = addr.rsplit('@', 1)[1].strip().strip('>').strip('.').lower()
    return domain if _SENDER_DOMAIN_RE.match(domain) else ''


def _strip_urls(text: str) -> str:
    """Delete URLs (incl. bare tracking domains) so model can't quote them."""
    text = _URL_RE.sub('', text)
    return re.sub(r'\s+', ' ', text).strip()


def _inline_domains(text: str) -> str:
    """Replace each raw URL with '(link to domain)' — model sees clean names."""
    from urllib.parse import urlparse

    def _rep(m):
        raw = m.group(0)
        url = raw if raw.startswith('http') else 'http://' + raw
        try:
            host = (urlparse(url).hostname or '').lower().lstrip('www.')
        except Exception:
            host = ''
        return f'(link to {host})' if host else '(link)'

    return re.sub(r'\s+', ' ', _URL_RE.sub(_rep, text or '')).strip()


_FULL_URL_RE = re.compile(r'https?://\S+|www\.\S+', re.IGNORECASE)


def _clean_output(text: str) -> str:
    """Remove full URLs/tracking junk but KEEP bare domain names for user."""
    text = text.replace('[link]', '').strip()
    text = _FULL_URL_RE.sub('', text)
    # Strip the prompt's own scaffolding when the model echoes it. gemma2:2b
    # writes "VERDICT: ..." / "FACTS: ..." / "ACTION: ..." because those words
    # appear in the prompt. Harmless in the body, but the user should read a
    # paragraph, not the instruction template.
    text = re.sub(r'\b(VERDICT|FACTS|ACTION|EVIDENCE|THE VERDICT|THE EVIDENCE|'
                  r'THE ACTION)\s*:\s*', '', text, flags=re.IGNORECASE)
    # Drop any leading instruction fragment the model quoted verbatim, leaving
    # the actual verdict. "say the email is phishing, and give the confidence
    # figure. 88% confidence." -> "88% confidence."
    text = re.sub(
        r'^\s*(?:say the email is\s+\S+,\s*)?(?:and\s+)?'
        r'(?:state that the email is\s+\S+,\s*)?'
        r'(?:and\s+)?give the confidence(?: figure)?[.\s]*',
        '', text, flags=re.IGNORECASE)
    text = re.sub(r'\s+', ' ', text).strip()
    # Capitalise. Stripping "VERDICT:" leaves the remainder lower-case, so the
    # explanation reached the UI starting "the email is phishing...". Fix the
    # first letter of the text and of every sentence after a full stop, but
    # leave "e.g." and initials alone by only touching letter-or-quote starts.
    def _cap(m):
        return m.group(1) + m.group(2).upper()
    text = re.sub(r'(^|[.!?]\s+)([a-z])', _cap, text)
    # An all-lowercase first word after a stripped label may still look odd, so
    # also lift a leading "the email" style opener when it starts the string.
    return text.strip()


def _cap_words(text: str, limit: int = 160) -> str:
    """Cut to last full sentence within `limit` words — never mid-sentence."""
    text = text.replace('[link]', '').strip()
    text = re.sub(r'\s+', ' ', text)
    words = text.split()
    if len(words) <= limit:
        return text
    cut = ' '.join(words[:limit])
    m = list(re.finditer(r'[.!?](?=\s|$)', cut))
    if m:
        return cut[:m[-1].end()].strip()
    return cut.rstrip('.') + '.'


# ── Output validation ──────────────────────────────────────────────────────
# Benchmarked, not theoretical: of seven models tested on real threats,
# qwen2.5:1.5b and smollm2 both emitted "safe mail means no action needed" on
# a MALWARE email, and llama3.2:3b twice told the user to take no action on
# phishing. That is advice-against-threat reaching the UI, so it is rejected here
# rather than trusted to the prompt alone.
_COT_MARKERS = (
    'first, i need', 'first, the user', 'let me', 'i need to', 'i must',
    'i should start', 'the instruction says', 'as an ai', 'thinking:',
    "let's analyze", 'we need to', 'i will now', 'step 1:', 'my task is',
    'the user wants', 'i have to classify', 'according to the prompt',
)
_UNSAFE_ON_THREAT = (
    'no action needed', 'no action is needed', 'no action required',
    'no actions needed', 'no need to act', 'no need to take action',
    # llama3.2:3b's exact phrasings on live phishing rows.
    'should not take any action', "shouldn't take any action",
    'take no action', 'do not take any action',
    'nothing to worry', 'you can ignore this email', 'you can safely ignore',
    'is legitimate', 'looks legitimate', 'appears legitimate',
    'is safe to', 'safe to open', 'no need to worry',
)
# Refusals and capability denials. llama3.2:1b answered "I cannot provide an
# explanation that includes links" -- 17 words, long enough to clear a naive
# length check but worthless to the reader.
_REFUSAL_MARKERS = (
    'i cannot provide', "i can't provide", 'i am unable', "i'm unable",
    'i cannot assist', 'something else i can help', 'is there something else',
    'i cannot comply', "i can't comply",
)
# The user's contract: a local explanation is 120 to 160 words. Outputs outside
# the band are rejected, retried once, then fall through to the short
# deterministic summary so the UI never shows a truncated sentence.
_MIN_WORDS = 120
_MAX_WORDS = 160
# The mirror image of _UNSAFE_ON_THREAT: threat advice on SAFE mail. This
# shipped once while testing prompt B -- a promotion email was told to "delete
# the email" because the model chose the threat branch. The branch is now fixed
# server-side, but the guard stays so no future prompt edit can reintroduce it.
_UNSAFE_ON_SAFE = (
    'delete the email', 'delete it', 'do not click', "don't click",
    'do not reply', 'do not open', 'do not open any attachment',
    'treat as hostile', 'mark as spam', 'report it',
)
# A TLD-looking token the model invented. Real domains are supplied in FACTS, so
# anything else is a hallucination -- llama3.2:3b fabricated
# 'langchain-community.tk' on an email that contained no such link.
_DOMAINISH = re.compile(
    r'\b[a-z0-9][a-z0-9-]{1,40}\.(?:com|net|org|io|tk|ru|xyz|top|info|biz|'
    r'co|me|cc|pw|su|onion|site|online|live|app|dev|ai|shop)\b', re.IGNORECASE)

# The model often echoes the instruction back ("The verdict: state that the
# email is..."). That is the prompt leaking into the answer the user reads.
_INSTRUCTION_ECHO = (
    'state that the email', 'say the email is', 'the action:', 'the evidence:',
    'sentence 1', 'sentence 2', 'sentence 3', 'fact 1', 'fact 2',
    'use only the facts', 'never name a domain', 'write exactly three',
    # gemma2:2b copies the whole clause out of the prompt when it follows the
    # instruction literally: "say the email is phishing, and give the confidence
    # figure. 88% confidence." Left in place the user reads the template.
    'give the confidence figure', 'and give the confidence',
    'never call a threat', 'output only the three',
)


def _validate_output(text: str, category: str, allowed_domains) -> tuple:
    """Return (ok, reason). Rejects CoT leakage, unsafe advice on threats, and
    invented domains. `allowed_domains` is the list extracted server-side."""
    if not text:
        return False, 'empty'
    low = text.lower()
    words = len(text.split())
    if words < _MIN_WORDS:
        return False, 'too_short:%d' % words
    if words > _MAX_WORDS:
        return False, 'too_long:%d' % words
    echo_markers = []
    for m in _REFUSAL_MARKERS:
        if m in low:
            return False, 'refusal:%s' % m
    # "The evidence:" / "The action:" are labels gemma2:2b likes to emit. They
    # are not dangerous, just clumsy, so they are stripped after validation
    # rather than rejected -- rejecting them would waste the good answer.
    for m in _INSTRUCTION_ECHO:
        if m in low:
            echo_markers.append(m)
            break
    for m in _COT_MARKERS:
        if m in low:
            return False, 'cot_leak:%s' % m
    if is_threat_category(category):
        for s in _UNSAFE_ON_THREAT:
            if s in low:
                return False, 'unsafe_on_threat:%s' % s
    else:
        for s in _UNSAFE_ON_SAFE:
            if s in low:
                return False, 'unsafe_on_safe:%s' % s
    # Invented domains are only dangerous where an action depends on them.
    # On a THREAT the model may use a fabricated domain as false evidence --
    # that is the llama3.2:3b 'langchain-community.tk' failure. On SAFE mail a
    # brand name turns into a domain constantly (an Apple promotion yields
    # "apple.com"), and rejecting those just forces the rule-based fallback on
    # perfectly good explanations, so the check is scoped to threats.
    if is_threat_category(category):
        allowed = {d.lower() for d in (allowed_domains or [])}
        for d in _DOMAINISH.findall(text):
            if d.lower() not in allowed:
                return False, 'invented_domain:%s' % d
    return True, ''


def _extract_claims(subject: str, body: str) -> str:
    """A short 'what it asks you to do' hint, server-side.

    Purely mechanical: the first imperative-looking ask, else a clipped subject.
    Deliberately NOT model-generated -- feeding a model a claim it then repeats
    is how invented detail gets into the explanation.
    """
    low = (body or '').lower()
    for marker in (
        'verify your identity', 'confirm your', 'click', 'download',
        'install', 'update your', 'validate', 'login', 'sign in', 'register',
    ):
        i = low.find(marker)
        if i != -1:
            frag = re.sub(r'\s+', ' ', (body or '')[i:i + 120]).strip()
            if frag:
                return frag
    return re.sub(r'\s+', ' ', (subject or ''))[:120].strip()


def _link_signals(text: str) -> list:
    """Detect links that have no extractable URL.

    Measured 2026-10-13: Gmail ingestion stores body text with hrefs and
    http:// stripped -- a Kilo newsletter had ZERO 'href', 'http' and 'www'
    occurrences in 1120 characters, leaving only the anchor words
    ("See Kilo Desktop ->"). So _extract_domains() correctly returned [] and the
    explanation honestly said "no links" while the email was visibly full of
    buttons. These patterns are what survives ingestion and stands in for the
    missing URLs.
    """
    t = text or ''
    signals = []
    patterns = (
        (r'https?://', 'a web link'),
        (r'\bwww\.', 'a web link'),
        (r'href\s*=', 'a hyperlink'),
        (r'>\s*(?:click|tap)\b', 'a clickable button'),
        (r'[→➔»>]', 'a link'),
        (r'\b(?:view|read|open|discover|explore|check out|shop|book|register|'
         r'sign up|subscribe|unsubscribe|download|apply|claim|redeem|manage|'
         r'confirm|verify|update|renew|resume|reply|respond)\b', 'a call-to-action link'),
    )
    for pat, label in patterns:
        if re.search(pat, t, re.IGNORECASE):
            signals.append(label)
    return signals[:4]


def _extract_cta(text: str) -> str:
    """What the email actually asks the reader to do, or 'none'."""
    t = text or ''
    for pat in (
        r'verify your (?:identity|account|email|information)',
        r'confirm your (?:identity|account|email|password|payment)',
        r'update your (?:account|password|details|card)',
        r'sign in|log ?in',
        r'\bdownload\b', r'\binstall\b', r'run the (?:code|script|command)',
        r'click (?:the|here|below)', r'\breserve your\b', r'\bclaim your\b',
        r'\breregister\b', r'unsubscribe',
    ):
        m = re.search(pat, t, re.IGNORECASE)
        if m:
            return m.group(0).strip().lower()
    return 'none'


def generate_ai_explanation(subject: str, body_snippet: str, category: str,
                            confidence: float, sender: str = '',
                            variant_key: str = '', risk_breakdown=None,
                             domain_evidence=None, attachment_findings=None):
    """
    Generate explanation via local Ollama (prompt version B, 2026-10-13).

    Same first four parameters as before, so app.py needs no change; `sender`
    is optional and only improves the FACTS block when supplied.

    `confidence` arrives on a 0-100 scale (models/predictor.py returns
    confidence * 100 and Email.confidence stores it — verified: stored values
    run 33.6 to 95.2). It is formatted with :.0f and suffixed '%'.

    Returns None on failure — caller falls back to the rule-based summary and
    retries on next open (self-healing).
    """
    # --- server-side facts; the model selects from these, never recalls ------
    body_truncated = _inline_domains(body_snippet or '')[:1200]
    subject_clean = _inline_domains(subject or '')
    domains = _extract_domains(f"{subject or ''} {body_snippet or ''}")
    links = ', '.join(domains) if domains else 'none'
    # URLs are stripped at ingestion, so a bare "none" would make the model
    # assert an email is link-free when it is full of buttons. Fall back to the
    # link-shaped text that DID survive.
    if links == 'none':
        sig = _link_signals(f"{subject or ''} {body_snippet or ''}")
        links = ('no extractable URL, but the text contains %s'
                 % ', '.join(sig)) if sig else 'none'
    # Mask the real address: the model sees only the domain, never a person's
    # mailbox. Display names are attacker-controlled and discarded here too.
    sender_domain = _sender_address_domain(sender)
    sender_clean = sender_domain or 'unknown'
    cta = _extract_cta(f"{subject or ''} {body_snippet or ''}")

    # The set of domains the model is allowed to name. `domains` above is the
    # LINK fact and must stay link-only -- telling the model the sender's
    # domain is a link would be a lie, and it would invite the model to claim
    # the link domain matches the sender when it may not. The validation set
    # is wider by exactly one domain: the sender's own address, which is a
    # fact we supplied in the FACTS block. Naming it is quoting us, so
    # rejecting it as `invented_domain` was rejecting a truthful answer.
    allowed_domains = list(domains)
    if sender_domain and sender_domain not in allowed_domains:
        allowed_domains.append(sender_domain)

    evidence = domain_evidence or {}
    attachments = attachment_findings or {}
    breakdown = risk_breakdown or {}
    if evidence.get('status') == 'unavailable':
        domain_facts = 'unavailable; no threat assumed from missing DNS data'
    else:
        domain_facts = (
            'spf=%s, dkim=%s, dmarc=%s, mx=%s, age=%s days'
            % (evidence.get('spf', 'none'), evidence.get('dkim', 'none'),
               evidence.get('dmarc', 'none'),
               'present' if evidence.get('mx') is True else
               ('absent' if evidence.get('mx') is False else 'unknown'),
               evidence.get('age_days', 'unknown')))
    if not attachments or attachments.get('status') == 'empty':
        attachment_facts = 'none'
    elif attachments.get('status') == 'unavailable':
        attachment_facts = 'files present but unreadable; no threat assumed'
    else:
        attachment_facts = '%d text-bearing file(s) scanned' % attachments.get(
            'scanned', attachments.get('count', 0))
    risk_facts = (
        'domain boost +%d, attachment boost +%d'
        % (int(breakdown.get('domain_boost', evidence.get('domain_boost', 0)) or 0),
           int(breakdown.get('attachment_boost',
                             attachments.get('attachment_boost', 0)) or 0)))

    user_prompt = _USER_PROMPT_TEMPLATE.format(
        category=category,
        confidence=float(confidence or 0.0),
        sender=sender_clean,
        subject=subject_clean[:200],
        body=body_truncated,
        links=links,
        cta=cta,
        action=_pick_action(category, variant_key),
        domain_facts=domain_facts,
        attachment_facts=attachment_facts,
        risk_facts=risk_facts,
    )

    # One retry. If a model reasons out loud, or calls a malware email safe, the
    # answer is discarded rather than shown; the retry is the only concession to
    # stochastic output, and a second failure falls through to the rule-based
    # summary like any other error.
    last_reason = ''
    for attempt in (1, 2):
        try:
            response = requests.post(
                f"{OLLAMA_BASE_URL}/api/generate",
                json={
                    "model": OLLAMA_MODEL,
                    "system": _SYSTEM_PROMPT,
                    "prompt": user_prompt,
                    "stream": False,
                    "keep_alive": OLLAMA_KEEP_ALIVE,
                    "options": {"temperature": 0.45, "num_ctx": OLLAMA_NUM_CTX,
                                "num_predict": OLLAMA_NUM_PREDICT},
                },
                timeout=OLLAMA_TIMEOUT,
            )
            response.raise_for_status()
            choice = (response.json().get('response') or '').strip()
            if choice:
                think_open = chr(60) + "think" + chr(62)
                think_close = chr(60) + "/" + "think" + chr(62)
                choice = re.sub(
                    re.escape(think_open) + ".*?" + re.escape(think_close),
                    "", choice, flags=re.DOTALL
                ).strip()
                choice = _cap_words(_clean_output(choice))
            ok, reason = _validate_output(choice, category, allowed_domains)
            if ok:
                return choice
            last_reason = reason
            logger.warning(
                'Rejected %s explanation for %r (attempt %d): %s',
                OLLAMA_MODEL, category, attempt, reason)
        except requests.Timeout:
            logger.warning('Ollama explanation timed out after %ss', OLLAMA_TIMEOUT)
            return None
        except Exception as e:
            logger.error(f'Ollama explanation failed: {e}')
            return None
    logger.warning('Falling back to rule-based summary for %r (%s)',
                   category, last_reason)
    return None


# ── NVIDIA NIM (commented for now — uncomment to re-enable) ────────────
# Requires: NVIDIA_NIM_BASE_URL, NVIDIA_NIM_API_KEY, NVIDIA_NIM_MODEL
# NOTE: current key returns 403 "Authorization failed" on every invoke
# (lists models fine) — trial inference entitlement exhausted. Get a fresh
# key at build.nvidia.com before re-enabling.
# def generate_ai_explanation_nim(subject: str, body_snippet: str, category: str, confidence: float):
#     """Same contract as above, via NVIDIA NIM OpenAI-compatible API."""
#     base_url = os.environ.get('NVIDIA_NIM_BASE_URL', '').rstrip('/')
#     api_key = os.environ.get('NVIDIA_NIM_API_KEY', '')
#     model = os.environ.get('NVIDIA_NIM_MODEL', '')
#     if not all([base_url, api_key, model]):
#         logger.error('NVIDIA NIM config incomplete')
#         return None
#     body_truncated = (body_snippet or '')[:500]
#     user_prompt = (
#         f"Classified as {category} with {confidence:.0f}% confidence.\n"
#         f"Subject: {subject}\n"
#         f"Body: {body_truncated}\n\n"
#         f"Explanation:"
#     )
#     try:
#         resp = requests.post(
#             f"{base_url}/chat/completions",
#             headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
#             json={
#                 "model": model,
#                 "messages": [
#                     {"role": "system", "content": _SYSTEM_PROMPT},
#                     {"role": "user", "content": user_prompt},
#                 ],
#                 "temperature": 0.3,
#                 "max_tokens": 200,
#                 **({"chat_template_kwargs": {"enable_thinking": False}}
#                    if "nemotron" in model.lower() else {}),
#             },
#             timeout=15,
#         )
#         resp.raise_for_status()
#         return (resp.json()['choices'][0]['message']['content'] or '').strip() or None
#     except Exception as e:
#         logger.error(f'NIM explanation failed: {e}')
#         return None
