"""Text-only attachment inspection.

PDF, DOCX and TXT only. No OCR, no executable execution, no network. Extracted
text is routed back through the shared prepare_for_model() builder so attachment
words are judged by exactly the same pipeline as body words.

Failures are neutral: an unreadable attachment adds no risk.
"""
import io
import logging
import os
import re

logger = logging.getLogger(__name__)

ATTACHMENT_BOOST_CAP = 10
MAX_ATTACHMENTS = 5
MAX_TEXT_CHARS = 2000
MAX_SNIPPET_CHARS = 300

EXECUTABLE_EXTENSIONS = frozenset({
    '.exe', '.scr', '.msi', '.docm', '.js', '.vbs', '.bat', '.cmd',
    '.jar', '.hta', '.lnk', '.dll',
})
_SUPPORTED = frozenset({'.pdf', '.docx', '.txt'})
_IMAGE_EXTS = frozenset({'.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp'})
_LURE_RE = re.compile(
    r'verify your (?:account|password|identity)|enter your (?:password|card)'
    r'|enable (?:content|macros)|update your (?:account|password|billing)',
    re.IGNORECASE)
_SCRIPT_RE = re.compile(r'<script|onerror\s*=|javascript\s*:', re.IGNORECASE)


def extract_text(filename, data):
    """Return (text, status). status is ok, empty, unsupported or corrupt."""
    extension = os.path.splitext(str(filename or ''))[1].lower()
    if extension in _IMAGE_EXTS:
        return '', 'image_only'
    if extension not in _SUPPORTED:
        return '', 'unsupported'
    try:
        if extension == '.pdf':
            from pypdf import PdfReader
            reader = PdfReader(io.BytesIO(data))
            text = '\n'.join(
                (page.extract_text() or '') for page in reader.pages[:20])
        elif extension == '.docx':
            from docx import Document
            document = Document(io.BytesIO(data))
            text = '\n'.join(paragraph.text for paragraph in document.paragraphs)
        else:
            text = (data or b'').decode('utf-8', 'replace')
    except Exception as exc:
        logger.debug('Could not read attachment %r: %s', filename, exc)
        return '', 'corrupt'
    text = (text or '').strip()
    return text[:MAX_TEXT_CHARS], ('ok' if text else 'empty')


def strip_script(text):
    """Remove script blocks, event handlers and javascript: prefixes."""
    text = re.sub(r'<script\b[^>]*>.*?</script\s*>', '', text,
                  flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r'\bonerror\s*=\s*(["\']).*?\1', '', text,
                  flags=re.IGNORECASE | re.DOTALL)
    return re.sub(r'javascript\s*:', '', text, flags=re.IGNORECASE)


def analyze_attachments(attachments, prepare=None):
    """Build one bounded attachment signal. Always returns a dict, never raises."""
    items = list(attachments or [])
    if prepare is None:
        from utils.gmail_client import prepare_for_model
        prepare = prepare_for_model
    findings = []
    reasons = []
    snippets = []
    prepared = []
    boost = 0
    scanned = 0

    for attachment in items[:MAX_ATTACHMENTS]:
        if not isinstance(attachment, dict):
            continue
        filename = str(attachment.get('filename') or '')
        data = attachment.get('data') or b''
        extension = os.path.splitext(filename)[1].lower()
        text, status = extract_text(filename, data)
        finding = {'filename': filename, 'status': status, 'extension': extension}
        if status == 'image_only':
            reasons.append('Image content needs OCR; not classified')
        # File type is a signal on its own: an .exe needs no readable text.
        if extension in EXECUTABLE_EXTENSIONS:
            boost += 5
            reasons.append('Executable attachment type (%s)' % extension)
            finding['executable'] = True
        if status == 'ok':
            scanned += 1
            had_script = bool(_SCRIPT_RE.search(text))
            clean = strip_script(text)
            finding['prepared_text'] = (
                prepare(clean[:MAX_TEXT_CHARS]) if clean else '')
            prepared.append(clean[:MAX_TEXT_CHARS])
            snippets.append(clean[:MAX_SNIPPET_CHARS])
            if had_script:
                boost += 4
                reasons.append('Script code found in attachment text')
                finding['script'] = True
            if _LURE_RE.search(clean):
                boost += 3
                reasons.append('Credential or macro lure in attachment text')
                finding['lure'] = True
        findings.append(finding)

    boost = min(boost, ATTACHMENT_BOOST_CAP)
    raw = ' '.join(prepared)[:MAX_TEXT_CHARS]

    if scanned:
        status = 'ok'
    elif items:
        status = 'unavailable'
    else:
        status = 'empty'

    return {
        'count': len(items),
        'scanned': scanned,
        'findings': findings,
        'snippet': ' '.join(snippets)[:MAX_SNIPPET_CHARS],
        'prepared_text': prepare(raw) if raw else '',
        'attachment_boost': boost,
        'status': status,
        'reasons': reasons,
    }


def classify_attachments(findings, predictor=None):
    """Classify each readable attachment through the shared predictor.

    Every result is bounded and neutral on failure; an image or unreadable file
    cannot be given a category from content that was never extracted.
    """
    rows = []
    for finding in findings or []:
        row = {
            'filename': finding.get('filename', ''),
            'status': finding.get('status', 'unavailable'),
            'category': None, 'confidence': 0, 'risk_score': 0, 'words': 0,
        }
        text = finding.get('prepared_text') or ''
        if finding.get('status') != 'ok' or not text:
            rows.append(row)
            continue
        row['words'] = len(text.split())
        try:
            result = (predictor or _default_predictor()).predict_single(text)
            row['category'] = result.get('category')
            row['confidence'] = result.get('confidence', 0)
            row['risk_score'] = result.get('risk_score', 0)
        except Exception as exc:
            logger.debug('Attachment classification failed for %s: %s',
                         finding.get('filename'), exc)
        rows.append(row)
    return rows


def _default_predictor():
    from models.predictor import Predictor
    return Predictor()

