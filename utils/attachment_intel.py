"""Bounded attachment inspection without OCR or executable execution.

PDF, DOCX and TXT text uses the shared model-input builder. Images are validated
from file headers only; their visual content is never interpreted.
"""
import io
import logging
import os
import re
import struct

logger = logging.getLogger(__name__)

ATTACHMENT_BOOST_CAP = 10
MAX_ATTACHMENTS = 5
MAX_ATTACHMENT_BYTES = 2_000_000
MAX_TOTAL_ATTACHMENT_BYTES = 2_000_000
MAX_TEXT_CHARS = 2000
MAX_SNIPPET_CHARS = 300

EXECUTABLE_EXTENSIONS = frozenset({
    '.exe', '.scr', '.msi', '.docm', '.js', '.vbs', '.bat', '.cmd',
    '.jar', '.hta', '.lnk', '.dll',
})
_SUPPORTED = frozenset({'.pdf', '.docx', '.txt'})
IMAGE_EXTENSIONS = frozenset({'.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp'})
_IMAGE_EXTS = IMAGE_EXTENSIONS
_LURE_RE = re.compile(
    r'verify your (?:account|password|identity)|enter your (?:password|card)'
    r'|enable (?:content|macros)|update your (?:account|password|billing)',
    re.IGNORECASE)
_SCRIPT_RE = re.compile(r'<script|onerror\s*=|javascript\s*:', re.IGNORECASE)


def inspect_image(filename, data):
    """Validate an image header and dimensions without decoding pixels."""
    extension = os.path.splitext(str(filename or ''))[1].lower()
    image_format = 'jpeg' if extension in ('.jpg', '.jpeg') else extension[1:]
    result = {'validated': False, 'image_format': image_format,
              'image_width': None, 'image_height': None}
    data = data or b''
    try:
        if extension == '.png':
            if (len(data) >= 24 and data[:8] == b'\x89PNG\r\n\x1a\n'
                    and data[12:16] == b'IHDR'):
                width, height = struct.unpack('>II', data[16:24])
                if width and height:
                    result.update(validated=True, image_width=width,
                                  image_height=height)
        elif extension in ('.jpg', '.jpeg'):
            if len(data) >= 3 and data[:3] == b'\xff\xd8\xff':
                result['validated'] = True
                offset = 2
                sof_markers = {0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7,
                               0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf}
                while offset + 4 <= len(data):
                    if data[offset] != 0xff:
                        offset += 1
                        continue
                    while offset < len(data) and data[offset] == 0xff:
                        offset += 1
                    if offset >= len(data):
                        break
                    marker = data[offset]
                    offset += 1
                    if marker in (0x01, 0xd8, 0xd9) or 0xd0 <= marker <= 0xd7:
                        continue
                    if offset + 2 > len(data):
                        break
                    length = struct.unpack('>H', data[offset:offset + 2])[0]
                    if marker in sof_markers and length >= 7 and offset + 7 <= len(data):
                        height, width = struct.unpack('>HH', data[offset + 3:offset + 7])
                        if width and height:
                            result.update(image_width=width, image_height=height)
                        break
                    if length < 2:
                        break
                    offset += length
        elif extension == '.gif':
            if (len(data) >= 10 and data[:6] in (b'GIF87a', b'GIF89a')):
                width, height = struct.unpack('<HH', data[6:10])
                if width and height:
                    result.update(validated=True, image_width=width,
                                  image_height=height)
        elif extension == '.webp':
            if len(data) >= 12 and data[:4] == b'RIFF' and data[8:12] == b'WEBP':
                result['validated'] = True
                if len(data) >= 30 and data[12:16] == b'VP8X':
                    width = 1 + int.from_bytes(data[24:27], 'little')
                    height = 1 + int.from_bytes(data[27:30], 'little')
                    result.update(image_width=width, image_height=height)
        elif extension == '.bmp':
            if len(data) >= 26 and data[:2] == b'BM':
                width, height = struct.unpack('<ii', data[18:26])
                if width and height:
                    result.update(validated=True, image_width=abs(width),
                                  image_height=abs(height))
    except (struct.error, ValueError):
        pass
    return result


def extract_text(filename, data):
    """Return bounded text and an explicit extraction status."""
    extension = os.path.splitext(str(filename or ''))[1].lower()
    if extension in _IMAGE_EXTS:
        return '', 'image_only'
    if extension not in _SUPPORTED:
        return '', 'unsupported'
    if len(data or b'') > MAX_ATTACHMENT_BYTES:
        return '', 'too_large'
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
    except ImportError as exc:
        logger.warning('Attachment parser dependency missing: %s', exc)
        return '', 'dependency_missing'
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
    image_only = 0
    unsupported = 0
    total_bytes = 0

    for attachment in items[:MAX_ATTACHMENTS]:
        if not isinstance(attachment, dict):
            continue
        filename = str(attachment.get('filename') or '')
        data = attachment.get('data') or b''
        extension = os.path.splitext(filename)[1].lower()
        load_status = attachment.get('load_status')
        if data:
            total_bytes += len(data)
            if total_bytes > MAX_TOTAL_ATTACHMENT_BYTES:
                data = b''
                load_status = 'skipped_total_limit'
        image = None
        if extension in _IMAGE_EXTS:
            text = ''
            if data:
                image = inspect_image(filename, data)
                status = 'image_only' if image['validated'] else 'corrupt'
            elif load_status in (None, 'metadata_only', 'not_loaded'):
                image = inspect_image(filename, b'')
                status = 'image_only'
            else:
                status = load_status
        elif data:
            text, status = extract_text(filename, data)
        elif extension in _SUPPORTED:
            text, status = '', load_status or 'not_loaded'
        else:
            text, status = '', 'unsupported'
            unsupported += 1
        try:
            size = int(attachment.get('size') or 0)
        except (TypeError, ValueError):
            size = 0
        finding = {
            'filename': filename,
            'status': status,
            'extension': extension,
            'mime_type': attachment.get('mime_type'),
            'size': size,
            'load_status': load_status,
        }
        if attachment.get('load_reason'):
            finding['load_reason'] = str(attachment.get('load_reason'))[:120]
        if load_status in ('skipped_size', 'skipped_total_limit', 'failed',
                           'timeout'):
            reasons.append('Attachment bytes were not analyzed (%s)' % load_status)
        if finding.get('load_reason'):
            reasons.append('Fetch reason: %s' % finding['load_reason'])
        if image:
            finding.update(image)
            if image['validated']:
                dimensions = ('%sx%s' % (image['image_width'], image['image_height'])
                              if image['image_width'] and image['image_height']
                              else 'dimensions unavailable')
                finding['reason'] = (
                    '%s format validated (%s); visual content not classified '
                    '(OCR required)' % (image['image_format'].upper(), dimensions))
            elif status == 'image_only':
                finding['reason'] = (
                    'Image bytes were not loaded; visual content not classified '
                    '(OCR required)')
            else:
                finding['reason'] = (
                    'Image format could not be validated; file is unreadable and '
                    'visual content was not classified')
        elif status == 'unsupported':
            finding['reason'] = 'Unsupported file type; bytes not loaded'
        elif status == 'empty':
            finding['reason'] = 'No readable text was extracted'
        elif extension in _IMAGE_EXTS and status in (
                'failed', 'timeout', 'skipped_size', 'skipped_total_limit',
                'not_loaded'):
            finding['reason'] = (
                'Image present; bytes not loaded; visual content not classified '
                '(no OCR)')
        elif status not in ('ok', 'skipped_size', 'skipped_total_limit', 'failed',
                            'timeout', 'not_loaded'):
            finding['reason'] = 'File content unreadable; no threat assumed'
        if finding.get('reason'):
            reasons.append(finding['reason'])
        if status == 'image_only':
            image_only += 1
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
            finding['snippet'] = clean[:MAX_SNIPPET_CHARS]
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
    from utils.helpers import _calculate_urgency_from_text
    urgency_score = _calculate_urgency_from_text(raw)

    if findings and image_only == len(findings):
        status = 'image_only'
    elif findings and scanned == len(findings):
        status = 'ok'
    elif scanned or image_only:
        status = 'partial'
    elif findings and unsupported == len(findings):
        status = 'unsupported'
    elif findings:
        status = 'unavailable'
    else:
        status = 'empty'

    return {
        'count': len(items),
        'scanned': scanned,
        'findings': findings,
        'snippet': ' '.join(snippets)[:MAX_SNIPPET_CHARS],
        'text': raw,
        'prepared_text': prepare(raw) if raw else '',
        'attachment_boost': boost,
        'urgency_score': urgency_score,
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
            'risk_contribution': 0,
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


def attachment_model_boost(info):
    """Add bounded risk from confident threat classifications, never images."""
    total = 0
    for row in info.get('classifications') or []:
        contribution = 0
        if row.get('category') in ('phishing', 'malware', 'spam'):
            confidence = max(0.0, float(row.get('confidence') or 0.0))
            risk_score = max(0.0, float(row.get('risk_score') or 0.0))
            if confidence >= 60 and risk_score:
                contribution = min(3, max(1, round(
                    risk_score * confidence / 100.0 / 25.0)))
        row['risk_contribution'] = contribution
        total += contribution
    total = min(total, ATTACHMENT_BOOST_CAP)
    info['attachment_model_boost'] = total
    return total


def _default_predictor():
    from models.predictor import Predictor
    return Predictor()

