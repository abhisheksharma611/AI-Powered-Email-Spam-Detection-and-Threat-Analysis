"""Consent-gated mailbox actions with owner binding, undo, trash, and delayed purge."""
import json
import logging
import secrets
from datetime import datetime, timedelta, timezone

from googleapiclient.errors import HttpError
from sqlalchemy import and_, or_
from sqlalchemy.exc import IntegrityError

from models.email_model import ActionUndo, Email, MailActionAudit, db

logger = logging.getLogger(__name__)

UNDO_WINDOW_HOURS = 24
DELETE_DELAY_HOURS = 24
DELETE_RETRY_MINUTES = 5
DELETE_CLAIM_MINUTES = 15
CONFIRM_TEXT = 'DELETE'
REVERSIBLE_ACTIONS = frozenset({'label', 'quarantine', 'block_sender'})
VALID_ACTIONS = REVERSIBLE_ACTIONS | {'delete'}


def _naive(value):
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            return value.astimezone(timezone.utc).replace(tzinfo=None)
        return value
    parsed = datetime.fromisoformat(str(value))
    return _naive(parsed)


def _payload(value):
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value:
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def _label_list(value):
    if not isinstance(value, list) or not all(
            isinstance(label, str) and label for label in value):
        return None
    return list(value)


def _undo_payload(action, value):
    """Validate stored undo evidence; never infer missing legacy payloads."""
    payload = _payload(value)
    if payload is None:
        return None
    if action == 'quarantine':
        added = _label_list(payload.get('added_label_ids'))
        removed = _label_list(payload.get('removed_label_ids'))
        if added is None or removed is None:
            return None
        return {'added_label_ids': added, 'removed_label_ids': removed}
    if action == 'delete':
        labels = _label_list(payload.get('label_ids'))
        if labels is None:
            return None
        return {'label_ids': labels}
    if action in ('label', 'block_sender'):
        return payload
    return None


class GmailActionClient:
    """Gmail write adapter using resolved label IDs and bounded undo evidence."""

    def __init__(self, gmail_client):
        self.service = gmail_client.service
        self._label_cache = {}

    def ensure_label(self, name):
        requested = str(name or '').strip()
        if not requested:
            raise ValueError('Label name is required')
        if requested in self._label_cache:
            return self._label_cache[requested]
        response = self.service.users().labels().list(userId='me').execute()
        for label in response.get('labels', []):
            if str(label.get('name', '')).casefold() == requested.casefold():
                label_id = str(label['id'])
                self._label_cache[requested] = label_id
                return label_id
        created = self.service.users().labels().create(
            userId='me',
            body={'name': requested, 'labelListVisibility': 'labelShow',
                  'messageListVisibility': 'show'}).execute()
        label_id = str(created['id'])
        self._label_cache[requested] = label_id
        return label_id

    def get_label_ids(self, email_id):
        response = self.service.users().messages().get(
            userId='me', id=email_id, format='metadata',
            fields='id,labelIds').execute()
        return list(response.get('labelIds', []))

    def apply_label(self, email_id, label):
        return self.service.users().messages().modify(
            userId='me', id=email_id,
            body={'addLabelIds': [str(label)]}).execute()

    def remove_label(self, email_id, label):
        return self.service.users().messages().modify(
            userId='me', id=email_id,
            body={'removeLabelIds': [str(label)]}).execute()

    def quarantine(self, email_id):
        current = self.get_label_ids(email_id)
        added = ['SPAM'] if 'SPAM' not in current else []
        removed = ['INBOX'] if 'INBOX' in current else []
        if added or removed:
            self.service.users().messages().modify(
                userId='me', id=email_id,
                body={'addLabelIds': added, 'removeLabelIds': removed}).execute()
        return {'added_label_ids': added, 'removed_label_ids': removed}

    def restore_from_quarantine(self, email_id, added_label_ids=('SPAM',),
                                removed_label_ids=('INBOX',)):
        added = list(added_label_ids)
        removed = list(removed_label_ids)
        if added or removed:
            self.service.users().messages().modify(
                userId='me', id=email_id,
                body={'addLabelIds': removed, 'removeLabelIds': added}).execute()
        return {'id': email_id}

    def trash(self, email_id):
        return self.service.users().messages().trash(
            userId='me', id=email_id).execute()

    def untrash(self, email_id):
        return self.service.users().messages().untrash(
            userId='me', id=email_id).execute()

    def restore_label_ids(self, email_id, label_ids):
        """Restore the exact pre-trash label set after Gmail untrashes."""
        target = list(label_ids)
        current = self.get_label_ids(email_id)
        added = [label for label in target if label not in current]
        removed = [label for label in current if label not in target]
        if added or removed:
            self.service.users().messages().modify(
                userId='me', id=email_id,
                body={'addLabelIds': added, 'removeLabelIds': removed}).execute()
        return {'id': email_id}

    def block_sender(self, sender):
        result = self.service.users().settings().filters().create(
            userId='me',
            body={'criteria': {'from': str(sender)},
                  'action': {'removeLabelIds': ['INBOX']}}).execute()
        return result.get('id', '')

    def remove_filter(self, filter_id):
        return self.service.users().settings().filters().delete(
            userId='me', id=filter_id).execute()

    def delete(self, email_id):
        return self.service.users().messages().delete(
            userId='me', id=email_id).execute()


def request_consent(user_email, items, reason='', session=None):
    """Create pending audit rows from an immutable, owner-verified review."""
    session = session or db.session
    if not isinstance(items, list) or not items:
        raise ValueError('At least one reviewed item is required')
    tokens = []
    pending = []
    for item in items:
        action = str(item.get('action') or '')
        email_id = str(item.get('email_id') or '')
        target = str(item.get('target') or '')
        request_key = str(item.get('request_key') or '')[:128] or None
        if action not in VALID_ACTIONS or not email_id or not target:
            raise ValueError('Invalid reviewed action')
        if request_key:
            existing = MailActionAudit.query.filter_by(
                user_email=user_email, request_key=request_key).first()
            if existing is not None:
                if (existing.action, existing.email_id, existing.target) != (
                        action, email_id, target):
                    raise ValueError('Idempotency key was used for another action')
                tokens.append(existing.consent_token)
                continue
        token = secrets.token_urlsafe(24)
        tokens.append(token)
        pending.append(MailActionAudit(
            user_email=user_email, email_id=email_id, action=action,
            target=target, reason=str(reason or ''), consent_token=token,
            request_key=request_key, status='pending', undo_state='none',
            attempts=0))
    if pending:
        session.add_all(pending)
        try:
            session.commit()
        except IntegrityError:
            session.rollback()
            for item, token in zip(items, tokens):
                request_key = str(item.get('request_key') or '')[:128] or None
                if not request_key:
                    raise
                existing = MailActionAudit.query.filter_by(
                    user_email=user_email, request_key=request_key).one()
                if (existing.action, existing.email_id, existing.target) != (
                        item.get('action'), item.get('email_id'), item.get('target')):
                    raise ValueError('Idempotency key was used for another action')
                tokens[tokens.index(token)] = existing.consent_token
    return tokens


def _completed_result(audit, now=None, session=None):
    session = session or db.session
    reference = _naive(now) if now else datetime.utcnow()
    result = {'ok': True, 'action': audit.action, 'status': audit.status,
              'duplicate': True,
              'audit_id': audit.id,
              'undo_token': available_undo_token(
                  audit.user_email, audit.id, now=reference, session=session),
              'cancelable': audit.action == 'delete' and audit.status == 'scheduled'}
    if audit.scheduled_for:
        result['scheduled_for'] = audit.scheduled_for.isoformat()
    return result


def execute_action(token, user_email, client=None, confirm_text='', now=None,
                   session=None):
    """Apply one consented action; delete trashes now and schedules a purge."""
    session = session or db.session
    reference = _naive(now) if now else datetime.utcnow()
    audit = MailActionAudit.query.filter_by(
        consent_token=str(token or ''), user_email=user_email).first()
    if audit is None or audit.status not in ('pending', 'executed', 'undone',
                                              'scheduled', 'executing', 'undoing'):
        return {'ok': False, 'reason': 'consent_required'}
    if audit.status != 'pending':
        if audit.status in ('executing', 'undoing'):
            return {'ok': False, 'reason': 'action_in_progress'}
        return _completed_result(audit, now=reference, session=session)

    if audit.action == 'delete' and confirm_text != CONFIRM_TEXT:
        return {'ok': False, 'reason': 'confirmation_required'}
    if audit.action not in VALID_ACTIONS:
        return {'ok': False, 'reason': 'unknown_action'}
    if client is None:
        return {'ok': False, 'reason': 'write_access_required'}

    changed = MailActionAudit.query.filter_by(
        id=audit.id, user_email=user_email, status='pending').update({
            'status': 'executing', 'claimed_at': reference,
            'attempts': MailActionAudit.attempts + 1,
        }, synchronize_session=False)
    session.commit()
    if not changed:
        latest = session.get(MailActionAudit, audit.id)
        return _completed_result(latest, now=reference, session=session) \
            if latest.status != 'executing' else {
                'ok': False, 'reason': 'action_in_progress'}

    undo_payload = {}
    undo_target = audit.target
    made_change = True
    scheduled_for = None
    try:
        if audit.action == 'label':
            label_id = client.ensure_label(audit.target or 'Threat')
            if label_id in client.get_label_ids(audit.email_id):
                made_change = False
            else:
                client.apply_label(audit.email_id, label_id)
            audit.target = label_id
            undo_target = label_id
        elif audit.action == 'quarantine':
            result = client.quarantine(audit.email_id) or {}
            undo_payload = {
                'added_label_ids': list(result.get('added_label_ids', [])),
                'removed_label_ids': list(result.get('removed_label_ids', [])),
            }
            made_change = bool(undo_payload['added_label_ids'] or
                               undo_payload['removed_label_ids'])
        elif audit.action == 'block_sender':
            filter_id = client.block_sender(audit.target)
            if not filter_id:
                raise RuntimeError('Gmail did not return a filter ID')
            undo_target = filter_id
        else:
            before = list(client.get_label_ids(audit.email_id))
            client.trash(audit.email_id)
            try:
                after = list(client.get_label_ids(audit.email_id))
                made_change = before != after
            except Exception:
                # The trash write already succeeded; keep restoration durable
                # even if the confirming metadata read is unavailable.
                made_change = True
            undo_payload = {'label_ids': before}
            scheduled_for = reference + timedelta(hours=DELETE_DELAY_HOURS)
    except Exception as exc:
        audit.status = 'failed'
        audit.claimed_at = None
        audit.last_error = str(exc)[:500]
        session.commit()
        logger.error('Action %s failed for %s: %s', audit.action, audit.email_id, exc)
        return {'ok': False, 'reason': 'client_error'}

    undo = None
    if made_change:
        undo = ActionUndo(
            token=secrets.token_urlsafe(24), audit_id=audit.id,
            user_email=user_email, action=audit.action,
            email_id=audit.email_id, target=undo_target,
            payload_json=undo_payload, state='active',
            expires_at=scheduled_for or reference + timedelta(hours=UNDO_WINDOW_HOURS))
        session.add(undo)
        audit.undo_state = 'active'
    else:
        audit.undo_state = 'not_needed'
    if audit.action == 'delete':
        audit.status = 'scheduled'
        audit.scheduled_for = scheduled_for
    else:
        audit.status = 'executed'
    audit.executed_at = reference
    audit.claimed_at = None
    audit.last_error = None
    session.commit()
    result = {'ok': True, 'action': audit.action, 'status': audit.status,
              'audit_id': audit.id,
              'undo_token': undo.token if undo else None,
              'cancelable': audit.action == 'delete'}
    if audit.scheduled_for:
        result['scheduled_for'] = audit.scheduled_for.isoformat()
    return result


def undo_action(token, user_email, client, now=None, session=None):
    """Reverse one executed or scheduled action exactly once."""
    session = session or db.session
    reference = _naive(now) if now else datetime.utcnow()
    undo = ActionUndo.query.filter_by(
        token=str(token or ''), user_email=user_email).first()
    if undo is None or undo.state != 'active':
        return {'ok': False, 'reason': 'undo_unavailable'}
    audit = session.get(MailActionAudit, undo.audit_id)
    if audit is None or audit.user_email != user_email or audit.status not in (
            'executed', 'scheduled', 'canceled'):
        return {'ok': False, 'reason': 'undo_unavailable'}
    if undo.expires_at and reference >= _naive(undo.expires_at):
        undo.state = 'expired'
        audit.undo_state = 'expired'
        session.commit()
        return {'ok': False, 'reason': 'undo_expired'}

    payload = _undo_payload(undo.action, undo.payload_json)
    if payload is None:
        undo.state = 'unavailable'
        audit.undo_state = 'unavailable'
        session.commit()
        return {'ok': False, 'reason': 'undo_unavailable'}

    previous_status = audit.status
    undo_changed = ActionUndo.query.filter_by(
        id=undo.id, user_email=user_email, state='active').update(
            {'state': 'undoing'}, synchronize_session=False)
    audit_changed = MailActionAudit.query.filter_by(
        id=audit.id, user_email=user_email, action=undo.action,
        status=previous_status).update({'status': 'undoing'},
                                       synchronize_session=False)
    if not undo_changed or not audit_changed:
        session.rollback()
        return {'ok': False, 'reason': 'undo_unavailable'}
    session.commit()
    try:
        if undo.action == 'label':
            client.remove_label(undo.email_id, undo.target)
        elif undo.action == 'quarantine':
            client.restore_from_quarantine(
                undo.email_id,
                added_label_ids=payload['added_label_ids'],
                removed_label_ids=payload['removed_label_ids'])
        elif undo.action == 'block_sender':
            client.remove_filter(undo.target)
        elif undo.action == 'delete':
            client.untrash(undo.email_id)
            client.restore_label_ids(undo.email_id, payload['label_ids'])
        else:
            raise ValueError('Unknown undo action')
    except Exception as exc:
        undo.state = 'active'
        audit.status = previous_status
        audit.undo_state = 'active'
        session.commit()
        logger.error('Undo %s failed for %s: %s', undo.action, undo.email_id, exc)
        return {'ok': False, 'reason': 'client_error'}

    undo.state = 'used'
    undo.used_at = reference
    audit.status = 'undone'
    audit.undo_state = 'undone'
    audit.undone_at = reference
    audit.claimed_at = None
    audit.next_attempt_at = None
    session.commit()
    return {'ok': True, 'action': undo.action, 'audit_id': audit.id,
            'status': 'undone'}


def cancel_pending_actions(tokens, user_email, now=None, session=None):
    """Cancel consented actions that have not executed yet (the Stop button).

    Only rows still in 'pending' are touched: an action that already ran keeps
    its undo, and a token canceled here is refused by execute_action later.
    """
    session = session or db.session
    reference = _naive(now) if now else datetime.utcnow()
    cleaned = [str(token) for token in (tokens or []) if token]
    if not cleaned:
        return {'ok': True, 'canceled': 0}
    canceled = MailActionAudit.query.filter(
        MailActionAudit.user_email == user_email,
        MailActionAudit.consent_token.in_(cleaned),
        MailActionAudit.status == 'pending').update({
            'status': 'canceled', 'canceled_at': reference,
            'next_attempt_at': None,
        }, synchronize_session=False)
    session.commit()
    return {'ok': True, 'canceled': canceled}


def cancel_scheduled_delete(audit_id, user_email, now=None, session=None):
    """Cancel one scheduled purge; the message remains in Trash."""
    session = session or db.session
    reference = _naive(now) if now else datetime.utcnow()
    audit = session.get(MailActionAudit, int(audit_id))
    if audit is None or audit.user_email != user_email or audit.action != 'delete':
        return {'ok': False, 'reason': 'delete_not_found'}
    changed = MailActionAudit.query.filter_by(
        id=audit.id, user_email=user_email, action='delete',
        status='scheduled').update({
            'status': 'canceled', 'canceled_at': reference,
            'next_attempt_at': None,
        }, synchronize_session=False)
    session.commit()
    if not changed:
        return {'ok': False, 'reason': 'delete_not_cancelable'}
    return {'ok': True, 'action': 'delete', 'audit_id': audit.id,
            'status': 'canceled'}


def available_undo_token(user_email, audit_id, now=None, session=None):
    session = session or db.session
    reference = _naive(now) if now else datetime.utcnow()
    undo = ActionUndo.query.filter_by(
        user_email=user_email, audit_id=audit_id, state='active').filter(
            ActionUndo.action.in_(tuple(REVERSIBLE_ACTIONS | {'delete'}))).first()
    if undo is None:
        return None
    audit = session.get(MailActionAudit, audit_id)
    if audit is None or audit.user_email != user_email or audit.status not in (
            'executed', 'scheduled', 'canceled'):
        return None
    if undo.expires_at and reference >= _naive(undo.expires_at):
        undo.state = 'expired'
        audit.undo_state = 'expired'
        session.commit()
        return None
    if _undo_payload(undo.action, undo.payload_json) is None:
        undo.state = 'unavailable'
        audit.undo_state = 'unavailable'
        session.commit()
        return None
    return undo.token


def run_due_deletes(client_factory, now=None, limit=100, session=None):
    """Permanently purge due trash; safe to rerun after partial failures."""
    session = session or db.session
    reference = _naive(now) if now else datetime.utcnow()
    stale_before = reference - timedelta(minutes=DELETE_CLAIM_MINUTES)
    due = MailActionAudit.query.filter(
        MailActionAudit.action == 'delete',
        MailActionAudit.scheduled_for.isnot(None),
        MailActionAudit.scheduled_for <= reference,
        or_(MailActionAudit.next_attempt_at.is_(None),
            MailActionAudit.next_attempt_at <= reference),
        or_(MailActionAudit.status == 'scheduled',
            and_(MailActionAudit.status == 'executing',
                 MailActionAudit.claimed_at.isnot(None),
                 MailActionAudit.claimed_at <= stale_before)),
    ).order_by(MailActionAudit.scheduled_for.asc()).limit(limit).all()
    summary = {'claimed': 0, 'executed': 0, 'failed': 0}
    for candidate in due:
        changed = MailActionAudit.query.filter_by(
            id=candidate.id, action='delete').filter(
                MailActionAudit.scheduled_for <= reference,
                or_(MailActionAudit.next_attempt_at.is_(None),
                    MailActionAudit.next_attempt_at <= reference),
                or_(MailActionAudit.status == 'scheduled',
                    and_(MailActionAudit.status == 'executing',
                         MailActionAudit.claimed_at <= stale_before)),
            ).update({'status': 'executing', 'claimed_at': reference,
                      'attempts': MailActionAudit.attempts + 1},
                     synchronize_session=False)
        session.commit()
        if not changed:
            continue
        summary['claimed'] += 1
        audit = session.get(MailActionAudit, candidate.id)
        try:
            client = client_factory(audit.user_email)
            if client is None:
                raise RuntimeError('Gmail write access is unavailable')
            client.delete(audit.email_id)
        except HttpError as exc:
            if getattr(exc.resp, 'status', None) not in (404, 410):
                summary['failed'] += 1
                audit.status = 'scheduled'
                audit.claimed_at = None
                audit.last_error = str(exc)[:500]
                audit.next_attempt_at = reference + timedelta(
                    minutes=DELETE_RETRY_MINUTES)
                session.commit()
                continue
        except Exception as exc:
            summary['failed'] += 1
            audit.status = 'scheduled'
            audit.claimed_at = None
            audit.last_error = str(exc)[:500]
            audit.next_attempt_at = reference + timedelta(minutes=DELETE_RETRY_MINUTES)
            session.commit()
            logger.error('Scheduled purge %s failed: %s', audit.id, exc)
            continue
        audit.status = 'executed'
        audit.undo_state = 'expired'
        audit.executed_at = reference
        audit.claimed_at = None
        audit.last_error = None
        audit.next_attempt_at = None
        ActionUndo.query.filter_by(audit_id=audit.id, state='active').update(
            {'state': 'expired'}, synchronize_session=False)
        session.commit()
        summary['executed'] += 1
    return summary


def list_audit(user_email, session=None):
    """Owner-scoped audit rows with current undo/cancel capabilities."""
    session = session or db.session
    rows = (MailActionAudit.query.filter_by(user_email=user_email)
            .order_by(MailActionAudit.created_at.desc()).all())
    email_ids = [row.email_id for row in rows if row.email_id]
    subjects = dict(
        session.query(Email.id, Email.subject).filter(
            Email.user_email == user_email, Email.id.in_(email_ids)).all()
    ) if email_ids else {}
    result = []
    for row in rows:
        undo_token = available_undo_token(user_email, row.id, session=session)
        item = row.to_dict()
        item.pop('consent_token', None)
        item['audit_id'] = row.id
        item['subject'] = subjects.get(row.email_id)
        item['undo_token'] = undo_token
        item['cancelable'] = row.action == 'delete' and row.status == 'scheduled'
        result.append(item)
    return result
