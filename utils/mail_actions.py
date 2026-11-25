"""Consent-gated mailbox actions with undo and delayed delete.

Nothing in this module acts on a signal. An audit row must exist and be pending
before any client method is called. Delete is scheduled, never executed here,
and only after a typed confirmation.
"""
import logging
import secrets
from datetime import datetime, timedelta, timezone

from models.email_model import ActionUndo, MailActionAudit, db

logger = logging.getLogger(__name__)

UNDO_WINDOW_HOURS = 24
DELETE_DELAY_HOURS = 24
CONFIRM_TEXT = 'DELETE'
REVERSIBLE_ACTIONS = frozenset({'label', 'quarantine', 'block_sender'})


def _naive(value):
    """SQLite stores naive datetimes; callers may pass aware ones."""
    if value is None:
        return None
    if isinstance(value, datetime) and value.tzinfo is not None:
        return value.replace(tzinfo=None)
    if isinstance(value, datetime):
        return value
    return datetime.fromisoformat(str(value))


class GmailActionClient:
    """Real Gmail write adapter. Requires an OAuth token with write scope."""
    def __init__(self, gmail_client):
        self.service = gmail_client.service

    def apply_label(self, email_id, label):
        return self.service.users().messages().modify(
            userId='me', id=email_id,
            body={'addLabelIds': [str(label)]}).execute()

    def remove_label(self, email_id, label):
        return self.service.users().messages().modify(
            userId='me', id=email_id,
            body={'removeLabelIds': [str(label)]}).execute()

    def quarantine(self, email_id):
        return self.service.users().messages().modify(
            userId='me', id=email_id,
            body={'addLabelIds': ['SPAM'], 'removeLabelIds': ['INBOX']}).execute()

    def restore_from_quarantine(self, email_id):
        return self.service.users().messages().modify(
            userId='me', id=email_id,
            body={'addLabelIds': ['INBOX'], 'removeLabelIds': ['SPAM']}).execute()

    def block_sender(self, sender):
        result = self.service.users().settings().filters().create(
            userId='me',
            body={'criteria': {'from': str(sender)},
                  'action': {'addLabelIds': ['SPAM']}}).execute()
        return result.get('id', '')

    def remove_filter(self, filter_id):
        return self.service.users().settings().filters().delete(
            userId='me', id=filter_id).execute()

    def delete(self, email_id):
        return self.service.users().messages().delete(
            userId='me', id=email_id).execute()


def request_consent(user_email, email_id, action, target='', reason='',
                    session=None):
    """Record an explicit user decision. Returns the consent token."""
    session = session or db.session
    token = secrets.token_urlsafe(24)
    row = MailActionAudit(
        user_email=user_email, email_id=str(email_id), action=action,
        target=str(target or ''), reason=str(reason or ''),
        consent_token=token, status='pending', undo_state='none')
    session.add(row)
    session.commit()
    return token


def execute_action(token, client, confirm_text='', now=None, session=None):
    """Execute one consented action. Never called directly from signals."""
    session = session or db.session
    reference = _naive(now) if now else datetime.utcnow()
    audit = MailActionAudit.query.filter_by(consent_token=token).first()
    if audit is None or audit.status != 'pending':
        return {'ok': False, 'reason': 'consent_required'}

    action = audit.action
    if action == 'delete':
        if confirm_text != CONFIRM_TEXT:
            return {'ok': False, 'reason': 'confirmation_required'}
        audit.status = 'scheduled'
        audit.scheduled_for = reference + timedelta(hours=DELETE_DELAY_HOURS)
        audit.executed_at = reference
    elif action in REVERSIBLE_ACTIONS:
        filter_id = ''
        try:
            if action == 'label':
                client.apply_label(audit.email_id, audit.target)
            elif action == 'quarantine':
                client.quarantine(audit.email_id)
            else:
                filter_id = client.block_sender(audit.target)
        except Exception as exc:
            audit.status = 'failed'
            session.commit()
            logger.error('Action %s failed for %s: %s', action, audit.email_id, exc)
            return {'ok': False, 'reason': 'client_error'}
        audit.status = 'executed'
        audit.executed_at = reference
    else:
        return {'ok': False, 'reason': 'unknown_action'}

    if action in REVERSIBLE_ACTIONS:
        undo = ActionUndo(
            token=secrets.token_urlsafe(24), audit_id=audit.id,
            user_email=audit.user_email, action=action,
            email_id=audit.email_id,
            target=(filter_id if action == 'block_sender' else audit.target),
            state='active',
            expires_at=reference + timedelta(hours=UNDO_WINDOW_HOURS))
        session.add(undo)
        audit.undo_state = 'active'
    session.commit()
    return {'ok': True, 'action': action, 'status': audit.status}


def undo_action(token, client, now=None, session=None):
    """Reverse one executed or scheduled action. A token works once."""
    session = session or db.session
    reference = _naive(now) if now else datetime.utcnow()
    undo = ActionUndo.query.filter_by(token=token).first()
    if undo is None or undo.state != 'active':
        return {'ok': False, 'reason': 'undo_unavailable'}
    if undo.expires_at and reference > _naive(undo.expires_at):
        undo.state = 'expired'
        session.commit()
        return {'ok': False, 'reason': 'undo_expired'}

    if undo.action != 'delete':
        try:
            if undo.action == 'label':
                client.remove_label(undo.email_id, undo.target)
            elif undo.action == 'quarantine':
                client.restore_from_quarantine(undo.email_id)
            elif undo.action == 'block_sender':
                client.remove_filter(undo.target)
            else:
                return {'ok': False, 'reason': 'unknown_action'}
        except Exception as exc:
            logger.error('Undo %s failed for %s: %s', undo.action, undo.email_id, exc)
            return {'ok': False, 'reason': 'client_error'}

    audit = session.get(MailActionAudit, undo.audit_id)
    if audit is not None:
        audit.status = 'undone'
        audit.undo_state = 'undone'
        audit.undone_at = reference
        if undo.action == 'delete':
            audit.scheduled_for = None
    undo.state = 'used'
    session.commit()
    return {'ok': True, 'action': undo.action}


def list_audit(user_email, session=None):
    """Audit rows for one account, newest first."""
    session = session or db.session
    rows = (MailActionAudit.query.filter_by(user_email=user_email)
            .order_by(MailActionAudit.created_at.desc()).all())
    return [row.to_dict() for row in rows]
