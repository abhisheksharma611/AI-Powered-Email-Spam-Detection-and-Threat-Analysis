"""Add idempotency, cancellation, retry, and undo payload fields.

Revision ID: add_action_durability
Revises: reconcile_user_scope
Create Date: 2026-11-27
"""
from alembic import op
import sqlalchemy as sa

revision = 'add_action_durability'
down_revision = 'reconcile_user_scope'
branch_labels = None
depends_on = None


def _columns(table):
    return {column['name'] for column in sa.inspect(op.get_bind()).get_columns(table)}


def upgrade():
    audit_columns = {
        'request_key': sa.Column('request_key', sa.String(length=128), nullable=True),
        'next_attempt_at': sa.Column('next_attempt_at', sa.DateTime(), nullable=True),
        'claimed_at': sa.Column('claimed_at', sa.DateTime(), nullable=True),
        'canceled_at': sa.Column('canceled_at', sa.DateTime(), nullable=True),
        'attempts': sa.Column('attempts', sa.Integer(), nullable=False,
                              server_default=sa.text('0')),
        'last_error': sa.Column('last_error', sa.Text(), nullable=True),
    }
    existing = _columns('mail_action_audit')
    for name, column in audit_columns.items():
        if name not in existing:
            op.add_column('mail_action_audit', column)
    indexes = {index['name'] for index in sa.inspect(op.get_bind()).get_indexes(
        'mail_action_audit')}
    if 'ix_mail_action_audit_request_key' not in indexes:
        op.create_index('ix_mail_action_audit_request_key', 'mail_action_audit',
                        ['request_key'], unique=True)

    undo_columns = {
        'payload_json': sa.Column('payload_json', sa.JSON(), nullable=True),
        'used_at': sa.Column('used_at', sa.DateTime(), nullable=True),
    }
    existing = _columns('action_undo')
    for name, column in undo_columns.items():
        if name not in existing:
            op.add_column('action_undo', column)


def downgrade():
    with op.batch_alter_table('action_undo') as batch:
        batch.drop_column('used_at')
        batch.drop_column('payload_json')
    with op.batch_alter_table('mail_action_audit') as batch:
        batch.drop_index('ix_mail_action_audit_request_key')
        for name in ('last_error', 'attempts', 'canceled_at', 'claimed_at',
                     'next_attempt_at', 'request_key'):
            batch.drop_column(name)
