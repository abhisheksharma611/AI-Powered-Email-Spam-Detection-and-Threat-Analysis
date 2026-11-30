"""Add mail_action_audit and action_undo tables.

Revision ID: add_action_tables
Revises: add_signal_tables
Create Date: 2026-11-25
"""
from alembic import op
import sqlalchemy as sa

revision = 'add_action_tables'
down_revision = 'add_signal_tables'
branch_labels = None
depends_on = None


def _exists(name):
    return name in sa.inspect(op.get_bind()).get_table_names()


def upgrade():
    if not _exists('mail_action_audit'):
        op.create_table(
            'mail_action_audit',
            sa.Column('id', sa.Integer(), nullable=False),
            sa.Column('user_email', sa.String(length=255), nullable=False),
            sa.Column('email_id', sa.String(length=100), nullable=False),
            sa.Column('action', sa.String(length=32), nullable=False),
            sa.Column('target', sa.String(length=255), nullable=True),
            sa.Column('reason', sa.Text(), nullable=True),
            sa.Column('consent_token', sa.String(length=64), nullable=True),
            sa.Column('status', sa.String(length=20), nullable=True),
            sa.Column('undo_state', sa.String(length=20), nullable=True),
            sa.Column('scheduled_for', sa.DateTime(), nullable=True),
            sa.Column('executed_at', sa.DateTime(), nullable=True),
            sa.Column('undone_at', sa.DateTime(), nullable=True),
            sa.Column('created_at', sa.DateTime(), nullable=True),
            sa.Column('updated_at', sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint('id'),
        )
        for name in ('user_email', 'email_id', 'consent_token'):
            op.create_index('ix_mail_action_audit_' + name, 'mail_action_audit', [name])

    if not _exists('action_undo'):
        op.create_table(
            'action_undo',
            sa.Column('id', sa.Integer(), nullable=False),
            sa.Column('token', sa.String(length=64), nullable=False),
            sa.Column('audit_id', sa.Integer(), nullable=False),
            sa.Column('user_email', sa.String(length=255), nullable=False),
            sa.Column('action', sa.String(length=32), nullable=True),
            sa.Column('email_id', sa.String(length=100), nullable=True),
            sa.Column('target', sa.String(length=255), nullable=True),
            sa.Column('state', sa.String(length=20), nullable=True),
            sa.Column('expires_at', sa.DateTime(), nullable=True),
            sa.Column('created_at', sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint('id'),
            sa.UniqueConstraint('token'),
        )
        for name in ('token', 'user_email'):
            op.create_index('ix_action_undo_' + name, 'action_undo', [name])


def downgrade():
    op.execute('DROP INDEX IF EXISTS ix_action_undo_user_email')
    op.execute('DROP INDEX IF EXISTS ix_action_undo_token')
    op.execute('DROP TABLE IF EXISTS action_undo')
    for name in ('consent_token', 'email_id', 'user_email'):
        op.execute('DROP INDEX IF EXISTS ix_mail_action_audit_' + name)
    op.execute('DROP TABLE IF EXISTS mail_action_audit')
