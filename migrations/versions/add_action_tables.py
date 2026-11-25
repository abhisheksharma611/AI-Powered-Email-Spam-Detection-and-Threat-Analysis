"""Add mail_action_audit and action_undo tables

Every row is created by an explicit, consented user action. Signals never
create audit rows. Undo tokens are unique and single-use.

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


def upgrade():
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
    op.drop_index('ix_action_undo_user_email', table_name='action_undo')
    op.drop_index('ix_action_undo_token', table_name='action_undo')
    op.drop_table('action_undo')
    for name in ('consent_token', 'email_id', 'user_email'):
        op.drop_index('ix_mail_action_audit_' + name, table_name='mail_action_audit')
    op.drop_table('mail_action_audit')
