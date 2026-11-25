"""Add domain_reputation and attachment_scans tables

Stores advisory signal evidence for the local domain/IP and attachment checks.
Neither table changes a classification on its own.

Revision ID: add_signal_tables
Revises: add_scan_sessions
Create Date: 2026-11-25
"""
from alembic import op
import sqlalchemy as sa


revision = 'add_signal_tables'
down_revision = 'add_scan_sessions'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'domain_reputation',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_email', sa.String(length=255), nullable=False),
        sa.Column('domain', sa.String(length=255), nullable=False),
        sa.Column('auth_spf', sa.String(length=16), nullable=True),
        sa.Column('auth_dkim', sa.String(length=16), nullable=True),
        sa.Column('auth_dmarc', sa.String(length=16), nullable=True),
        sa.Column('mx', sa.Boolean(), nullable=True),
        sa.Column('age_days', sa.Integer(), nullable=True),
        sa.Column('received_ips', sa.JSON(), nullable=True),
        sa.Column('domain_boost', sa.Integer(), nullable=True),
        sa.Column('status', sa.String(length=20), nullable=True),
        sa.Column('reasons', sa.JSON(), nullable=True),
        sa.Column('checked_at', sa.DateTime(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.Column('updated_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('user_email', 'domain', name='uq_dr_user_domain'),
    )
    op.create_index('ix_domain_reputation_user_email', 'domain_reputation',
                    ['user_email'])
    op.create_index('ix_domain_reputation_domain', 'domain_reputation', ['domain'])

    op.create_table(
        'attachment_scans',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_email', sa.String(length=255), nullable=False),
        sa.Column('email_id', sa.String(length=100), nullable=False),
        sa.Column('filename', sa.String(length=255), nullable=False),
        sa.Column('extension', sa.String(length=16), nullable=True),
        sa.Column('status', sa.String(length=20), nullable=True),
        sa.Column('executable', sa.Boolean(), nullable=True),
        sa.Column('script', sa.Boolean(), nullable=True),
        sa.Column('lure', sa.Boolean(), nullable=True),
        sa.Column('signal_boost', sa.Integer(), nullable=True),
        sa.Column('snippet', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('user_email', 'email_id', 'filename',
                            name='uq_as_user_email_file'),
    )
    op.create_index('ix_attachment_scans_user_email', 'attachment_scans',
                    ['user_email'])
    op.create_index('ix_attachment_scans_email_id', 'attachment_scans', ['email_id'])


def downgrade():
    op.drop_index('ix_attachment_scans_email_id', table_name='attachment_scans')
    op.drop_index('ix_attachment_scans_user_email', table_name='attachment_scans')
    op.drop_table('attachment_scans')
    op.drop_index('ix_domain_reputation_domain', table_name='domain_reputation')
    op.drop_index('ix_domain_reputation_user_email', table_name='domain_reputation')
    op.drop_table('domain_reputation')
