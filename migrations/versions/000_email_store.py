"""Create or adopt the email and OAuth tables before later revisions.

Revision ID: 000_email_store
Revises: None
Create Date: 2026-11-26
"""
from alembic import op
import sqlalchemy as sa

revision = '000_email_store'
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    tables = set(inspector.get_table_names())
    email_columns = [
        sa.Column('id', sa.String(100), nullable=False),
        sa.Column('user_email', sa.String(255), nullable=False),
        sa.Column('subject', sa.String(500), nullable=True),
        sa.Column('sender', sa.String(255), nullable=True),
        sa.Column('body', sa.Text(), nullable=True),
        sa.Column('snippet', sa.Text(), nullable=True),
        sa.Column('date', sa.DateTime(), nullable=True),
        sa.Column('urgency_score', sa.Integer(), nullable=True),
        sa.Column('urgency_level', sa.String(20), nullable=True),
        sa.Column('category', sa.String(50), nullable=True),
        sa.Column('is_spam', sa.Boolean(), nullable=True),
        sa.Column('risk_score', sa.Integer(), nullable=True),
        sa.Column('risk_level', sa.String(20), nullable=True),
        sa.Column('confidence', sa.Float(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.Column('updated_at', sa.DateTime(), nullable=True),
    ]
    if 'emails' not in tables:
        op.create_table('emails', *email_columns, sa.PrimaryKeyConstraint('id'))
    else:
        existing = {column['name'] for column in inspector.get_columns('emails')}
        if not {'id', 'user_email'} <= existing:
            raise RuntimeError('Legacy emails table lacks its id or user_email column')
        for column in email_columns:
            if column.name not in existing:
                op.add_column('emails', column)

    indexes = {index['name'] for index in inspector.get_indexes('emails')}
    for name, column in (
        ('ix_emails_user_email', 'user_email'),
        ('ix_emails_urgency_score', 'urgency_score'),
        ('ix_emails_category', 'category'),
    ):
        if name not in indexes:
            op.create_index(name, 'emails', [column])

    if 'oauth_store' not in tables:
        op.create_table(
            'oauth_store',
            sa.Column('user_email', sa.String(255), nullable=False),
            sa.Column('refresh_token', sa.String(512), nullable=True),
            sa.PrimaryKeyConstraint('user_email'),
        )
    else:
        existing = {column['name'] for column in inspector.get_columns('oauth_store')}
        if 'user_email' not in existing:
            raise RuntimeError('Legacy oauth_store table lacks its user_email column')
        if 'refresh_token' not in existing:
            op.add_column('oauth_store', sa.Column('refresh_token', sa.String(512),
                                                   nullable=True))


def downgrade():
    raise RuntimeError('Restore a backup instead of downgrading the root migration; '
                       'it may have adopted a pre-Alembic database.')
