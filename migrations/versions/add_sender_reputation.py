"""Add sender_reputation table

Revision ID: 001
Revises: 
Create Date: 2026-02-18

"""
from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision = '001'
down_revision = '000_email_store'
branch_labels = None
depends_on = None


def upgrade() -> None:
    if 'sender_reputation' not in sa.inspect(op.get_bind()).get_table_names():
        op.create_table('sender_reputation',
            sa.Column('id', sa.Integer(), nullable=False),
            sa.Column('sender_email', sa.String(length=255), nullable=False),
            sa.Column('total_emails', sa.Integer(), nullable=True, default=0),
            sa.Column('phishing_count', sa.Integer(), nullable=True, default=0),
            sa.Column('malware_count', sa.Integer(), nullable=True, default=0),
            sa.Column('spam_count', sa.Integer(), nullable=True, default=0),
            sa.Column('high_urgency_count', sa.Integer(), nullable=True, default=0),
            sa.Column('reputation_score', sa.Float(), nullable=True, default=0.0),
            sa.Column('risk_level', sa.String(length=20), nullable=True, default='Low'),
            sa.Column('last_seen', sa.DateTime(), nullable=True),
            sa.Column('created_at', sa.DateTime(), nullable=True),
            sa.Column('updated_at', sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint('id'),
            sa.UniqueConstraint('sender_email')
        )
    op.execute('CREATE INDEX IF NOT EXISTS ix_sender_reputation_sender_email '
               'ON sender_reputation (sender_email)')


def downgrade() -> None:
    op.execute('DROP INDEX IF EXISTS ix_sender_reputation_sender_email')
    op.drop_table('sender_reputation')
