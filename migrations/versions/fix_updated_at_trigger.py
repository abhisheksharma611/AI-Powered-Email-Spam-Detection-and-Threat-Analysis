"""Fix updated_at trigger for emails table

This migration adds a database trigger to automatically update the updated_at
field whenever an email record is modified.

Revision ID: fix_updated_at
Revises: add_learned_keywords
Create Date: 2026-03-21
"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'fix_updated_at'
down_revision = 'add_learned_keywords'
branch_labels = None
depends_on = None


def upgrade():
    # Create trigger for emails table (SQLite compatible)
    op.execute("""
        CREATE TRIGGER IF NOT EXISTS update_emails_updated_at
            BEFORE UPDATE ON emails
            FOR EACH ROW
            BEGIN
                UPDATE emails SET updated_at = datetime('now') WHERE id = NEW.id;
            END;
    """)

    # Create trigger for sender_reputation table (SQLite compatible)
    op.execute("""
        CREATE TRIGGER IF NOT EXISTS update_sender_reputation_updated_at
            BEFORE UPDATE ON sender_reputation
            FOR EACH ROW
            BEGIN
                UPDATE sender_reputation SET updated_at = datetime('now') WHERE id = NEW.id;
            END;
    """)

    # Create trigger for learned_keywords table (SQLite compatible)
    op.execute("""
        CREATE TRIGGER IF NOT EXISTS update_learned_keywords_updated_at
            BEFORE UPDATE ON learned_keywords
            FOR EACH ROW
            BEGIN
                UPDATE learned_keywords SET updated_at = datetime('now') WHERE id = NEW.id;
            END;
    """)


def downgrade():
    # Drop triggers (SQLite compatible)
    op.execute("DROP TRIGGER IF EXISTS update_emails_updated_at;")
    op.execute("DROP TRIGGER IF EXISTS update_sender_reputation_updated_at;")
    op.execute("DROP TRIGGER IF EXISTS update_learned_keywords_updated_at;")
