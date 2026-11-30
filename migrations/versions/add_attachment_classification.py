"""Add per-attachment classification columns

Revision ID: add_attachment_classification
Revises: add_action_tables
Create Date: 2026-11-25
"""
from alembic import op
import sqlalchemy as sa


revision = 'add_attachment_classification'
down_revision = 'add_action_tables'
branch_labels = None
depends_on = None


def upgrade():
    existing = {column['name'] for column in sa.inspect(op.get_bind()).get_columns(
        'attachment_scans'
    )}
    for name, column_type in (
        ('category', sa.String(length=50)),
        ('confidence', sa.Float()),
        ('risk_score', sa.Integer()),
    ):
        if name not in existing:
            op.add_column('attachment_scans', sa.Column(name, column_type, nullable=True))


def downgrade():
    op.drop_column('attachment_scans', 'risk_score')
    op.drop_column('attachment_scans', 'confidence')
    op.drop_column('attachment_scans', 'category')
