"""Reconcile per-user reputation and keyword schema with the models.

Revision ID: reconcile_user_scope
Revises: add_attachment_classification
Create Date: 2026-11-26
"""
from alembic import op
import sqlalchemy as sa

revision = 'reconcile_user_scope'
down_revision = 'add_attachment_classification'
branch_labels = None
depends_on = None


def _columns(connection, table):
    return {column['name'] for column in sa.inspect(connection).get_columns(table)}


def _tables(connection):
    return set(sa.inspect(connection).get_table_names())


def _backfill_owner(connection, table):
    columns = _columns(connection, table)
    if 'user_email' not in columns:
        op.add_column(table, sa.Column('user_email', sa.String(255), nullable=True))
    owners = [row[0] for row in connection.execute(
        sa.text('SELECT DISTINCT user_email FROM emails WHERE user_email IS NOT NULL')
    )]
    missing = connection.execute(sa.text(
        'SELECT COUNT(*) FROM "%s" WHERE user_email IS NULL' % table
    )).scalar_one()
    if missing and len(owners) != 1:
        raise RuntimeError(
            '%s has %d ownerless rows but emails contains %d possible owners. '
            'Assign ownership explicitly before upgrading.' % (table, missing, len(owners))
        )
    if missing:
        connection.execute(sa.text(
            'UPDATE "%s" SET user_email = :owner WHERE user_email IS NULL' % table
        ), {'owner': owners[0]})


def _rebuild_owned_table(connection, table, unique_name, unique_columns, indexes):
    reflected = sa.Table(table, sa.MetaData(), autoload_with=connection)
    columns = []
    for column in reflected.columns:
        columns.append(sa.Column(
            column.name,
            column.type,
            nullable=False if column.name == 'user_email' else column.nullable,
            primary_key=column.primary_key,
            server_default=column.server_default,
        ))
    temporary = table + '_reconciled'
    op.create_table(
        temporary,
        *columns,
        sa.UniqueConstraint(*unique_columns, name=unique_name),
    )
    names = [column.name for column in reflected.columns]
    quoted = ', '.join(connection.dialect.identifier_preparer.quote(name) for name in names)
    op.execute('INSERT INTO "%s" (%s) SELECT %s FROM "%s"' % (
        temporary, quoted, quoted, table
    ))
    op.drop_table(table)
    op.execute('ALTER TABLE "%s" RENAME TO "%s"' % (temporary, table))
    for name, column_names, unique in indexes:
        op.execute('CREATE %sINDEX IF NOT EXISTS "%s" ON "%s" (%s)' % (
            'UNIQUE ' if unique else '', name, table,
            ', '.join('"%s"' % column for column in column_names),
        ))


def _install_triggers():
    for table in ('emails', 'sender_reputation', 'learned_keywords'):
        op.execute("""
            CREATE TRIGGER IF NOT EXISTS update_%s_updated_at
            BEFORE UPDATE ON %s
            FOR EACH ROW
            BEGIN
                UPDATE %s SET updated_at = datetime('now') WHERE id = NEW.id;
            END;
        """ % (table, table, table))


def upgrade():
    connection = op.get_bind()
    tables = _tables(connection)

    if 'oauth_store' not in tables:
        op.create_table(
            'oauth_store',
            sa.Column('user_email', sa.String(255), nullable=False),
            sa.Column('refresh_token', sa.String(512), nullable=True),
            sa.PrimaryKeyConstraint('user_email'),
        )

    _backfill_owner(connection, 'sender_reputation')
    _backfill_owner(connection, 'learned_keywords')
    _rebuild_owned_table(
        connection, 'sender_reputation', 'uq_sr_user_sender',
        ('user_email', 'sender_email'),
        (
            ('ix_sender_reputation_user_email', ('user_email',), False),
            ('ix_sender_reputation_sender_email', ('sender_email',), False),
        ),
    )
    _rebuild_owned_table(
        connection, 'learned_keywords', 'uq_lk_user_keyword',
        ('user_email', 'keyword'),
        (
            ('ix_learned_keywords_user_email', ('user_email',), False),
            ('ix_learned_keywords_keyword', ('keyword',), False),
            ('ix_learned_keywords_category', ('category',), False),
        ),
    )

    for name, column in (
        ('ix_emails_user_email', 'user_email'),
        ('ix_emails_urgency_score', 'urgency_score'),
        ('ix_emails_category', 'category'),
        ('ix_emails_scan_id', 'scan_id'),
    ):
        op.execute('CREATE INDEX IF NOT EXISTS "%s" ON emails ("%s")' % (name, column))
    _install_triggers()


def downgrade():
    raise RuntimeError('Restore a database backup instead of removing per-user ownership.')
