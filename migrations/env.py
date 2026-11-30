import os
import sys
from logging.config import fileConfig

import sqlalchemy as sa
from alembic import context
from sqlalchemy import engine_from_config, pool

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from config import Config
from models.email_model import db

config = context.config
config_file = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'alembic.ini')
fileConfig(config_file)

target_metadata = db.metadata
database_url = os.environ.get('DATABASE_URL') or Config.SQLALCHEMY_DATABASE_URI
config.set_main_option('sqlalchemy.url', database_url.replace('%', '%%'))


def run_migrations_offline():
    context.configure(
        url=database_url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={'paramstyle': 'named'},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online():
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix='sqlalchemy.',
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
