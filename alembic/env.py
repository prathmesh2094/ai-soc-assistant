from logging.config import fileConfig

from alembic import context

from app.database.connection import engine
from app.database.models import Base


config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)


# SQLAlchemy model definitions
target_metadata = Base.metadata


def include_name(name, type_, parent_names):
    """Exclude the unmanaged legacy alerts table."""

    if type_ == "table" and name == "alerts":
        return False

    return True


def run_migrations_offline():
    """Generate SQL without connecting to PostgreSQL."""

    context.configure(
        url=engine.url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        include_name=include_name,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online():
    """Execute migrations using the existing database engine."""

    with engine.connect() as connection:

        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            include_name=include_name,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()