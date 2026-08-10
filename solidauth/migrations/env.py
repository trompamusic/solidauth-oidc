from alembic import context
from sqlalchemy.engine import Connection

from solidauth.db import Base
from solidauth.migrations import VERSION_TABLE

target_metadata = Base.metadata


def include_object(object_, name, type_, reflected, compare_to):
    """Restrict autogenerate to tables owned by solidauth."""
    if type_ == "table":
        return name in target_metadata.tables or name == VERSION_TABLE
    return True


def run_migrations_online() -> None:
    connection = context.config.attributes.get("connection")
    if not isinstance(connection, Connection):
        raise TypeError("A SQLAlchemy Connection must be supplied by the application")

    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        include_object=include_object,
        version_table=VERSION_TABLE,
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


run_migrations_online()
