"""Alembic helpers for the database schema owned by solidauth."""

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy.engine import Connection, Engine

VERSION_TABLE = "solidauth_alembic_version"


def _config(connection: Connection) -> Config:
    config = Config()
    config.set_main_option("script_location", str(Path(__file__).parent))
    config.attributes["connection"] = connection
    return config


def _run(bind: Engine | Connection, operation, revision: str) -> None:
    if isinstance(bind, Engine):
        with bind.connect() as connection:
            operation(_config(connection), revision)
    else:
        operation(_config(bind), revision)


def upgrade(bind: Engine | Connection, revision: str = "head") -> None:
    """Upgrade solidauth-owned tables using a caller-supplied database bind."""
    _run(bind, command.upgrade, revision)


def stamp(bind: Engine | Connection, revision: str = "head") -> None:
    """Stamp a schema only after the caller has verified that it matches the revision."""
    _run(bind, command.stamp, revision)
