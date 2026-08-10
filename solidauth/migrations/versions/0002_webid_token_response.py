"""Use WebID as the persisted token-response identity.

Revision ID: 0002
Revises: 0001
"""

from urllib.parse import urlsplit

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def _is_http_webid(value) -> bool:
    if not isinstance(value, str) or not value:
        return False
    parsed = urlsplit(value)
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def upgrade() -> None:
    connection = op.get_bind()
    legacy_token = sa.table(
        "configuration_token",
        sa.column("id", sa.Integer()),
        sa.column("profile", sa.Text()),
    )
    invalid_ids = [
        row.id
        for row in connection.execute(sa.select(legacy_token.c.id, legacy_token.c.profile))
        if not _is_http_webid(row.profile)
    ]
    if invalid_ids:
        connection.execute(sa.delete(legacy_token).where(legacy_token.c.id.in_(invalid_ids)))

    op.drop_index("ix_configuration_token_client_id", table_name="configuration_token")
    op.drop_index("ix_configuration_token_issuer", table_name="configuration_token")
    op.drop_index("configuration_token_idx_issuer_sub", table_name="configuration_token")
    op.drop_index("configuration_token_idx_issuer_profile", table_name="configuration_token")
    op.rename_table("configuration_token", "token_response")
    with op.batch_alter_table("token_response") as batch_op:
        batch_op.alter_column("profile", new_column_name="webid", existing_type=sa.Text(), nullable=False)
        batch_op.drop_column("sub")
    op.create_index(
        "token_response_idx_issuer_webid",
        "token_response",
        ["issuer", "webid", "client_id"],
        unique=True,
    )
    op.create_index("ix_token_response_client_id", "token_response", ["client_id"])
    op.create_index("ix_token_response_issuer", "token_response", ["issuer"])


def downgrade() -> None:
    raise NotImplementedError("The WebID token-response migration is intentionally irreversible")
