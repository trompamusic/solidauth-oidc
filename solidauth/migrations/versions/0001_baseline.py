"""Baseline the pre-TokenResponse solidauth schema.

Revision ID: 0001
Revises:
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

JSON_DATA = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "relying_party",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("data", JSON_DATA, nullable=False),
    )
    op.create_table(
        "resource_server_configuration",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("provider", sa.Text(), nullable=False),
        sa.Column("data", JSON_DATA, nullable=False),
    )
    op.create_index("ix_resource_server_configuration_provider", "resource_server_configuration", ["provider"])
    op.create_table(
        "resource_server_keys",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("provider", sa.Text(), nullable=False),
        sa.Column("data", JSON_DATA, nullable=False),
    )
    op.create_index("ix_resource_server_keys_provider", "resource_server_keys", ["provider"], unique=True)
    op.create_table(
        "client_registration",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("provider", sa.Text(), nullable=False),
        sa.Column("client_id", sa.Text(), nullable=False),
        sa.Column("data", JSON_DATA, nullable=False),
    )
    op.create_index("ix_client_registration_client_id", "client_registration", ["client_id"])
    op.create_index("ix_client_registration_provider", "client_registration", ["provider"], unique=True)
    op.create_table(
        "configuration_token",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("client_id", sa.Text(), nullable=False),
        sa.Column("issuer", sa.Text(), nullable=False),
        sa.Column("sub", sa.Text(), nullable=False),
        sa.Column("profile", sa.Text(), nullable=False),
        sa.Column("added", sa.TIMESTAMP(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("data", JSON_DATA, nullable=False),
        sa.Column("client_registration_id", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(["client_registration_id"], ["client_registration.id"]),
    )
    op.create_index("ix_configuration_token_client_id", "configuration_token", ["client_id"])
    op.create_index("ix_configuration_token_issuer", "configuration_token", ["issuer"])
    op.create_index(
        "configuration_token_idx_issuer_sub",
        "configuration_token",
        ["issuer", "sub", "client_id"],
        unique=True,
    )
    op.create_index(
        "configuration_token_idx_issuer_profile",
        "configuration_token",
        ["issuer", "profile", "client_id"],
        unique=True,
    )
    op.create_table(
        "pkce_state",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("state", sa.Text(), nullable=False),
        sa.Column("code_verifier", sa.Text(), nullable=False),
        sa.Column("issuer", sa.Text(), nullable=True),
    )
    op.create_index("ix_pkce_state_state", "pkce_state", ["state"])


def downgrade() -> None:
    op.drop_table("pkce_state")
    op.drop_table("configuration_token")
    op.drop_table("client_registration")
    op.drop_table("resource_server_keys")
    op.drop_table("resource_server_configuration")
    op.drop_table("relying_party")
