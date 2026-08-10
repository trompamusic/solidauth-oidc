import os

import pytest
from sqlalchemy import JSON, create_engine, inspect, select
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Session

from solidauth import db, model
from solidauth.backend.db_backend import DBBackend
from solidauth.client import NoSuchAuthenticationError, SolidClient


class TestDBBackend:
    """Test the database backend with client_id functionality."""

    @pytest.fixture
    def session(self):
        database_url = os.getenv("SOLIDAUTH_TEST_DATABASE_URL", "sqlite+pysqlite:///:memory:")
        engine = create_engine(database_url)
        db.Base.metadata.create_all(engine)
        try:
            with Session(engine) as session:
                yield session
        finally:
            db.Base.metadata.drop_all(engine)
            engine.dispose()

    @pytest.fixture
    def db_backend(self, session):
        return DBBackend(session)

    def test_save_configuration_token_with_client_registration(self, db_backend, session):
        db_backend.save_client_registration(
            "https://issuer.example",
            {"client_id": "client123", "client_secret": "secret123"},
        )
        db_backend.save_configuration_token("https://issuer.example", "profile", "sub", "client123", {"token": "data"})

        stored = session.scalar(select(db.ConfigurationToken))
        assert stored.issuer == "https://issuer.example"
        assert stored.profile == "profile"
        assert stored.sub == "sub"
        assert stored.client_id == "client123"
        assert stored.data == {"token": "data"}
        assert stored.client_registration.provider == "https://issuer.example"

    def test_save_configuration_token_without_client_registration(self, db_backend, session):
        db_backend.save_configuration_token("https://issuer.example", "profile", "sub", "client123", {"token": "data"})

        stored = session.scalar(select(db.ConfigurationToken))
        assert stored.data == {"token": "data"}
        assert stored.client_registration_id is None

    def test_get_configuration_token_with_client_id_document(self, db_backend):
        db_backend.save_configuration_token(
            "https://issuer.example",
            "profile",
            "sub",
            "https://client.example/solid-oidc.jsonld",
            {"token": "data"},
        )

        result = db_backend.get_configuration_token(
            "https://issuer.example", "profile", "https://client.example/solid-oidc.jsonld"
        )

        assert result is not None
        assert result.issuer == "https://issuer.example"
        assert result.profile == "profile"
        assert result.sub == "sub"
        assert result.client_id == "https://client.example/solid-oidc.jsonld"
        assert result.data == {"token": "data"}
        assert result.client_registration is None

    def test_get_and_delete_configuration_token_use_exact_client_id(self, db_backend, session):
        db_backend.save_client_registration(
            "https://issuer.example", {"client_id": "dynamic-client", "client_secret": "secret"}
        )
        db_backend.save_configuration_token(
            "https://issuer.example", "profile", "sub", "dynamic-client", {"token": "dynamic"}
        )
        document_client = "https://client.example/id.jsonld"
        db_backend.save_configuration_token(
            "https://issuer.example", "profile", "sub", document_client, {"token": "document"}
        )

        result = db_backend.get_configuration_token("https://issuer.example", "profile", document_client)
        assert result.data == {"token": "document"}

        db_backend.delete_configuration_token("https://issuer.example", "profile", document_client)
        remaining = session.scalar(select(db.ConfigurationToken))
        assert remaining.client_id == "dynamic-client"

    def test_multiple_document_clients_select_their_own_tokens(self, db_backend, monkeypatch):
        monkeypatch.setattr(model.ConfigurationToken, "has_expired", lambda self: False)
        first_id = "https://client.example/first.jsonld"
        second_id = "https://client.example/second.jsonld"
        for client_id, token in [(first_id, "first"), (second_id, "second")]:
            db_backend.save_configuration_token(
                "https://issuer.example", "profile", "sub", client_id, {"access_token": token, "expires_in": 3600}
            )

        assert SolidClient(db_backend, first_id).get_valid_access_token("https://issuer.example", "profile") == "first"
        assert (
            SolidClient(db_backend, second_id).get_valid_access_token("https://issuer.example", "profile") == "second"
        )
        with pytest.raises(NoSuchAuthenticationError):
            SolidClient(db_backend, "https://client.example/third.jsonld").get_valid_access_token(
                "https://issuer.example", "profile"
            )

    def test_delete_client_id_document_tokens_preserves_dynamic_tokens(self, db_backend, session):
        db_backend.save_client_registration(
            "https://issuer.example",
            {"client_id": "dynamic-client", "client_secret": "secret"},
        )
        db_backend.save_configuration_token(
            "https://issuer.example", "profile1", "sub1", "dynamic-client", {"token": "dynamic"}
        )
        db_backend.save_configuration_token(
            "https://issuer.example",
            "profile2",
            "sub2",
            "https://client.example/id.jsonld",
            {"token": "document"},
        )

        deleted = db_backend.delete_client_id_document_tokens()

        assert deleted == 1
        remaining = session.scalar(select(db.ConfigurationToken))
        assert remaining.client_id == "dynamic-client"

    def test_get_configuration_tokens(self, db_backend):
        db_backend.save_configuration_token(
            "https://issuer1.example", "profile1", "sub1", "client1", {"token": "data1"}
        )
        db_backend.save_configuration_token(
            "https://issuer2.example", "profile2", "sub2", "client2", {"token": "data2"}
        )

        result = db_backend.get_configuration_tokens()

        assert len(result) == 2
        assert result[0].issuer == "https://issuer1.example"
        assert result[0].client_id == "client1"
        assert result[1].issuer == "https://issuer2.example"
        assert result[1].client_id == "client2"

    def test_save_client_registration_with_client_id(self, db_backend, session):
        registration_data = {"client_id": "client123", "client_secret": "secret123"}
        db_backend.save_client_registration("https://provider.example", registration_data)

        stored = session.scalar(select(db.ClientRegistration))
        assert stored.provider == "https://provider.example"
        assert stored.client_id == "client123"
        assert stored.data == registration_data

    def test_data_column_uses_database_native_json_type(self, session):
        columns = inspect(session.get_bind()).get_columns(db.ConfigurationToken.__tablename__)
        data_column = next(column for column in columns if column["name"] == "data")

        if session.get_bind().dialect.name == "postgresql":
            assert isinstance(data_column["type"], postgresql.JSONB)
        else:
            assert isinstance(data_column["type"], JSON)
