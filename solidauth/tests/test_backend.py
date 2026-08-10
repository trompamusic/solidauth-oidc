import os

import pytest
from sqlalchemy import JSON, create_engine, inspect, select
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from solidauth import db, model
from solidauth.backend.db_backend import DBBackend
from solidauth.client import NoSuchAuthenticationError, SolidClient

ISSUER = "https://issuer.example"
WEBID = "https://pod.example/profile/card#me"


class TestDBBackend:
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

    def test_save_token_response_with_exact_issuer_registration(self, db_backend, session):
        db_backend.save_client_registration(
            ISSUER,
            {"client_id": "client123", "client_secret": "secret123"},
        )

        db_backend.save_token_response(ISSUER, WEBID, "client123", {"token": "data"})

        stored = session.scalar(select(db.TokenResponse))
        assert stored.issuer == ISSUER
        assert stored.webid == WEBID
        assert stored.client_id == "client123"
        assert stored.data == {"token": "data"}
        assert stored.client_registration.provider == ISSUER

    def test_save_token_response_without_client_registration(self, db_backend, session):
        db_backend.save_token_response(ISSUER, WEBID, "client123", {"token": "data"})

        stored = session.scalar(select(db.TokenResponse))
        assert stored.data == {"token": "data"}
        assert stored.client_registration_id is None

    def test_repeated_save_updates_exact_row(self, db_backend, session):
        db_backend.save_token_response(ISSUER, WEBID, "client123", {"token": "initial"})

        db_backend.save_token_response(ISSUER, WEBID, "client123", {"token": "replacement"})

        stored = session.scalars(select(db.TokenResponse)).all()
        assert len(stored) == 1
        assert stored[0].data == {"token": "replacement"}

    def test_registration_lookup_is_scoped_to_issuer(self, db_backend, session):
        db_backend.save_client_registration(
            "https://issuer1.example",
            {"client_id": "shared-client", "client_secret": "secret1"},
        )
        db_backend.save_client_registration(
            "https://issuer2.example",
            {"client_id": "shared-client", "client_secret": "secret2"},
        )

        db_backend.save_token_response("https://issuer2.example", WEBID, "shared-client", {"token": "data"})

        stored = session.scalar(select(db.TokenResponse))
        assert stored.client_registration.provider == "https://issuer2.example"

    def test_changed_webid_uses_a_distinct_row(self, db_backend, session):
        db_backend.save_token_response(ISSUER, WEBID, "client123", {"token": "first"})
        db_backend.save_token_response(ISSUER, "https://other.example/profile#me", "client123", {"token": "second"})

        assert len(session.scalars(select(db.TokenResponse)).all()) == 2

    def test_save_recovers_from_concurrent_exact_insert(self, tmp_path, monkeypatch):
        engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'concurrent.sqlite'}")
        db.Base.metadata.create_all(engine)
        try:
            with Session(engine) as session:
                backend = DBBackend(session)
                real_commit = session.commit
                first_commit = True

                def commit_after_competing_insert():
                    nonlocal first_commit
                    if not first_commit:
                        real_commit()
                        return
                    first_commit = False
                    session.rollback()
                    with Session(engine) as competing_session:
                        competing_session.add(
                            db.TokenResponse(
                                issuer=ISSUER,
                                webid=WEBID,
                                client_id="client123",
                                data={"token": "competing"},
                            )
                        )
                        competing_session.commit()
                    raise IntegrityError("INSERT", {}, Exception("unique constraint"))

                monkeypatch.setattr(session, "commit", commit_after_competing_insert)
                backend.save_token_response(ISSUER, WEBID, "client123", {"token": "replacement"})

                stored = session.scalars(select(db.TokenResponse)).all()
                assert len(stored) == 1
                assert stored[0].data == {"token": "replacement"}
        finally:
            db.Base.metadata.drop_all(engine)
            engine.dispose()

    def test_save_reraises_unrelated_integrity_error(self, db_backend, session, monkeypatch):
        error = IntegrityError("INSERT", {}, Exception("unrelated constraint"))
        monkeypatch.setattr(session, "commit", lambda: (_ for _ in ()).throw(error))

        with pytest.raises(IntegrityError) as raised:
            db_backend.save_token_response(ISSUER, WEBID, "client123", {"token": "data"})

        assert raised.value is error

    def test_get_and_delete_use_exact_client_id(self, db_backend, session):
        db_backend.save_client_registration(ISSUER, {"client_id": "dynamic-client", "client_secret": "secret"})
        db_backend.save_token_response(ISSUER, WEBID, "dynamic-client", {"token": "dynamic"})
        document_client = "https://client.example/id.jsonld"
        db_backend.save_token_response(ISSUER, WEBID, document_client, {"token": "document"})

        result = db_backend.get_token_response(ISSUER, WEBID, document_client)
        assert result.data == {"token": "document"}

        db_backend.delete_token_response(ISSUER, WEBID, document_client)
        remaining = session.scalar(select(db.TokenResponse))
        assert remaining.client_id == "dynamic-client"

    def test_update_does_not_resurrect_deleted_row(self, db_backend, session):
        db_backend.save_token_response(ISSUER, WEBID, "client123", {"token": "initial"})
        db_backend.delete_token_response(ISSUER, WEBID, "client123")

        db_backend.update_token_response(ISSUER, WEBID, "client123", {"token": "replacement"})

        assert session.scalar(select(db.TokenResponse)) is None

    def test_get_token_responses_is_explicitly_unordered(self, db_backend):
        db_backend.save_token_response(
            "https://issuer1.example", "https://one.example/profile#me", "client1", {"token": "data1"}
        )
        db_backend.save_token_response(
            "https://issuer2.example", "https://two.example/profile#me", "client2", {"token": "data2"}
        )

        result = db_backend.get_token_responses()

        assert {(item.issuer, item.client_id) for item in result} == {
            ("https://issuer1.example", "client1"),
            ("https://issuer2.example", "client2"),
        }

    def test_multiple_document_clients_select_their_own_tokens(self, db_backend, monkeypatch):
        monkeypatch.setattr(model.TokenResponse, "has_expired", lambda self: False)
        first_id = "https://client.example/first.jsonld"
        second_id = "https://client.example/second.jsonld"
        for client_id, token in [(first_id, "first"), (second_id, "second")]:
            db_backend.save_token_response(ISSUER, WEBID, client_id, {"access_token": token, "expires_in": 3600})

        assert SolidClient(db_backend, first_id).get_valid_access_token(ISSUER, WEBID) == "first"
        assert SolidClient(db_backend, second_id).get_valid_access_token(ISSUER, WEBID) == "second"
        with pytest.raises(NoSuchAuthenticationError):
            SolidClient(db_backend, "https://client.example/third.jsonld").get_valid_access_token(ISSUER, WEBID)

    def test_delete_client_id_document_tokens_preserves_dynamic_tokens(self, db_backend, session):
        db_backend.save_client_registration(ISSUER, {"client_id": "dynamic-client", "client_secret": "secret"})
        db_backend.save_token_response(ISSUER, WEBID, "dynamic-client", {"token": "dynamic"})
        db_backend.save_token_response(
            ISSUER, "https://other.example/profile#me", "https://client.example/id.jsonld", {"token": "document"}
        )

        deleted = db_backend.delete_client_id_document_tokens()

        assert deleted == 1
        remaining = session.scalar(select(db.TokenResponse))
        assert remaining.client_id == "dynamic-client"

    def test_save_client_registration_with_client_id(self, db_backend, session):
        registration_data = {"client_id": "client123", "client_secret": "secret123"}
        db_backend.save_client_registration("https://provider.example", registration_data)

        stored = session.scalar(select(db.ClientRegistration))
        assert stored.provider == "https://provider.example"
        assert stored.client_id == "client123"
        assert stored.data == registration_data

    def test_data_column_uses_database_native_json_type(self, session):
        columns = inspect(session.get_bind()).get_columns(db.TokenResponse.__tablename__)
        data_column = next(column for column in columns if column["name"] == "data")

        if session.get_bind().dialect.name == "postgresql":
            assert isinstance(data_column["type"], postgresql.JSONB)
        else:
            assert isinstance(data_column["type"], JSON)
