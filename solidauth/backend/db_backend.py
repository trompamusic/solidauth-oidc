import datetime

import sqlalchemy.exc
from sqlalchemy.orm import joinedload

from solidauth import db, model
from solidauth.backend import SolidBackend


class DBBackend(SolidBackend):
    def __init__(self, session):
        self.session = session

    def is_ready(self):
        # ProgrammingError is raised if the tables don't exist. Use this as
        # a check that the database tables exist before running any code
        try:
            self.get_relying_party_keys()
            return True
        except sqlalchemy.exc.ProgrammingError:
            return False

    def get_relying_party_keys(self):
        rp = self.session.query(db.RelyingPartyKey).first()
        if rp:
            return rp.data
        else:
            return None

    def save_relying_party_keys(self, keys):
        rp = db.RelyingPartyKey(data=keys)
        self.session.add(rp)
        self.session.commit()

    def get_resource_server_configuration(self, provider):
        rsc = self.session.query(db.ResourceServerConfiguration).filter_by(provider=provider).first()
        if rsc:
            return rsc.data
        else:
            return None

    def save_resource_server_configuration(self, provider, configuration):
        rsc = db.ResourceServerConfiguration(provider=provider, data=configuration)
        self.session.add(rsc)
        self.session.commit()

    def get_resource_server_keys(self, provider):
        rsk = self.session.query(db.ResourceServerKeys).filter_by(provider=provider).first()
        if rsk:
            return rsk.data
        else:
            return None

    def save_resource_server_keys(self, provider, keys):
        rows = self.session.query(db.ResourceServerKeys).filter_by(provider=provider)
        if not rows.update({"data": keys}):
            try:
                with self.session.begin_nested():
                    self.session.add(db.ResourceServerKeys(provider=provider, data=keys))
            except sqlalchemy.exc.IntegrityError:
                # Another worker filled this issuer's cache during discovery.
                if not rows.update({"data": keys}):
                    raise
        self.session.commit()

    def get_client_registration(self, provider):
        cr = self.session.query(db.ClientRegistration).filter_by(provider=provider).first()
        if cr:
            return cr.data
        else:
            return None

    def save_client_registration(self, provider, registration):
        client_id = registration["client_id"]
        cr = db.ClientRegistration(provider=provider, client_id=client_id, data=registration)
        self.session.add(cr)
        self.session.commit()

    def _get_token_response_row(self, issuer, webid, client_id):
        return (
            self.session.query(db.TokenResponse)
            .filter_by(issuer=issuer, webid=webid, client_id=client_id)
            .one_or_none()
        )

    @staticmethod
    def _set_token_response_data(token_response, response):
        token_response.data = response
        token_response.added = datetime.datetime.now(tz=datetime.UTC)

    def save_token_response(self, issuer, webid, client_id, response):
        existing_response = self._get_token_response_row(issuer, webid, client_id)
        if existing_response is not None:
            self._set_token_response_data(existing_response, response)
            self.session.commit()
            return

        client_registration = (
            self.session.query(db.ClientRegistration).filter_by(provider=issuer, client_id=client_id).one_or_none()
        )
        token_response = db.TokenResponse(
            issuer=issuer,
            webid=webid,
            client_id=client_id,
            data=response,
            client_registration_id=client_registration.id if client_registration else None,
        )
        self.session.add(token_response)
        try:
            self.session.commit()
        except sqlalchemy.exc.IntegrityError:
            self.session.rollback()
            existing_response = self._get_token_response_row(issuer, webid, client_id)
            if existing_response is None:
                raise
            self._set_token_response_data(existing_response, response)
            self.session.commit()

    def update_token_response(self, issuer, webid, client_id, response):
        token_response = self._get_token_response_row(issuer, webid, client_id)
        if token_response:
            self._set_token_response_data(token_response, response)
            self.session.commit()

    @staticmethod
    def _to_model(token_response):
        client_registration = None
        if token_response.client_registration:
            client_registration = model.ClientRegistration(
                provider=token_response.client_registration.provider,
                client_id=token_response.client_registration.client_id,
                data=token_response.client_registration.data,
            )
        return model.TokenResponse(
            issuer=token_response.issuer,
            webid=token_response.webid,
            client_id=token_response.client_id,
            added=token_response.added,
            data=token_response.data,
            client_registration=client_registration,
        )

    def get_token_response(self, issuer, webid, client_id):
        token_response = (
            self.session.query(db.TokenResponse)
            .options(joinedload(db.TokenResponse.client_registration))
            .filter_by(issuer=issuer, webid=webid, client_id=client_id)
            .one_or_none()
        )
        return self._to_model(token_response) if token_response else None

    def delete_token_response(self, issuer, webid, client_id):
        token_response = self._get_token_response_row(issuer, webid, client_id)
        if token_response:
            self.session.delete(token_response)
            self.session.commit()

    def delete_client_id_document_tokens(self):
        deleted = (
            self.session.query(db.TokenResponse)
            .where(db.TokenResponse.client_registration_id.is_(None))
            .delete(synchronize_session=False)
        )
        self.session.commit()
        return deleted

    def get_token_responses(self):
        token_responses = (
            self.session.query(db.TokenResponse).options(joinedload(db.TokenResponse.client_registration)).all()
        )
        return [self._to_model(token_response) for token_response in token_responses]

    def get_state_data(self, state):
        st = self.session.query(db.State).filter_by(state=state).first()
        if st:
            return {
                "code_verifier": st.code_verifier,
                "issuer": st.issuer,
            }
        else:
            return None

    def delete_state_data(self, state):
        st = self.session.query(db.State).filter_by(state=state).first()
        if st:
            self.session.delete(st)
            self.session.commit()

    def set_state_data(self, state, code_verifier, issuer=None):
        st = db.State(state=state, code_verifier=code_verifier, issuer=issuer)
        self.session.add(st)
        self.session.commit()
