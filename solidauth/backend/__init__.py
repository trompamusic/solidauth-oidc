from abc import ABC, abstractmethod

from solidauth import model


class SolidBackend(ABC):
    @abstractmethod
    def is_ready(self):
        pass

    @abstractmethod
    def get_relying_party_keys(self):
        pass

    @abstractmethod
    def save_relying_party_keys(self, keys):
        pass

    @abstractmethod
    def get_resource_server_configuration(self, provider):
        pass

    @abstractmethod
    def save_resource_server_configuration(self, provider, configuration):
        pass

    @abstractmethod
    def get_resource_server_keys(self, provider):
        pass

    @abstractmethod
    def save_resource_server_keys(self, provider, keys):
        pass

    @abstractmethod
    def get_client_registration(self, provider):
        pass

    @abstractmethod
    def save_client_registration(self, provider, registration):
        pass

    @abstractmethod
    def save_token_response(self, issuer, webid, client_id, response):
        pass

    @abstractmethod
    def update_token_response(self, issuer, webid, client_id, response):
        pass

    @abstractmethod
    def get_token_response(self, issuer, webid, client_id) -> model.TokenResponse:
        pass

    @abstractmethod
    def delete_token_response(self, issuer, webid, client_id):
        pass

    @abstractmethod
    def get_token_responses(self):
        pass

    @abstractmethod
    def delete_client_id_document_tokens(self):
        pass

    @abstractmethod
    def get_state_data(self, state):
        pass

    @abstractmethod
    def delete_state_data(self, state):
        pass

    @abstractmethod
    def set_state_data(self, state, code_verifier, issuer=None):
        pass
