import json
import logging
import secrets

import jwcrypto.jwk
import jwcrypto.jwt
from requests.structures import CaseInsensitiveDict

from solidauth import httpclient, solid
from solidauth.backend import SolidBackend
from solidauth.solid import TokenRefreshRateLimited  # noqa: F401 - public client exception

logger = logging.getLogger(__name__)


class TokenRefreshFailed(Exception):
    pass


class NoProviderError(Exception):
    pass


class NoSuchAuthenticationError(Exception):
    """Raised if there is no authentication for a given provider and profile."""


class ClientDoesNotSupportDynamicRegistration(Exception):
    """Raised when a client does not support dynamic registration."""


class BadClientIdError(Exception):
    """Raised when client registration is missing or invalid."""


class SolidClient:
    def __init__(self, backend: SolidBackend, client_id_document_url: str | None = None):
        if isinstance(client_id_document_url, bool) or (
            client_id_document_url is not None and not isinstance(client_id_document_url, str)
        ):
            raise TypeError("client_id_document_url must be a string or None")
        self.backend = backend
        self.client_id_document_url = client_id_document_url
        self._http_client: httpclient.HttpClient | None = None

    @property
    def http_client(self) -> httpclient.HttpClient:
        # Create an HttpClient on first use
        if self._http_client is None:
            keypair = solid.load_key(self.backend.get_relying_party_keys())
            # Preserve the existing key metadata behavior.
            keypair["alg"] = "RS256"
            self._http_client = httpclient.HttpClient(keypair)
        return self._http_client

    def _client_id_and_auth(self, provider):
        if self.client_id_document_url is not None:
            return self.client_id_document_url, None
        client_id, client_secret = self.get_client_id_and_secret_for_provider(provider)
        return client_id, (client_id, client_secret)

    def _get_valid_provider_configuration(self, provider):
        provider_config = self.backend.get_resource_server_configuration(provider)
        if provider_config is not None:
            try:
                solid.validate_provider_configuration(provider_config)
                return provider_config
            except solid.ProviderConfigurationError:
                pass
        provider_config = solid.get_openid_configuration(provider)
        solid.validate_provider_configuration(provider_config)
        return provider_config

    def get_issuer_signing_keys(self, issuer: str, kid: str | None = None) -> dict:
        """Read the issuer's signing keys from the database.

        If keys for the issuer do not exist, or if specific key ID is requested
        for an issuer, and it doesn't exist, then re-fetch keys.

        Raises:
            ValueError: If a specific key ID is requested for an issuer but it doesn't exist
        """
        stored_keys = self.backend.get_resource_server_keys(issuer)
        if stored_keys is not None and (kid is None or any(key.get("kid") == kid for key in stored_keys["keys"])):
            return stored_keys

        configuration = self.backend.get_resource_server_configuration(issuer)
        if configuration is None:
            configuration = solid.get_openid_configuration(issuer)
        keys = solid.load_op_jwks(configuration)
        self.backend.save_resource_server_keys(issuer, keys)
        if kid is not None and not any(key.get("kid") == kid for key in keys["keys"]):
            raise ValueError(f"No key found with kid: {kid}")
        return keys

    def get_valid_access_token(self, provider, profile):
        """Check if the authentication is valid for the given provider and profile and return the access token.
        If the token exists but is expired, try and refresh it.

        If there is no token, the token is invalid, or the refresh fails, raise an exception indicating the situation

        Returns:
        - access_token: A valid access token

        Raises:
        - NoSuchAuthenticationError: If there is no authentication for the given provider and profile
        - TokenRefreshFailed: If the token refresh fails
        """
        client_id, auth = self._client_id_and_auth(provider)
        token_response = self.backend.get_token_response(provider, profile, client_id)
        if token_response is None:
            raise NoSuchAuthenticationError(f"No authentication found for {profile} and {provider}")

        client_id = token_response.client_id
        if token_response.has_expired():
            logger.debug(f"Token for {profile} has expired, refreshing")

            refresh_token = token_response.data["refresh_token"]
            keypair = solid.load_key(self.backend.get_relying_party_keys())
            provider_info = self._get_valid_provider_configuration(provider)

            status, resp = solid.refresh_auth_token(keypair, provider_info, client_id, token_response, auth)
            if status:
                if "refresh_token" not in resp:
                    resp.update({"refresh_token": refresh_token})
                access_token = resp["access_token"]
                self.backend.update_token_response(provider, profile, client_id, resp)
                logger.debug("... refreshed")
            else:
                logger.debug("... refresh failed")
                message = str(resp)
                if "message" in resp:
                    message = resp["message"]
                raise TokenRefreshFailed(message)
        else:
            access_token = token_response.data["access_token"]

        return access_token

    def request(self, method, provider, profile, url, *, headers=None, **kwargs):
        """Resolve the access token once, then send with a fresh proof on each attempt."""
        extra = CaseInsensitiveDict(headers or {})
        if "Authorization" in extra or "DPoP" in extra:
            raise ValueError("SolidClient owns Authorization and DPoP headers")
        access_token = self.get_valid_access_token(provider, profile)
        extra["Authorization"] = "DPoP " + access_token
        return self.http_client.request(method, url, headers=dict(extra), **kwargs)

    def get(self, provider, profile, url, params=None, **kwargs):
        return self.request("GET", provider, profile, url, params=params, **kwargs)

    def head(self, provider, profile, url, **kwargs):
        kwargs.setdefault("allow_redirects", False)
        return self.request("HEAD", provider, profile, url, **kwargs)

    def options(self, provider, profile, url, **kwargs):
        return self.request("OPTIONS", provider, profile, url, **kwargs)

    def post(self, provider, profile, url, data=None, json=None, **kwargs):
        return self.request("POST", provider, profile, url, data=data, json=json, **kwargs)

    def put(self, provider, profile, url, data=None, **kwargs):
        return self.request("PUT", provider, profile, url, data=data, **kwargs)

    def patch(self, provider, profile, url, data=None, **kwargs):
        return self.request("PATCH", provider, profile, url, data=data, **kwargs)

    def delete(self, provider, profile, url, **kwargs):
        return self.request("DELETE", provider, profile, url, **kwargs)

    def generate_authentication_url(self, webid_or_provider, registration_request, redirect_url):
        log_messages = []

        if solid.is_webid(webid_or_provider):
            provider = solid.lookup_provider_from_profile(webid_or_provider)
        else:
            provider = webid_or_provider

        if not provider:
            log_messages.append(f"Cannot find a provider for webid {webid_or_provider}")
            raise NoProviderError(f"Cannot find a provider for webid {webid_or_provider}")

        log_messages.append(f"Provider for this user is: {provider}")
        logger.debug(f"Provider for this user is: {provider}")

        provider_config = self.backend.get_resource_server_configuration(provider)
        if provider_config is not None:
            try:
                solid.validate_provider_configuration(provider_config)
            except solid.ProviderConfigurationError:
                provider_config = solid.get_openid_configuration(provider)
                solid.validate_provider_configuration(provider_config)
                log_messages.append("Refreshed cached provider configuration")
        else:
            provider_config = solid.get_openid_configuration(provider)
            solid.validate_provider_configuration(provider_config)
            provider = provider_config.get("issuer", provider)
            self.backend.save_resource_server_configuration(provider, provider_config)

        if self.client_id_document_url is not None:
            client_id = self.client_id_document_url
            log_messages.append(f"Using a client id document: {client_id}")
            log_messages.append("Not performing dynamic registration, will use client_id as a URL")
        else:
            if not solid.op_can_do_dynamic_registration(provider_config):
                raise ClientDoesNotSupportDynamicRegistration(
                    f"Provider {provider} does not support dynamic client registration. "
                    f"Registration endpoint: {provider_config.get('registration_endpoint', 'not available')}"
                )
            log_messages.append("Using dynamic client registration")
            client_registration = self.backend.get_client_registration(provider)
            if client_registration:
                # TODO: Check if redirect url is the same as the one configured here
                log_messages.append(f"Registration for {provider} already exists, skipping")
            else:
                client_registration = solid.dynamic_registration(registration_request, provider_config)
                self.backend.save_client_registration(provider, client_registration)
                log_messages.append("Registered client with provider")
            client_id = client_registration["client_id"]

        log_messages.append(f"client_id {client_id}")

        code_verifier, code_challenge = solid.make_verifier_challenge()
        state = secrets.token_urlsafe(32)

        assert self.backend.get_state_data(state) is None
        self.backend.set_state_data(state, code_verifier, provider)

        auth_url = solid.generate_authorization_request(provider_config, redirect_url, client_id, state, code_challenge)
        log_messages.append(f"Got an auth url: {auth_url}")

        return {"provider": provider, "auth_url": auth_url, "log_messages": log_messages}

    def get_client_id_and_secret_for_provider(self, provider):
        client_registration = self.backend.get_client_registration(provider)
        if not client_registration:
            raise BadClientIdError(f"No client registration found for provider {provider}")

        if "client_id" not in client_registration:
            raise BadClientIdError(f"Client registration for provider {provider} is missing client_id")

        if "client_secret" not in client_registration:
            raise BadClientIdError(f"Client registration for provider {provider} is missing client_secret")

        client_id = client_registration["client_id"]
        client_secret = client_registration["client_secret"]

        return client_id, client_secret

    def authentication_callback(self, auth_code, state, provider, redirect_uri):
        backend_state = self.backend.get_state_data(state)

        if backend_state is None:
            return False, {
                "error": "invalid_state",
                "error_description": f"State '{state}' not found or already used. Please start a new authentication flow.",
            }

        code_verifier = backend_state["code_verifier"]

        if provider is None:
            provider = backend_state["issuer"]
        self.backend.delete_state_data(state)

        provider_config = self._get_valid_provider_configuration(provider)

        client_id, auth = self._client_id_and_auth(provider)

        keypair = solid.load_key(self.backend.get_relying_party_keys())
        assert code_verifier is not None, f"state {state} not in backend?"

        success, resp = solid.validate_auth_callback(
            keypair, code_verifier, auth_code, provider_config, client_id, redirect_uri, auth
        )

        if success:
            id_token = resp["id_token"]

            # Extract the key ID from the JWT header
            kid = solid.get_jwt_kid(id_token)

            try:
                # Select the correct key based on the kid
                server_jwks = self.get_issuer_signing_keys(provider, kid)
                key = solid.select_jwk_by_kid(server_jwks, kid)

                # Validate and decode the ID token
                decoded_id_token = jwcrypto.jwt.JWT()
                decoded_id_token.deserialize(id_token, key=key)

                claims = json.loads(decoded_id_token.claims)

                # Validate ID token claims according to OpenID Connect Core 1.0
                try:
                    solid.validate_id_token_claims(claims, provider, client_id)
                except solid.IDTokenValidationError as e:
                    logger.debug("ID token validation failed", exc_info=e)
                    return False, {"error": "invalid_token", "error_description": str(e)}

                issuer = claims["iss"]
                self.backend.save_token_response(issuer, claims["webid"], client_id, resp)

                return True, resp

            except ValueError as e:
                logger.debug("Error selecting JWK", exc_info=e)
                return False, {"error": "invalid_token", "error_description": str(e)}
            except (
                jwcrypto.jwt.JWTExpiredError,
                jwcrypto.jwt.JWTInvalidSignatureError,
                jwcrypto.jwt.JWTInvalidClaimError,
                TypeError,
            ) as e:
                # JWTExpiredError: Token has expired
                # JWTInvalidSignatureError: Invalid signature
                # JWTInvalidClaimError: Invalid claims
                # TypeError: Invalid key type
                logger.debug("Error validating ID token", exc_info=e)
                return False, {"error": "invalid_token", "error_description": str(e)}
        else:
            logger.debug("Error when validating auth callback")
            return False, resp
