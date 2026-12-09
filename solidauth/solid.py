import base64
import hashlib
import json
import logging
import secrets
import time
import urllib.parse

import jwcrypto.jwk
import jwcrypto.jws
import jwcrypto.jwt
import rdflib
import rdflib.parser
import rdflib.plugin
import requests
import requests.utils
from oic.oic import Client as OicClient
from oic.utils.authn.client import CLIENT_AUTHN_METHOD
from oic.utils.settings import OicClientSettings

from solidauth import httpclient

logger = logging.getLogger(__name__)


class TokenRefreshRateLimited(Exception):
    """Temporary token refresh rejection; stored credentials must be retained."""

    def __init__(self, retry_after: float | None):
        self.retry_after = retry_after
        message = "Token refresh rate limited"
        if retry_after is not None:
            message += f"; retry after {retry_after:g}s"
        super().__init__(message)


class IDTokenValidationError(Exception):
    """Raised when ID token validation fails."""

    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(message)


class ProviderConfigurationError(Exception):
    """Raised when an OpenID Provider does not advertise the Solid-OIDC contract."""


class RdfFetchError(Exception):
    """Base class for failures loading a URL into an RDF graph."""


class RdfTransportError(RdfFetchError):
    """Raised when an RDF document could not be fetched."""


class RdfParseError(RdfFetchError):
    """Raised when a document could not be parsed as RDF."""


# The same Accept header that rdflib parse() uses
RDF_ACCEPT = ", ".join(p.name for p in rdflib.plugin.plugins(kind=rdflib.parser.Parser) if "/" in p.name)


def fetch_graph(url: str) -> rdflib.Graph:
    """Fetch an RDF document over HTTP and parse it into a new rdflib Graph.

    uses our local solidauth.httpclient which specifies a user-agent and explicit timeout

    Returns:
        a parsed rdflib Graph
    Raises:
        RdfTransportError: if the HTTP request failed
        RdfParseError: if the document could not be parsed as RDF
    """
    try:
        r = httpclient.HttpClient().request("GET", url, headers={"Accept": RDF_ACCEPT})
        r.raise_for_status()
    except requests.exceptions.RequestException as exc:
        raise RdfTransportError(f"Could not fetch {url}: {exc}") from exc
    # strip parameters (e.g. ; charset=x) from Content-Type
    content_type = r.headers.get("Content-Type", "")
    fmt = content_type.split(";", 1)[0].strip() or None
    graph = rdflib.Graph()
    try:
        graph.parse(data=r.text, publicID=url, format=fmt)
    except Exception as exc:
        raise RdfParseError(f"Could not parse RDF from {url}: {exc}") from exc
    return graph


def issuers_for_webid(webid: str) -> list[str]:
    """Return the OIDC issuers listed for this WebID in its profile."""
    graph = fetch_graph(webid)
    predicate = rdflib.URIRef("http://www.w3.org/ns/solid/terms#oidcIssuer")
    return [str(value) for value in graph.objects(rdflib.URIRef(webid), predicate)]


def lookup_provider_from_profile(profile_url: str) -> str | None:
    """Find the OIDC issuer (provider) of a WebID profile.

    Parameters:
        profile_url: The profile of the user, e.g. https://alice.coolpod.example/profile/card#me

    Returns:
        the provider URL, or `None` if it can't be determined
    """

    # Try OPTIONS + Link header first, but fall back to GET if it fails or is missing
    try:
        r = httpclient.HttpClient().request("OPTIONS", profile_url)
        r.raise_for_status()
    except requests.exceptions.RequestException as exc:
        logger.debug("OPTIONS probe failed for %s, falling back to card GET: %s", profile_url, exc)
    else:
        links = r.headers.get("Link")
        if links:
            parsed_links = requests.utils.parse_header_links(links)
            for l in parsed_links:
                if l.get("rel") == "http://openid.net/specs/connect/1.0/issuer":
                    return l["url"]

    # Canonical path: fetch the card and look for its issuer triple.
    try:
        issuers = issuers_for_webid(profile_url)
    except RdfFetchError as exc:
        logger.debug("Could not fetch profile card %s: %s", profile_url, exc)
        return None

    return issuers[0] if issuers else None


def is_webid(url: str) -> bool:
    """See if a URL is a WebID (advertises an OIDC issuer) rather than a provider."""
    return lookup_provider_from_profile(url) is not None


def _fetch_https_json(url):
    def require_https(target):
        if urllib.parse.urlsplit(target).scheme != "https":
            raise ValueError("OIDC discovery and signing key URLs must use HTTPS")

    def check_redirect(response, **kwargs):
        if response.is_redirect:
            require_https(urllib.parse.urljoin(response.url, response.headers["Location"]))

    require_https(url)
    response = httpclient.HttpClient().request("GET", url, hooks={"response": check_redirect})
    response.raise_for_status()
    return response.json()


def get_openid_configuration(op_url):
    """

    :param op_url:
    :return:
    """

    # https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfigurationRequest
    # An issuer could contain a path component, the openid configuration location is appended to it.
    path = ".well-known/openid-configuration"
    if op_url.endswith("/"):
        url = op_url + path
    else:
        url = op_url + "/" + path

    configuration = _fetch_https_json(url)
    if configuration.get("issuer") != op_url:
        raise ValueError("Discovery issuer mismatch")
    return configuration


def load_op_jwks(op_config):
    """
    Download an OP's JSON Web Key Set (jwks) based on a well-known configuration
    :param op_config: a config from `get_openid_configuration`
    :return:
    """
    if "jwks_uri" not in op_config:
        raise ValueError("Cannot find 'jwks_uri'")
    return _fetch_https_json(op_config["jwks_uri"])


def generate_keys():
    """Generate pub/private keys for the Relying Party

    Returns a string containing the json export of the private key
    """
    key = jwcrypto.jwk.JWK.generate(kty="EC", crv="P-256")
    return key.export_private()


def load_key(keydata):
    return jwcrypto.jwk.JWK.from_json(keydata)


def op_can_do_dynamic_registration(op_config):
    return "registration_endpoint" in op_config


def validate_provider_configuration(op_config):
    """Raise ProviderConfigurationError if discovery metadata lacks the webid scope."""
    scopes_supported = op_config.get("scopes_supported")
    if not isinstance(scopes_supported, list) or "webid" not in scopes_supported:
        issuer = op_config.get("issuer", "the provider")
        raise ProviderConfigurationError(
            f"{issuer} is not a conforming Solid-OIDC provider: discovery metadata must advertise the 'webid' scope"
        )


def validate_id_token_claims(claims, expected_issuer, client_id, max_age=None, nonce=None):
    """
    Validate ID token claims according to OpenID Connect Core 1.0 specification.

    Args:
        claims: JWT claims dictionary
        expected_issuer: Expected issuer (OP) URL
        client_id: Our client ID
        max_age: Maximum age of token in seconds (optional)
        nonce: Expected nonce value (optional)

    Raises:
        IDTokenValidationError: If any validation fails
    """
    # Validate issuer
    if claims.get("iss") != expected_issuer:
        raise IDTokenValidationError(
            "INVALID_ISSUER", f"Invalid issuer: expected {expected_issuer}, got {claims.get('iss')}"
        )

    # 2026-09-07: OIDC Core 1.0 errata set 2, section 2, requires sub:
    # https://openid.net/specs/openid-connect-core-1_0-errata2.html#IDToken
    # Solid-OIDC sections 9.1/9.1.1 require webid in addition to sub -
    # living draft at this revision claims so:
    # https://github.com/solid/solid-oidc/blob/579ffbcccac05316ce1a75caae2d75ce323c49a9/index.bs#L335-L383
    # Require both claims but only use webid as the persisted user identity.
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub:
        raise IDTokenValidationError("INVALID_SUB", "Missing or invalid 'sub' claim")

    webid = claims.get("webid")
    if not isinstance(webid, str) or not webid:
        raise IDTokenValidationError("INVALID_WEBID", "Missing or invalid 'webid' claim")
    parsed_webid = urllib.parse.urlsplit(webid)
    if parsed_webid.scheme not in {"http", "https"} or not parsed_webid.netloc:
        raise IDTokenValidationError("INVALID_WEBID", "The 'webid' claim must be an HTTP(S) URL")

    # Validate audience
    aud = claims.get("aud")
    if not aud:
        raise IDTokenValidationError("MISSING_AUD", "Missing 'aud' claim")

    # aud can be a string or list of strings
    if isinstance(aud, str):
        if aud != client_id:
            raise IDTokenValidationError("INVALID_AUD_STRING", f"Invalid audience: expected {client_id}, got {aud}")
    elif isinstance(aud, list):
        if client_id not in aud:
            raise IDTokenValidationError("INVALID_AUD_LIST", f"Client ID {client_id} not in audience list {aud}")
    else:
        raise IDTokenValidationError("INVALID_AUD_TYPE", f"Invalid 'aud' claim type: {type(aud)}")

    # Validate expiration time
    exp = claims.get("exp")
    if not exp:
        raise IDTokenValidationError("MISSING_EXP", "Missing 'exp' claim")

    current_time = int(time.time())
    if exp < current_time:
        raise IDTokenValidationError("TOKEN_EXPIRED", f"Token has expired: exp={exp}, current_time={current_time}")

    # Validate issued at time
    iat = claims.get("iat")
    if not iat:
        raise IDTokenValidationError("MISSING_IAT", "Missing 'iat' claim")

    # iat should not be in the future (with small tolerance for clock skew)
    clock_skew = 300  # 5 minutes tolerance
    if iat > current_time + clock_skew:
        raise IDTokenValidationError(
            "IAT_IN_FUTURE", f"Token issued in the future: iat={iat}, current_time={current_time}"
        )

    # Validate max_age if specified
    if max_age is not None:
        auth_time = claims.get("auth_time")
        if not auth_time:
            raise IDTokenValidationError("MISSING_AUTH_TIME", "max_age specified but 'auth_time' claim missing")

        if auth_time + max_age < current_time:
            raise IDTokenValidationError("TOKEN_TOO_OLD", f"Token too old: auth_time={auth_time}, max_age={max_age}")

    # Validate nonce if specified
    if nonce is not None:
        token_nonce = claims.get("nonce")
        if not token_nonce:
            raise IDTokenValidationError("MISSING_NONCE", "nonce expected but missing from token")
        if token_nonce != nonce:
            raise IDTokenValidationError("INVALID_NONCE", f"Invalid nonce: expected {nonce}, got {token_nonce}")


def select_jwk_by_kid(jwks, kid):
    """
    Select the correct JWK from a JWKS based on the key ID (kid).

    Args:
        jwks: JSON Web Key Set containing multiple keys
        kid: Key ID to match

    Returns:
        JWK object for the matching key

    Raises:
        ValueError: If no key with the specified kid is found
    """
    if "keys" not in jwks:
        raise ValueError("Invalid JWKS format: missing 'keys' field")

    for key_data in jwks["keys"]:
        if key_data.get("kid") == kid:
            return jwcrypto.jwk.JWK.from_json(json.dumps(key_data))

    # If no kid is specified in the JWT header, try the first key (fallback)
    if kid is None and jwks["keys"]:
        return jwcrypto.jwk.JWK.from_json(json.dumps(jwks["keys"][0]))

    raise ValueError(f"No key found with kid: {kid}")


def get_jwt_kid(token):
    """
    Extract the key ID (kid) from a JWT header without validating the signature.

    Args:
        token: JWT token string

    Returns:
        Key ID from the JWT header, or None if not present
    """
    try:
        signed_token = jwcrypto.jws.JWS()
        signed_token.deserialize(token)
        return signed_token.jose_header.get("kid")
    except jwcrypto.jws.InvalidJWSObject as e:
        logger.debug("Error extracting kid from JWT", exc_info=e)
        return None


def dynamic_registration(registration_request, op_config):
    """Register an app with a provider"""
    if "registration_endpoint" not in op_config:
        raise ValueError("Cannot find 'registration_endpoint'")

    # pyoidc makes this request itself, and the only way to give it our User-Agent is a
    # requests Session. Both the client and the register() call must stay inside the
    # `with`: leaving the block closes the session.
    with requests.Session() as session:
        session.headers["User-Agent"] = httpclient.get_user_agent()
        client = OicClient(
            client_authn_method=CLIENT_AUTHN_METHOD,
            settings=OicClientSettings(requests_session=session),
        )
        httpclient.acquire(op_config["registration_endpoint"])
        registration_response = client.register(op_config["registration_endpoint"], **registration_request)
    logger.debug("Registration response: %s", registration_response)
    return registration_response.to_dict()


def make_verifier_challenge():
    code_verifier = secrets.token_urlsafe(32)

    code_challenge = hashlib.sha256(code_verifier.encode("utf-8")).digest()
    code_challenge = base64.urlsafe_b64encode(code_challenge).decode("utf-8")
    code_challenge = code_challenge.replace("=", "")

    return code_verifier, code_challenge


def generate_authorization_request(configuration, redirect_url, client_id, state, code_challenge):
    auth_url = configuration["authorization_endpoint"]

    query = urllib.parse.urlencode(
        {
            "response_type": "code",
            "redirect_uri": redirect_url,
            "code_challenge": code_challenge,
            "state": state,
            "code_challenge_method": "S256",
            "client_id": client_id,
            # offline_access: also asks for refresh token
            "scope": "openid webid offline_access",
            "prompt": "consent",
        }
    )

    url = auth_url + "?" + query
    return url


def validate_auth_callback(keypair, code_verifier, auth_code, provider_info, client_id, redirect_uri, auth=None):
    print(f"{keypair=}")
    print(f"{code_verifier=}")
    print(f"{auth_code=}")
    print(f"{provider_info=}")
    print(f"{client_id=}")
    print(f"{redirect_uri=}")
    print(f"{auth=}")
    print(f"{provider_info['token_endpoint']=}")
    print(f"{httpclient.make_dpop_proof(keypair, provider_info['token_endpoint'], 'POST')=}")

    # Exchange auth code for access token
    resp = httpclient.HttpClient(keypair).request(
        "POST",
        provider_info["token_endpoint"],
        data={
            "grant_type": "authorization_code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code": auth_code,
            "code_verifier": code_verifier,
        },
        # This is `client_secret_basic` Client authentication method:https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication
        # and is one of the options reported by the RS in token_endpoint_auth_methods_supported
        auth=auth,
        allow_redirects=False,
    )
    try:
        resp.raise_for_status()
        result = resp.json()
        return True, result
    except requests.exceptions.HTTPError:
        try:
            data = resp.json()
        except ValueError:
            data = resp.text
        return False, data


def refresh_auth_token(keypair, provider_info, client_id, token_response, auth=None):
    refresh_token = token_response.data["refresh_token"]
    data = {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": client_id,
    }
    resp = httpclient.HttpClient(keypair).request(
        "POST",
        provider_info["token_endpoint"],
        data=data,
        auth=auth,
        allow_redirects=False,
    )
    print(f"url: {provider_info['token_endpoint']}")
    print(f"headers: {httpclient.make_dpop_proof(keypair, provider_info['token_endpoint'], 'POST')}")
    print(f"data: {data}")
    print(f"auth: {auth}")
    print(f"allow_redirects: {False}")
    print(f"timeout: {10}")
    if resp.status_code == 429:
        raise TokenRefreshRateLimited(httpclient.retry_after_seconds(resp))
    try:
        resp.raise_for_status()
        result = resp.json()
        return True, result
    except requests.exceptions.HTTPError:
        logger.debug(f"Error refreshing token: HTTP {resp.status_code}")
        logger.debug(f"Response headers: {dict(resp.headers)}")
        logger.debug(f"Response body: {resp.text}")
        try:
            data = resp.json()
        except ValueError:
            data = resp.text
        return False, data
