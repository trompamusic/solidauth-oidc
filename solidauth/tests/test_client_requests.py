import json
from types import SimpleNamespace
from unittest.mock import Mock

import jwcrypto.jwt
import pytest
import requests

from solidauth import client, httpclient, solid


def response(status, data=None, retry_after=None):
    r = requests.Response()
    r.status_code = status
    r._content = json.dumps(data or {}).encode()
    r._content_consumed = True
    if retry_after is not None:
        r.headers["Retry-After"] = retry_after
    return r


def claims(proof, key):
    return json.loads(jwcrypto.jwt.JWT(jwt=proof, key=key).claims)


def test_dpop_proof_is_signed_for_method_and_url():
    key = jwcrypto.jwk.JWK.generate(kty="EC", crv="P-256")
    proof = httpclient.make_dpop_proof(key, "https://pod.org/file", "GET")
    decoded = claims(proof, key)
    assert decoded["htm"] == "GET"
    assert decoded["htu"] == "https://pod.org/file"


def test_authenticated_headers_are_fresh_per_attempt(clock, monkeypatch):
    key = solid.load_key(solid.generate_keys())
    backend = SimpleNamespace(get_relying_party_keys=key.export_private)
    sc = client.SolidClient(backend, "document-id")
    monkeypatch.setattr(sc, "get_valid_access_token", lambda provider, profile: "access-token")

    success = response(200)
    send = Mock(side_effect=[response(429, retry_after="2"), success])
    monkeypatch.setattr(httpclient.requests, "request", send)
    assert sc.get("issuer", "profile", "https://pod.org/file", headers={"Accept": "text/turtle"}) is success
    headers = [call.kwargs["headers"] for call in send.call_args_list]
    proofs = [claims(h["DPoP"], key) for h in headers]
    assert proofs[0]["jti"] != proofs[1]["jti"]
    assert clock.waits == [2]
    assert all(h["Authorization"] == "DPoP access-token" for h in headers)
    assert all(h["Accept"] == "text/turtle" for h in headers)


def test_token_exchange_sends_signed_request(monkeypatch):
    key = solid.load_key(solid.generate_keys())
    info = {"token_endpoint": "https://issuer.org/token"}
    send = Mock(return_value=response(200, {"access_token": "fresh"}))
    monkeypatch.setattr(httpclient.requests, "request", send)
    solid.validate_auth_callback(key, "verifier", "code", info, "id", "redirect")
    proof = claims(send.call_args.kwargs["headers"]["DPoP"], key)
    assert proof["htm"] == "POST"
    assert proof["htu"] == "https://issuer.org/token"


def test_token_refresh_sends_signed_request(monkeypatch):
    key = solid.load_key(solid.generate_keys())
    info = {"token_endpoint": "https://issuer.org/token"}
    token = SimpleNamespace(data={"refresh_token": "refresh"})
    send = Mock(return_value=response(200, {"access_token": "fresh"}))
    monkeypatch.setattr(httpclient.requests, "request", send)
    solid.refresh_auth_token(key, info, "id", token)
    proof = claims(send.call_args.kwargs["headers"]["DPoP"], key)
    assert proof["htm"] == "POST"
    assert proof["htu"] == "https://issuer.org/token"


@pytest.mark.parametrize("header,delay", [("2", 2), (None, None)])
def test_final_refresh_429_is_distinct_temporary_failure(monkeypatch, header, delay):
    monkeypatch.setattr(httpclient.HttpClient, "request", lambda *a, **kw: response(429, retry_after=header))
    key = solid.load_key(solid.generate_keys())
    with pytest.raises(client.TokenRefreshRateLimited) as exc:
        solid.refresh_auth_token(
            key,
            {"token_endpoint": "https://issuer.org/token"},
            "id",
            SimpleNamespace(data={"refresh_token": "refresh"}),
        )
    assert exc.value.retry_after == delay
    assert not isinstance(exc.value, client.TokenRefreshFailed)
