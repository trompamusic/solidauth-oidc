import logging
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from solidauth import solid

PROVIDER = {"token_endpoint": "https://op.example/token", "registration_endpoint": "https://op.example/register"}
AUTH = ("client", "CLIENT-SECRET")


@pytest.fixture
def output(caplog, capfd):
    """Everything written to stdout, stderr and the logs, with debug logging on."""
    caplog.set_level(logging.DEBUG)
    return lambda: "".join(capfd.readouterr()) + caplog.text


@pytest.fixture
def keypair():
    return solid.load_key(solid.generate_keys())


@patch("solidauth.solid.httpclient.HttpClient.request")
def test_auth_callback_does_not_log_credentials(request, keypair, output):
    request.return_value = Mock(status_code=200, json=Mock(return_value={"access_token": "TOKEN-SECRET"}))
    success, _ = solid.validate_auth_callback(
        keypair, "VERIFIER-SECRET", "CODE-SECRET", PROVIDER, "client", "https://app.example/callback", AUTH
    )
    assert success
    assert "SECRET" not in output()


@patch("solidauth.solid.httpclient.HttpClient.request")
def test_token_refresh_does_not_log_credentials(request, keypair, output):
    request.return_value = Mock(status_code=200, json=Mock(return_value={"access_token": "TOKEN-SECRET"}))
    stored = SimpleNamespace(data={"refresh_token": "REFRESH-SECRET"})
    success, _ = solid.refresh_auth_token(keypair, PROVIDER, "client", stored, AUTH)
    assert success
    assert "SECRET" not in output()


@patch("solidauth.solid.OicClient")
def test_dynamic_registration_does_not_log_client_secret(client, output):
    registration = {
        "client_id": "client",
        "client_secret": "CLIENT-SECRET",
        "registration_access_token": "REGISTRATION-SECRET",
    }
    response = Mock(to_dict=Mock(return_value=registration), __str__=lambda _: str(registration))
    client.return_value.register.return_value = response
    assert solid.dynamic_registration({}, PROVIDER) == registration
    logged = output()
    assert "Registered client" in logged
    assert "SECRET" not in logged
