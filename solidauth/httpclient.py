import datetime
import logging
import math
import re
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from importlib.metadata import PackageNotFoundError, version
from urllib.parse import urlsplit

import requests
from jwcrypto.jwk import JWK
from jwcrypto.jwt import JWT
from requests.structures import CaseInsensitiveDict

try:
    DEFAULT_USER_AGENT = f"solidauth/{version('solidauth-oidc')}"
except PackageNotFoundError:
    DEFAULT_USER_AGENT = "solidauth/dev"

DEFAULT_TIMEOUT = 10
DEFAULT_MAX_RETRIES = 3
DEFAULT_MAX_RETRY_AFTER = 60

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RateLimit:
    limit: int
    period: float

    def __post_init__(self):
        if type(self.limit) is not int or self.limit <= 0:
            raise ValueError("Rate limit must be a positive integer")
        if not isinstance(self.period, (int, float)) or not math.isfinite(self.period) or self.period <= 0:
            raise ValueError("Rate-limit period must be positive and finite")


@dataclass
class _HostWindow:
    starts: deque[float] = field(default_factory=deque)
    paused_until: float = 0.0


_default_limit: RateLimit | None = None
_rules: dict[str, RateLimit] = {}
_windows: dict[str, _HostWindow] = {}
_lock = threading.Lock()
_monotonic = time.monotonic
_wall_time = time.time
_sleep = time.sleep

_user_agent = DEFAULT_USER_AGENT


def set_user_agent(user_agent: str) -> None:
    """Set the User-Agent used by subsequent solidauth requests."""
    global _user_agent
    _user_agent = user_agent


def get_user_agent() -> str:
    return _user_agent


def set_default_rate_limit(limit: int, period: float) -> None:
    global _default_limit
    rate = RateLimit(limit, period)
    with _lock:
        _default_limit = rate


def set_rate_limit(host_suffix: str, limit: int, period: float) -> None:
    suffix = host_suffix.strip().lower()
    if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*", suffix):
        raise ValueError("Rate-limit suffix must be a hostname, not a URL")
    rate = RateLimit(limit, period)
    with _lock:
        _rules[suffix] = rate


def reset_rate_limits() -> None:
    """Restore defaults and clear buckets, for startup and test isolation."""
    global _default_limit
    with _lock:
        _default_limit = None
        _rules.clear()
        _windows.clear()


def _bucket_for(url: str) -> tuple[str, RateLimit | None]:
    host = urlsplit(url).hostname
    if host is None:
        raise ValueError("Rate-limited requests require a URL with a hostname")
    host = host.lower()
    with _lock:
        matches = [suffix for suffix in _rules if host == suffix or host.endswith("." + suffix)]
        if matches:
            suffix = max(matches, key=len)
            return suffix, _rules[suffix]
        return host, _default_limit


def _acquire(bucket: str, rate: RateLimit | None) -> None:
    while True:
        with _lock:
            if rate is None and bucket not in _windows:
                return
            now = _monotonic()
            window = _windows.setdefault(bucket, _HostWindow())
            wait = max(0.0, window.paused_until - now)
            if rate is not None:
                while window.starts and window.starts[0] <= now - rate.period:
                    window.starts.popleft()
                if len(window.starts) >= rate.limit:
                    wait = max(wait, window.starts[0] + rate.period - now)
            if wait <= 0:
                if rate is not None:
                    window.starts.append(now)
                return
        logger.debug("Rate limit for %s: waiting %.3fs", bucket, wait)
        _sleep(wait)


def acquire(url: str) -> None:
    """Wait for a request slot when sending through another HTTP client."""
    bucket, rate = _bucket_for(url)
    _acquire(bucket, rate)


def _pause(bucket: str, seconds: float) -> None:
    with _lock:
        window = _windows.setdefault(bucket, _HostWindow())
        window.paused_until = max(window.paused_until, _monotonic() + seconds)


def retry_after_seconds(response: requests.Response) -> float | None:
    """Parse Retry-After; return None when the header is missing or invalid."""
    value = response.headers.get("Retry-After")
    if isinstance(value, str):
        value = value.strip()
        if value.isascii() and value.isdigit():
            return float(value)
        try:
            date = parsedate_to_datetime(value)
            if date.tzinfo is not None:
                return max(0.0, date.timestamp() - _wall_time())
        except (TypeError, ValueError, OverflowError):
            pass
    return None


def make_dpop_proof(keypair: JWK, uri: str, method: str) -> str:
    now = datetime.datetime.now(tz=datetime.UTC)
    exp_time = now + datetime.timedelta(minutes=10)
    jwt = JWT(
        header={"typ": "dpop+jwt", "alg": "ES256", "jwk": keypair.export(private_key=False, as_dict=True)},
        claims={
            "jti": secrets.token_urlsafe(32),
            "htm": method,
            "htu": uri,
            "iat": int(now.timestamp()),
            "exp": int(exp_time.timestamp()),
        },
    )
    jwt.make_signed_token(keypair)
    return jwt.serialize()


class HttpClient:
    """Send requests with optional DPoP signing and process-wide rate limits."""

    def __init__(self, keypair: JWK | None = None):
        """Create a new HttpClient.

        Args:
            keypair: If provided, then requests made with this will be signed with a DPoP header.
        """
        self.keypair = keypair

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        retry: bool = True,
        max_retries: int = DEFAULT_MAX_RETRIES,
        max_retry_after: float = DEFAULT_MAX_RETRY_AFTER,
        **kwargs,
    ) -> requests.Response:
        """Wait for a slot, sign with this client's keypair, and retry if a 429 is returned.

        A DPoP signing key is added to headers, you cannot provide your own.
        Bodies must be reusable data (bytes, strings, form mappings or JSON).
        File handles and generators are not buffered or rewound when retrying.
        """
        if type(max_retries) is not int or max_retries < 0:
            raise ValueError("max_retries must be a nonnegative integer")
        if not math.isfinite(max_retry_after) or max_retry_after < 0:
            raise ValueError("max_retry_after must be nonnegative and finite")

        base_headers = CaseInsensitiveDict({"User-Agent": _user_agent})
        base_headers.update(headers or {})
        if "DPoP" in base_headers and self.keypair is not None:
            raise ValueError("Cannot provide a DPoP header")

        method = method.upper()
        bucket, rate = _bucket_for(url)
        kwargs.setdefault("timeout", DEFAULT_TIMEOUT)

        attempt = 0
        while True:
            _acquire(bucket, rate)
            attempt_headers = base_headers.copy()
            if self.keypair is not None:
                attempt_headers["DPoP"] = make_dpop_proof(self.keypair, url, method)
            response = requests.request(method, url, headers=attempt_headers, **kwargs)
            if response.status_code != 429:
                return response

            delay = retry_after_seconds(response)
            if delay is None:
                return response
            _pause(bucket, min(delay, max_retry_after))
            if not retry or delay > max_retry_after or attempt == max_retries:
                return response
            logger.warning("%s %s: 429, retry %s/%s after %.3fs", method, url, attempt + 1, max_retries, delay)
            response.close()
            attempt += 1

    def get(self, url, params=None, **kwargs):
        return self.request("GET", url, params=params, **kwargs)

    def options(self, url, **kwargs):
        return self.request("OPTIONS", url, **kwargs)

    def head(self, url, **kwargs):
        # Match requests.head(), which does not follow redirects by default.
        kwargs.setdefault("allow_redirects", False)
        return self.request("HEAD", url, **kwargs)

    def post(self, url, data=None, json=None, **kwargs):
        return self.request("POST", url, data=data, json=json, **kwargs)

    def put(self, url, data=None, **kwargs):
        return self.request("PUT", url, data=data, **kwargs)

    def patch(self, url, data=None, **kwargs):
        return self.request("PATCH", url, data=data, **kwargs)

    def delete(self, url, **kwargs):
        return self.request("DELETE", url, **kwargs)
