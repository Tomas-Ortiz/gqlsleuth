"""Central synchronous HTTPX adapter with conservative transport limits."""

import re
import socket
import ssl
from dataclasses import dataclass, field
from time import perf_counter
from types import TracebackType
from typing import Self
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator, model_validator

from gqlsleuth import __version__
from gqlsleuth.domain.exceptions import (
    HttpProxyError,
    HttpRedirectError,
    HttpTimeoutError,
    HttpTransportError,
    InvalidUrlError,
    ResponseTooLargeError,
)
from gqlsleuth.infrastructure.redirect_consent import HttpOrigin, RedirectConsent, RedirectNotice

DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_DISCOVERY_TIMEOUT_SECONDS = 8.0
DEFAULT_MAX_REDIRECTS = 5
DEFAULT_MAX_RESPONSE_BODY_BYTES = 5 * 1024 * 1024
DEFAULT_USER_AGENT = f"GQLSleuth/{__version__}"
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_TRANSPORT_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "te",
        "trailer",
        "upgrade",
    }
)


def validate_target_url_compatibility(value: str) -> None:
    """Check HTTPX URL support locally without normalizing the retained target."""
    try:
        httpx.URL(value)
    except httpx.InvalidURL:
        raise InvalidUrlError("Target URL is not supported by the HTTP transport.") from None


def validate_target_header(name: str, value: str) -> tuple[str, str]:
    """Validate without including potentially secret input in errors."""
    if not _HEADER_NAME.fullmatch(name):
        raise ValueError("Invalid HTTP header name.")
    if name.lower() in _TRANSPORT_HEADERS:
        raise ValueError("Transport-controlled headers cannot be supplied with --header.")
    if any((ord(char) < 32 and char != "\t") or ord(char) >= 127 for char in value):
        raise ValueError("Header values must be ASCII text without control characters.")
    return name, value.strip(" \t")


def _validate_proxy(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        parsed = urlsplit(value)
        url = httpx.URL(value)
        valid = (
            not any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value)
            and "\\" not in value
            and parsed.scheme in {"http", "https"}
            and bool(parsed.hostname)
            and bool(url.host)
            and (parsed.port is None or parsed.port > 0)
            and parsed.path in {"", "/"}
            and not parsed.query
            and not parsed.fragment
        )
    except (ValueError, httpx.InvalidURL):
        valid = False
    if not valid:
        raise ValueError("Proxy must be a valid HTTP(S) proxy URL with a host and optional port.")
    return value


class HttpClientSettings(BaseModel):
    """Conservative settings for the reusable synchronous HTTP client."""

    model_config = ConfigDict(
        extra="forbid", frozen=True, hide_input_in_errors=True, arbitrary_types_allowed=True
    )

    timeout_seconds: float = Field(default=DEFAULT_TIMEOUT_SECONDS, gt=0, allow_inf_nan=False)
    discovery_timeout_seconds: float = Field(
        default=DEFAULT_DISCOVERY_TIMEOUT_SECONDS, gt=0, allow_inf_nan=False
    )
    custom_headers: tuple[tuple[str, str], ...] = Field(default=(), repr=False)
    verify_tls: bool = True
    follow_redirects: bool = True
    max_redirects: int = Field(default=DEFAULT_MAX_REDIRECTS, ge=0)
    max_response_body_bytes: int = Field(
        default=DEFAULT_MAX_RESPONSE_BODY_BYTES,
        gt=0,
    )
    proxy: str | None = Field(default=None, repr=False)
    redirect_consent: RedirectConsent | None = Field(default=None, repr=False, exclude=True)

    @field_validator("custom_headers")
    @classmethod
    def validate_headers(cls, values: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
        return tuple(validate_target_header(name, value) for name, value in values)

    @field_validator("proxy")
    @classmethod
    def validate_proxy(cls, value: str | None) -> str | None:
        return _validate_proxy(value)


@dataclass(repr=False)
class _RedirectHeaderScope:
    """Per-send state, isolated from concurrent discovery requests and other origins."""

    origin: HttpOrigin
    previous: HttpOrigin
    headers: tuple[tuple[str, str], ...]
    consent: RedirectConsent


def _restrict_redirect_headers(request: httpx.Request) -> None:
    scope = request.extensions.get("gqlsleuth_header_scope")
    if not isinstance(scope, _RedirectHeaderScope):
        return
    scope.consent.check_cancelled()
    origin = HttpOrigin.from_url(request.url)
    if origin.scheme not in {"http", "https"}:
        raise HttpTransportError("HTTP transport request failed: unsupported redirect scheme.")
    if origin != scope.origin:
        scope.consent.authorize(
            RedirectNotice(
                source=scope.previous,
                destination=origin,
                has_configured_headers=bool(scope.headers),
                has_cookies="cookie" in request.headers
                or any(name.lower() == "cookie" for name, _ in scope.headers),
            )
        )
    # HTTPX strips Authorization across origins and explicit Cookie on any redirect.
    # Restore only this send's caller headers, after consent; leave body framing and
    # domain/path/Secure selection of learned cookies entirely to HTTPX.
    for name in dict.fromkeys(name.lower() for name, _ in scope.headers):
        values = tuple((key, value) for key, value in scope.headers if key.lower() == name)
        if tuple(request.headers.get_list(name)) != tuple(value for _, value in values):
            request.headers.pop(name, None)
            request.headers = httpx.Headers([*request.headers.multi_items(), *values])
    scope.previous = origin


@dataclass(frozen=True)
class SingleFileMultipart:
    """Runtime-only one-file body. HTTPX owns multipart framing and boundary selection."""

    fields: dict[str, str]
    filename: str
    content_type: str
    content: bytes = field(repr=False)


class HttpRequest(BaseModel):
    """GQLSleuth-owned input for a single HTTP request."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    method: str
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    json_body: JsonValue | None = None
    multipart: SingleFileMultipart | None = Field(default=None, repr=False, exclude=True)
    timeout_seconds: float | None = Field(default=None, gt=0, allow_inf_nan=False)

    @model_validator(mode="after")
    def one_body(self) -> Self:
        if self.multipart is not None and (self.json_body is not None or self.method != "POST"):
            raise ValueError("Multipart requires POST and no JSON body.")
        return self


class HttpResponse(BaseModel):
    """Useful transport information preserved from an HTTP response."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_url: str
    final_url: str
    status_code: int
    headers: dict[str, str]
    body: bytes
    duration_seconds: float = Field(ge=0)
    redirect_count: int = Field(ge=0)


def _transport_diagnostic(error: httpx.RequestError) -> str:
    """Use typed causes and fixed labels. Exception messages can contain credentials."""
    cause: BaseException | None = error
    visited: set[int] = set()
    while cause is not None and id(cause) not in visited:
        visited.add(id(cause))
        if isinstance(cause, ssl.SSLCertVerificationError):
            verification_code = getattr(cause, "verify_code", None)
            if verification_code in {62, 64}:
                return "TLS certificate hostname or IP address mismatch."
            if isinstance(verification_code, int):
                return (
                    f"TLS certificate verification failed (verification code {verification_code})."
                )
            return "TLS certificate verification failed."
        if isinstance(cause, ssl.SSLError):
            return "TLS handshake or protocol failure."
        if isinstance(cause, socket.gaierror):
            return "DNS resolution failed."
        if isinstance(cause, ConnectionRefusedError):
            return "Connection refused."
        if isinstance(cause, ConnectionResetError):
            return "Connection reset."
        cause = cause.__cause__ or cause.__context__
    if isinstance(error, httpx.ProxyError):
        if str(error).lstrip().startswith("407 "):
            return "Proxy reported that authentication is required (407)."
        return "HTTP proxy connection failed."
    if isinstance(error, httpx.ConnectTimeout):
        return "HTTP connection timed out."
    if isinstance(error, httpx.ReadTimeout):
        return "HTTP response read timed out."
    if isinstance(error, httpx.WriteTimeout):
        return "HTTP request write timed out."
    if isinstance(error, httpx.PoolTimeout):
        return "HTTP connection pool timed out."
    if isinstance(error, httpx.TimeoutException):
        return "HTTP request timed out."
    if isinstance(error, httpx.RemoteProtocolError):
        return "Remote HTTP protocol error or unexpected connection closure."
    return f"HTTP transport request failed ({type(error).__name__})."


class HttpClient:
    """Reusable synchronous target HTTP client shared by application workflows."""

    def __init__(
        self,
        settings: HttpClientSettings | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.settings = settings or HttpClientSettings()
        self._redirect_consent = self.settings.redirect_consent or RedirectConsent()
        self._client = httpx.Client(
            timeout=self.settings.timeout_seconds,
            verify=self.settings.verify_tls,
            follow_redirects=self.settings.follow_redirects,
            max_redirects=self.settings.max_redirects,
            proxy=self.settings.proxy,
            trust_env=False,
            headers={"User-Agent": DEFAULT_USER_AGENT},
            transport=transport,
            event_hooks={
                "request": [_restrict_redirect_headers],
                "response": [self._read_redirect_body],
            },
        )

    def send(self, request: HttpRequest) -> HttpResponse:
        """Send one request and stream its body up to the configured size limit."""
        started_at = perf_counter()
        timeout = request.timeout_seconds or self.settings.timeout_seconds
        headers = self._request_headers(request)
        try:
            url = httpx.URL(request.url)
            origin = HttpOrigin.from_url(url)
            scope = _RedirectHeaderScope(
                origin,
                origin,
                tuple(
                    (name, value)
                    for name, value in headers
                    if name.lower() not in _TRANSPORT_HEADERS
                ),
                self._redirect_consent,
            )
            with self._client.stream(
                request.method,
                request.url,
                headers=headers,
                json=request.json_body,
                data=request.multipart.fields if request.multipart else None,
                files={
                    "0": (
                        request.multipart.filename,
                        request.multipart.content,
                        request.multipart.content_type,
                    )
                }
                if request.multipart
                else None,
                timeout=timeout,
                extensions={"gqlsleuth_header_scope": scope},
            ) as response:
                body = self._read_limited_body(response)
                return HttpResponse(
                    request_url=request.url,
                    final_url=str(response.url),
                    status_code=response.status_code,
                    headers=dict(response.headers),
                    body=body,
                    duration_seconds=perf_counter() - started_at,
                    redirect_count=len(response.history),
                )
        except ResponseTooLargeError:
            raise
        except httpx.InvalidURL:
            raise HttpTransportError("HTTP transport request failed: invalid URL.") from None
        except httpx.TimeoutException as error:
            raise HttpTimeoutError(_transport_diagnostic(error)) from error
        except httpx.ProxyError as error:
            raise HttpProxyError(_transport_diagnostic(error)) from error
        except httpx.TooManyRedirects as error:
            raise HttpRedirectError("HTTP request exceeded the redirect limit.") from error
        except httpx.RequestError as error:
            raise HttpTransportError(_transport_diagnostic(error)) from error

    def close(self) -> None:
        """Close the underlying connection pool."""
        self._client.close()

    def _request_headers(self, request: HttpRequest) -> list[tuple[str, str]]:
        """Keep repeated custom fields; scanner fields and body framing take precedence."""
        owned = {name.lower() for name in request.headers}
        if request.json_body is not None or request.multipart is not None:
            owned.add("content-type")
        headers = [
            (name, value)
            for name, value in self.settings.custom_headers
            if name.lower() not in owned
        ]
        headers.extend(
            (name, value)
            for name, value in request.headers.items()
            if (request.json_body is None and request.multipart is None)
            or name.lower() != "content-type"
        )
        # HTTPX supplies JSON/multipart Content-Type and computes Content-Length itself.
        return headers

    def __enter__(self) -> Self:
        self._client.__enter__()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self._client.__exit__(exc_type, exc_value, traceback)

    def _read_redirect_body(self, response: httpx.Response) -> None:
        """Bound intermediate bodies before HTTPX reads them to follow a redirect."""
        if self.settings.follow_redirects and response.has_redirect_location:
            # HTTPX calls read() after response hooks, before the next request hook.
            # Its public content property is read-only: retain the bounded decoded
            # bytes in the same cache used by Response.read(), so that read cannot
            # consume the stream again. HTTPX closes responses on hook exceptions.
            response._content = self._read_limited_body(response)

    def _read_limited_body(self, response: httpx.Response) -> bytes:
        body = bytearray()
        for chunk in response.iter_bytes():
            if len(body) + len(chunk) > self.settings.max_response_body_bytes:
                raise ResponseTooLargeError(
                    "HTTP response body exceeded the configured "
                    f"{self.settings.max_response_body_bytes}-byte limit."
                )
            body.extend(chunk)
        return bytes(body)
