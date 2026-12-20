"""Client for SISA's public alert webhook (``POST /alert``)."""

from __future__ import annotations

import hashlib
import hmac
import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import List, Literal, Optional

__version__ = "0.1.0"

AlertLevel = Literal["low", "medium", "high", "critical"]

_DEFAULT_BASE_URL = "https://api.sisa.jp"
_DEFAULT_TIMEOUT = 10.0
_ALERT_PATH = "/alert"
_VALID_LEVELS = ("low", "medium", "high", "critical")
_TITLE_MAX = 255
_DESCRIPTION_MAX = 1000
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


class SisaAlertError(Exception):
    """A request that did not end in an accepted alert.

    The server answered with a non-2xx status, the network failed, or the
    request timed out.

    Attributes:
        status: HTTP status, or ``None`` when no response was received.
        code: SISA's ``error.code`` (``UNAUTHORIZED``,
            ``WEBHOOK_SIGNATURE_MISSING``, ``ORGANIZATION_CANCELED``,
            ``VALIDATION_ERROR``, ...) when the body carried one.
        request_id: SISA's ``request_id``, for support.
        retryable: ``True`` for network failures, timeouts, 429 and 5xx.
            ``False`` otherwise: resending the same request cannot succeed
            (401/422) or must stop for good (410: organization canceled).
        body: The parsed response body, if it was JSON.
    """

    def __init__(
        self,
        message: str,
        *,
        status: Optional[int] = None,
        code: Optional[str] = None,
        request_id: Optional[str] = None,
        retryable: bool = False,
        body: object = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.request_id = request_id
        self.retryable = retryable
        self.body = body


@dataclass(frozen=True)
class AuthStatus:
    api_key: str
    hmac_signature: str


@dataclass(frozen=True)
class AlertWarning:
    code: str
    message: str


@dataclass(frozen=True)
class SendAlertResult:
    """The server's answer to an accepted request.

    ``status`` is ``"created"`` or ``"skipped_cooldown"``. The latter is not
    an error, but the alert was NOT recorded and nobody was notified: if the
    condition still holds, send the current state again after
    ``retry_after_seconds``.
    """

    alert_event_id: Optional[str]
    status: str
    auth_status: AuthStatus
    warnings: List[AlertWarning] = field(default_factory=list)
    #: The Situation Unit's cooldown in seconds (0 = none). None if the server did not say.
    cooldown_seconds: Optional[int] = None
    #: Only for ``skipped_cooldown``: seconds until the next alert is accepted.
    retry_after_seconds: Optional[int] = None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect with the key and a signed body."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


def _require_text(name: str, value: object, maximum: int) -> None:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} is required (a non-empty string)")
    if len(value) > maximum:
        raise ValueError(f"{name} must be at most {maximum} characters (got {len(value)})")


def _int_or_none(value: object) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


class SisaAlertClient:
    """Client for SISA's public alert webhook.

    ``api_key`` must be a Situation Unit's Webhook API Key (not an
    organization API key). Uses only the standard library.

    When ``sign`` is true (default) every request carries
    ``X-Sisa-Signature-256``, an HMAC-SHA256 over the exact bytes sent.
    Situation Units verify it by default.

    The client never retries by itself; see :attr:`SisaAlertError.retryable`
    and :attr:`SendAlertResult.retry_after_seconds`.
    """

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = _DEFAULT_BASE_URL,
        sign: bool = True,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> None:
        if not isinstance(api_key, str) or not api_key:
            raise ValueError("api_key is required")
        parts = urllib.parse.urlsplit(base_url)
        # The key travels in the Authorization header: never send it over
        # plain HTTP (loopback is allowed for local test servers).
        if parts.scheme != "https" and not (
            parts.scheme == "http" and parts.hostname in _LOOPBACK_HOSTS
        ):
            raise ValueError("base_url must use https")
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
            raise ValueError("timeout must be a positive number of seconds")
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._sign = sign
        self._timeout = float(timeout)
        self._opener = urllib.request.build_opener(_NoRedirect)

    def __repr__(self) -> str:  # the key must not show up in logs
        return f"SisaAlertClient(base_url={self._base_url!r}, sign={self._sign!r})"

    def send_alert(
        self,
        *,
        situation_unit_id: str,
        level: AlertLevel,
        title: str,
        description: str,
    ) -> SendAlertResult:
        """Send one alert.

        Raises:
            ValueError: invalid input (checked before any network call).
            SisaAlertError: non-2xx response, network failure or timeout.
        """
        if not isinstance(situation_unit_id, str) or not situation_unit_id:
            raise ValueError("situation_unit_id is required")
        if level not in _VALID_LEVELS:
            raise ValueError(f"level must be one of {list(_VALID_LEVELS)}")
        _require_text("title", title, _TITLE_MAX)
        _require_text("description", description, _DESCRIPTION_MAX)

        # Build the JSON body exactly once -- the same bytes are both signed
        # and sent, so nothing can re-serialize the payload between signing
        # and transmission.
        raw_body = json.dumps(
            {
                "situation_unit_id": situation_unit_id,
                "level": level,
                "title": title,
                "description": description,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._api_key}",
            "User-Agent": f"sisa-alert-sdk-python/{__version__}",
        }
        if self._sign:
            signature = hmac.new(
                self._api_key.encode("utf-8"), raw_body, hashlib.sha256
            ).hexdigest()
            headers["X-Sisa-Signature-256"] = f"sha256={signature}"

        request = urllib.request.Request(
            f"{self._base_url}{_ALERT_PATH}",
            data=raw_body,
            headers=headers,
            method="POST",
        )

        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                status = response.status
                body_bytes = response.read()
        except urllib.error.HTTPError as exc:
            status = exc.code
            try:
                body_bytes = exc.read()
            except OSError:
                body_bytes = b""
        except (socket.timeout, TimeoutError) as exc:
            raise SisaAlertError(
                f"SISA alert request timed out after {self._timeout:g} s", retryable=True
            ) from exc
        except (urllib.error.URLError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            if isinstance(reason, (socket.timeout, TimeoutError)):
                raise SisaAlertError(
                    f"SISA alert request timed out after {self._timeout:g} s", retryable=True
                ) from exc
            raise SisaAlertError(
                f"SISA alert request failed (network error): {reason}", retryable=True
            ) from exc

        try:
            parsed: object = json.loads(body_bytes.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            parsed = None  # e.g. a 429 or 502 from the front proxy is not JSON

        if not 200 <= status < 300:
            error = parsed.get("error") if isinstance(parsed, dict) else None
            code = error.get("code") if isinstance(error, dict) else None
            code = code if isinstance(code, str) else None
            request_id = parsed.get("request_id") if isinstance(parsed, dict) else None
            raise SisaAlertError(
                f"SISA alert request failed with status {status}" + (f" ({code})" if code else ""),
                status=status,
                code=code,
                request_id=request_id if isinstance(request_id, str) else None,
                retryable=status == 429 or status >= 500,
                body=parsed,
            )

        if not isinstance(parsed, dict) or parsed.get("status") not in (
            "created",
            "skipped_cooldown",
        ):
            raise SisaAlertError(
                f"SISA alert response was not understood (status {status})",
                status=status,
                body=parsed,
            )

        auth_status = parsed.get("auth_status")
        if not isinstance(auth_status, dict):
            auth_status = {}
        warnings = parsed.get("warnings")
        return SendAlertResult(
            alert_event_id=parsed.get("alert_event_id"),
            status=parsed["status"],
            auth_status=AuthStatus(
                api_key=str(auth_status.get("api_key", "verified")),
                hmac_signature=str(
                    auth_status.get("hmac_signature", "verified" if self._sign else "skipped")
                ),
            ),
            warnings=[
                AlertWarning(code=str(w.get("code", "")), message=str(w.get("message", "")))
                for w in (warnings if isinstance(warnings, list) else [])
                if isinstance(w, dict)
            ],
            cooldown_seconds=_int_or_none(parsed.get("cooldown_seconds")),
            retry_after_seconds=_int_or_none(parsed.get("retry_after_seconds")),
        )
