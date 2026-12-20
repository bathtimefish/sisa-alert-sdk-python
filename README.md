# sisa-alert-sdk (Python)

Dependency-free Python (3.9+) client for the alert webhook (`POST /alert`) of
[SISA](https://sisa.jp), an incident-response service for work sites. Use it to send
alerts from sensors, IoT gateways and monitoring systems to a SISA Situation Unit.

- Standard library only (`urllib`, `hmac`, `hashlib`, `json`). Typed (`py.typed`).
- Signs every request (HMAC-SHA256) over the exact bytes it sends.
- API reference: <https://docs.sisa.jp/api/alert> · Design guide: <https://docs.sisa.jp/api/alert-design>

日本語: [README-ja.md](README-ja.md)

## Install

Not on PyPI yet; install from GitHub:

```sh
pip install git+https://github.com/bathtimefish/sisa-alert-sdk-python@v0.1.0
```

## Usage

```python
import os
from sisa_alert_sdk import SisaAlertClient, SisaAlertError

client = SisaAlertClient(os.environ["SISA_WEBHOOK_KEY"])  # the Situation Unit's Webhook API Key

try:
    result = client.send_alert(
        situation_unit_id="su_...",
        level="high",  # "low" | "medium" | "high" | "critical"
        title="Water level above the warning line (2.31 m)",
        description="Warning line: 2.00 m. Gauge #3. Please check the pump on site.",
    )
    if result.status == "skipped_cooldown":
        # Not an error, but the alert was NOT recorded and nobody was notified.
        # If the condition still holds after result.retry_after_seconds, send the current state again.
        ...
except SisaAlertError as error:
    if error.retryable:
        ...  # network failure, timeout, 429 or 5xx: retry later with backoff
    else:
        raise  # 401 / 422: fix the key, the signature or the input. 410: stop sending for good.
```

Keep the Webhook API Key out of your source code (read it from an environment variable
or a secret store) and out of your logs.

## API

### `SisaAlertClient(api_key, *, base_url=..., sign=True, timeout=10.0)`

| Argument | Default | |
|---|---|---|
| `api_key` | (required) | The target Situation Unit's Webhook API Key (not an organization API key). |
| `base_url` | `https://api.sisa.jp` | Must be `https` (plain `http` is accepted for loopback only). |
| `sign` | `True` | Send `X-Sisa-Signature-256`. Situation Units verify it by default; turn it off only for a unit with signature verification disabled. |
| `timeout` | `10.0` | Per-request timeout in seconds. |

### `client.send_alert(*, situation_unit_id, level, title, description)`

`title` is 1–255 characters, `description` 1–1000. Returns a `SendAlertResult`:

| Field | |
|---|---|
| `status` | `"created"`, or `"skipped_cooldown"` (suppressed by the unit's cooldown; not recorded). |
| `alert_event_id` | `ae_…`, or `None` when skipped. |
| `cooldown_seconds` | The unit's cooldown (`0` = none). |
| `retry_after_seconds` | Only when skipped: seconds until the next alert is accepted. |
| `auth_status` | `AuthStatus(api_key, hmac_signature)` as reported by the server. |
| `warnings` | Usually empty. |

Raises `ValueError` for invalid input (before any network call), or `SisaAlertError`:

| Attribute | |
|---|---|
| `status` | HTTP status; `None` when no response arrived (network failure, timeout). |
| `code` | SISA's `error.code`: `UNAUTHORIZED`, `WEBHOOK_SIGNATURE_MISSING`, `ORGANIZATION_CANCELED`, `VALIDATION_ERROR`, … |
| `request_id` | SISA's `request_id` (quote it when contacting support). |
| `retryable` | `True` for network failures, timeouts, `429` and `5xx`. |
| `body` | The parsed response body, if it was JSON. |

The client never retries by itself; retry policy (backoff, how long to keep an alert)
belongs to your device or system. `send_alert` blocks; call it from a worker thread
(or `asyncio.to_thread`) in async code.

## Notes

- The cooldown applies per Situation Unit and ignores `level`: an escalation sent inside
  the window is skipped like any other alert. Resend the current state after `retryAfterSeconds`.
- `/alert` has no monthly quota, but a burst from one source can get `429`.
- The request body is JSON-serialized exactly once; that same string is signed and sent.
- Redirects are not followed.
- `CERTIFICATE_VERIFY_FAILED` in the error message means this Python has no root
  certificates. On macOS with the python.org installer, run
  `Install Certificates.command` in the Python folder under Applications.

## Testing

```sh
python -m unittest discover -s tests   # against a local HTTP server (no external network)
```

## License

[MIT](LICENSE)
