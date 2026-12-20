# sisa-alert-sdk（Python）

現場のインシデント対応サービス [SISA](https://sisa.jp) のアラート Webhook（`POST /alert`）を呼ぶ、
依存ゼロの Python（3.9 以上）クライアントです。センサー・IoT ゲートウェイ・監視システムから、
SISA の監視ユニットへアラートを送るのに使います。

- 標準ライブラリだけを使います（`urllib`・`hmac`・`hashlib`・`json`）。型つき（`py.typed`）。
- 送るバイト列そのものに、毎回 HMAC-SHA256 の署名を付けます。
- API の仕様: <https://docs.sisa.jp/api/alert> ／ 設計ガイド: <https://docs.sisa.jp/api/alert-design>

English: [README.md](README.md)

## インストール

PyPI にはまだ登録していません。GitHub から入れてください。

```sh
pip install git+https://github.com/bathtimefish/sisa-alert-sdk-python@v0.1.0
```

## 使い方

```python
import os
from sisa_alert_sdk import SisaAlertClient, SisaAlertError

client = SisaAlertClient(os.environ["SISA_WEBHOOK_KEY"])  # 監視ユニットの Webhook API Key

try:
    result = client.send_alert(
        situation_unit_id="su_...",
        level="high",  # "low" | "medium" | "high" | "critical"
        title="水位が警戒値を超えました(2.31 m)",
        description="警戒値 2.00 m。水位計 3 番。現地でポンプの運転を確認してください。",
    )
    if result.status == "skipped_cooldown":
        # エラーではありませんが、アラートは記録されず、誰にも通知されていません。
        # result.retry_after_seconds の後もまだ異常が続いていれば、いまの状況を送り直します。
        ...
except SisaAlertError as error:
    if error.retryable:
        ...  # 通信の失敗・タイムアウト・429・5xx: 間隔を空けて送り直す
    else:
        raise  # 401・422: キー・署名・入力を直す。410: 送信を止める
```

Webhook API Key はソースコードに書かず（環境変数などから読みます）、ログにも出さないでください。

## API

### `SisaAlertClient(api_key, *, base_url=..., sign=True, timeout=10.0)`

| 引数 | 既定 | |
|---|---|---|
| `api_key` | （必須） | 送り先の監視ユニットの Webhook API Key（組織の API キーではありません）。 |
| `base_url` | `https://api.sisa.jp` | `https` だけ（`http` はループバックに限り使えます）。 |
| `sign` | `True` | `X-Sisa-Signature-256` を付けます。監視ユニットは既定で署名を検証します。署名検証を無効にした監視ユニットのときだけ外してください。 |
| `timeout` | `10.0` | 1 回のリクエストのタイムアウト（秒）。 |

### `client.send_alert(*, situation_unit_id, level, title, description)`

`title` は 1〜255 文字、`description` は 1〜1000 文字です。`SendAlertResult` を返します。

| 項目 | |
|---|---|
| `status` | `"created"`、または `"skipped_cooldown"`（監視ユニットのクールダウンで受け付けなかった。記録されません）。 |
| `alert_event_id` | `ae_…`。スキップされたときは `None`。 |
| `cooldown_seconds` | 監視ユニットのクールダウンの秒数（`0` はなし）。 |
| `retry_after_seconds` | スキップされたときだけ: 次のアラートが受け付けられるまでの秒数。 |
| `auth_status` | サーバーが返した `AuthStatus(api_key, hmac_signature)`。 |
| `warnings` | 通常は空です。 |

入力が正しくないときは（通信の前に）`ValueError`、それ以外の失敗は `SisaAlertError` を送出します。

| 属性 | |
|---|---|
| `status` | HTTP ステータス。応答が無かったとき（通信の失敗・タイムアウト）は `None`。 |
| `code` | SISA の `error.code`: `UNAUTHORIZED`・`WEBHOOK_SIGNATURE_MISSING`・`ORGANIZATION_CANCELED`・`VALIDATION_ERROR` など。 |
| `request_id` | SISA の `request_id`（問い合わせのときに添えてください）。 |
| `retryable` | 通信の失敗・タイムアウト・`429`・`5xx` のとき `True`。 |
| `body` | 応答の本文（JSON だったとき）。 |

このクライアントは自分では再送しません。再送の方針（間隔・どれだけ古いアラートまで送るか）は、
機器やシステムの側で決めてください。`send_alert` は応答まで待ちます。非同期のコードでは、
別スレッド（`asyncio.to_thread` など）から呼んでください。

## 知っておくこと

- クールダウンは監視ユニットごとに働き、`level` を見ません。クールダウン中は、重要度が上がったアラートも
  スキップされます。`retryAfterSeconds` の後に、いまの状況を送り直してください。
- `/alert` に月間の回数の上限はありませんが、同じ接続元から短い時間に大量に送ると `429` が返ることがあります。
- リクエストの本文は 1 回だけ JSON の文字列にし、その同じ文字列に署名して送ります。
- リダイレクトは追いません。
- エラーのメッセージに `CERTIFICATE_VERIFY_FAILED` と出るときは、その Python にルート証明書が
  入っていません。macOS の python.org 版では、アプリケーションの Python フォルダーにある
  `Install Certificates.command` を実行してください。

## テスト

```sh
python -m unittest discover -s tests   # 手元の HTTP サーバーを相手にします（外部とは通信しません）
```

## ライセンス

[MIT](LICENSE)
