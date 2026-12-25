"""Telegram Bot API delivery."""

import time

import httpx

from pipeline import SendError


class Telegram:
    def __init__(self, token: str, chat_id: str, client: httpx.Client | None = None, sleep=time.sleep):
        self._url = f"https://api.telegram.org/bot{token}/sendMessage"
        self._chat_id = chat_id
        self._client = client or httpx.Client(timeout=30)
        self._sleep = sleep

    def send(self, text: str) -> None:
        payload = {
            "chat_id": self._chat_id,
            "text": text,
            "parse_mode": "HTML",
            "link_preview_options": {"is_disabled": True},
        }
        for attempt in range(3):
            # The URL holds the bot token, so httpx errors must not be passed on.
            try:
                response = self._client.post(self._url, json=payload)
                body = response.json()
            except httpx.HTTPError as exc:
                raise SendError(type(exc).__name__) from None
            except ValueError:
                raise SendError(f"HTTP {response.status_code}, body is not JSON") from None
            if response.status_code == 200 and body.get("ok") is True:
                return
            if response.status_code != 429 or attempt == 2:
                raise SendError(f"HTTP {response.status_code}: {body.get('description', '')}")
            self._sleep(min(body.get("parameters", {}).get("retry_after", 5), 60))
