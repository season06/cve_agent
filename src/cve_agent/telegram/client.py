"""Telegram Bot API delivery."""

import time

import httpx

from cve_agent.pipeline import SendError


class Unauthorized(Exception):
    pass


class Telegram:
    def __init__(self, token: str, chat_id: str, client: httpx.Client | None = None, sleep=time.sleep):
        self._url = f"https://api.telegram.org/bot{token}/sendMessage"
        self._chat_id = chat_id
        self._client = client or httpx.Client(timeout=30)
        self._sleep = sleep

    def updates(self, offset: int | None) -> list[dict]:
        """Wait up to 50 seconds for new messages. Raises SendError, or Unauthorized for a bad token."""
        payload = {"timeout": 50, "allowed_updates": ["message"]} | ({"offset": offset} if offset else {})
        return self._call("getUpdates", payload, timeout=70)

    def set_commands(self, commands: dict[str, str]) -> None:
        self._call("setMyCommands", {"commands": [{"command": c, "description": d} for c, d in commands.items()]})

    def _call(self, method: str, payload: dict, timeout: float = 30):
        # The URL holds the bot token, so httpx errors must not be passed on.
        try:
            response = self._client.post(self._url.replace("sendMessage", method), json=payload, timeout=timeout)
            body = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise SendError(type(exc).__name__) from None
        if response.status_code == 401:
            raise Unauthorized("the bot token is not valid")
        if response.status_code != 200 or body.get("ok") is not True:
            raise SendError(f"HTTP {response.status_code}: {body.get('description', '')}")
        return body["result"]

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
