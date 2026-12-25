"""Command input, watchlist editing and the bot loop. The behaviour of the commands is checked in verify/."""

import httpx
import pytest

from cve_agent import store
from cve_agent.pipeline import Image
from cve_agent.telegram import bot, commands
from cve_agent.telegram.client import Telegram, Unauthorized

LIST = """# keep me
platform: "linux/amd64"
images:
  - name: "python:3.12"   # first
  # about nginx
  - name: "nginx:1.27"
    service: "gw"
    owner: "infra"
"""


@pytest.mark.parametrize(
    "text,expected",
    [
        ("python:3.13", "python:3.13"),
        ("Python：3.13-slim", "python:3.13-slim"),
        ("docker.io/library/python:3.13", "python:3.13"),
        ("ghcr.io/Foo/bar_baz:V1.0", "ghcr.io/foo/bar_baz:V1.0"),
        ("localhost:5000/a/b:1", "localhost:5000/a/b:1"),
        ("python", None),
        ("localhost:5000/a", None),
        ("--config=/etc/passwd:1", None),
        ("a:1;rm", None),
        ("a b:1", None),
        ("../x:1", None),
        ("a:", None),
        (":1", None),
        ("a" * 300 + ":1", None),
    ],
)
def test_image_name(text, expected):
    assert commands.image_name(text) == expected


def test_edits_keep_comments_and_other_entries(tmp_path):
    path = tmp_path / "watchlist.yaml"
    path.write_text(LIST)
    store.add_image(path, Image("redis:7", '快取 "main": #1'))
    assert path.read_text().startswith(LIST)
    assert store.load_watchlist(path).images[-1] == Image("redis:7", '快取 "main": #1')
    store.remove_image(path, "nginx:1.27")
    assert [i.name for i in store.load_watchlist(path).images] == ["python:3.12", "redis:7"]
    assert "# keep me" in path.read_text() and "# first" in path.read_text() and "infra" not in path.read_text()


@pytest.mark.parametrize(
    "text",
    [
        "platform: x\nimages: [{name: 'a:1'}, {name: 'b:1'}]\n",
        "images:\n  - name: 'a:1'\n  - name: 'b:1'\nplatform: x\n",
    ],
)
def test_unusual_layout_is_refused_and_left_alone(tmp_path, text):
    path = tmp_path / "watchlist.yaml"
    path.write_text(text)
    with pytest.raises(store.ConfigError):
        store.add_image(path, Image("c:1"))
    assert path.read_text() == text


def test_lock_makes_the_second_user_wait(tmp_path):
    with store.lock(tmp_path / "l"):
        with pytest.raises(store.ConfigError):
            with store.lock(tmp_path / "l", wait=0):
                pass
    with store.lock(tmp_path / "l", wait=0):
        pass


def client(status, body):
    return httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(status, json=body)))


def test_updates_and_bad_token():
    assert Telegram("T", "1", client(200, {"ok": True, "result": [{"update_id": 1}]})).updates(None) == [
        {"update_id": 1}
    ]
    with pytest.raises(Unauthorized):
        Telegram("T", "1", client(401, {"ok": False})).updates(5)


def test_one_failing_message_is_reported_and_does_not_stop_the_bot(monkeypatch, capsys):
    class Fake:
        sent = []

        def send(self, text):
            self.sent.append(text)

    monkeypatch.setattr(commands, "handle", lambda *a: 1 / 0)
    bot.process({"update_id": 1, "message": {}}, "1", Fake(), None)
    bot.process({"update_id": 2, "edited_message": {}}, "1", Fake(), None)
    assert Fake.sent == ["❌ 處理失敗：ZeroDivisionError"]
