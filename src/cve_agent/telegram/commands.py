"""Telegram commands that manage the watchlist. Effects are passed in, so verify/ can drive this code."""

import re
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass, replace
from html import escape

from cve_agent import pipeline
from cve_agent.pipeline import Image
from cve_agent.telegram import messages

MENU = {
    "add": "加入追蹤，例如 /add python:3.13",
    "remove": "停止追蹤，例如 /remove python:3.13",
    "list": "列出追蹤中的 Image",
}
HELP = "可用指令：\n" + "\n".join(f"/{name} {text}" for name, text in MENU.items())

_PART = r"[a-z0-9]+(?:(?:\.|__?|-+)[a-z0-9]+)*"
_NAME = re.compile(rf"(?:[a-z0-9][a-z0-9.-]*(?::\d+)?/)?{_PART}(?:/{_PART})*:[A-Za-z0-9_][A-Za-z0-9_.-]{{0,127}}")


@dataclass
class CommandEffects:
    pipeline: pipeline.Effects
    lock: Callable[[], AbstractContextManager]
    images: Callable[[], list[Image]]
    state: Callable[[], dict]
    add: Callable[[Image], None]  # atomic
    remove: Callable[[str], None]  # atomic


def image_name(text: str) -> str | None:
    """Forgive what phone keyboards do (capital first letter, full-width colon); reject anything else odd."""
    text = text.replace("：", ":")
    repository, colon, tag = text.rpartition(":")
    name = repository.lower().removeprefix("docker.io/").removeprefix("library/") + colon + tag
    return name if len(name) <= 255 and _NAME.fullmatch(name) else None


def handle(message: dict, owner_chat: str, fx: CommandEffects) -> None:
    """Act on one Telegram message. Anyone but the owner's chat gets no reaction at all."""
    if str(message["chat"]["id"]) != owner_chat:
        return
    words = (message.get("text") or "").split(maxsplit=2)
    command = words[0].split("@")[0].lower() if words else ""
    if command == "/list":
        _list(fx)
    elif command in ("/add", "/remove"):
        name = image_name(words[1]) if len(words) > 1 else None
        if name is None:
            _reply(fx, f"❌ 請寫出 Image 和 Tag，例如 <code>{command} python:3.13</code>")
        elif command == "/add":
            _add(fx, Image(name, words[2][:100] if len(words) > 2 else ""))
        else:
            _remove(fx, name)
    else:
        _reply(fx, HELP)


def _add(fx: CommandEffects, image: Image) -> None:
    label = f"<code>{escape(image.name)}</code>"
    if any(i.name == image.name for i in fx.images()):
        _reply(fx, f"✅ {label} 已經在追蹤清單中")
        return
    _reply(fx, f"⏳ 正在掃描 {label}，完成後會送出現況，可能需要幾分鐘")
    try:
        scan = fx.pipeline.scan(image.name)
    except pipeline.ScanError as exc:
        _reply(fx, f"❌ 無法掃描 {label}，沒有加入清單\n{escape(str(exc)[:300])}")
        return
    with fx.lock():
        images = fx.images()
        if all(i.name != image.name for i in images):
            fx.add(image)
            images = [*images, image]
        state = fx.state()
        # A record left by an interrupted /remove would make this look like a known image and stay silent.
        state["images"].pop(image.name, None)
        # The summary this sends is the confirmation. If it cannot be sent, the daily run sends it.
        pipeline.run(images, state, replace(fx.pipeline, scan=lambda _: scan), only=frozenset({image.name}))


def _remove(fx: CommandEffects, name: str) -> None:
    label = f"<code>{escape(name)}</code>"
    with fx.lock():
        images = fx.images()
        left = [i for i in images if i.name != name]
        if len(left) == len(images):
            _reply(fx, f"❌ {label} 不在追蹤清單中，可用 /list 查看")
            return
        if not left:
            _reply(fx, f"❌ {label} 是最後一個 Image，清單至少要保留一個")
            return
        fx.remove(name)
        pipeline.run(left, fx.state(), fx.pipeline, only=frozenset())
    _reply(fx, f"✅ 已停止追蹤 {label}")


def _list(fx: CommandEffects) -> None:
    images, records = fx.images(), fx.state()["images"]
    text = f"📄 <b>追蹤中的 Image：{len(images)} 個</b>"
    for image in images:
        service = f" ({escape(image.service)})" if image.service else ""
        if record := records.get(image.name):
            count = len({key.split("|", 1)[0] for key in record["findings"]})
            status = f"{count} 個 Critical CVE" if count else "沒有 Critical CVE"
        else:
            status = "等待首次掃描"
        line = f"\n• <code>{escape(image.name)}</code>{service}: {status}"
        if len(text) + len(line) > messages.MAX_LEN:
            _reply(fx, text)
            text = "📄 （續）"
        text += line
    _reply(fx, text)


def _reply(fx: CommandEffects, text: str) -> None:
    try:
        fx.pipeline.send(text)
    except pipeline.SendError:
        pass  # a lost reply must not stop the command itself
