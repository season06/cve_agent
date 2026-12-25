"""Long-running Telegram listener for watchlist commands. launchd restarts it if it exits."""

import functools
import os
import sys
import time
import traceback
from datetime import datetime
from pathlib import Path

import commands
import scanner
import store
import tools
import upgrade
from notifier import Telegram, Unauthorized
from pipeline import Effects, SendError

ROOT = Path(__file__).parent
WATCHLIST, STATE, LOCK = ROOT / "watchlist.yaml", ROOT / "state.json", ROOT / "state.lock"


def scan(name: str):
    watchlist = store.load_watchlist(WATCHLIST)
    return scanner.scan(name, watchlist.platform, watchlist.hide)


def effects(telegram: Telegram) -> commands.CommandEffects:
    return commands.CommandEffects(
        pipeline=Effects(
            scan=scan,
            advise=functools.partial(upgrade.advise, list_tags=tools.list_tags, scan=scan),
            fetch_kev=tools.fetch_kev,
            send=telegram.send,
            save=lambda state: store.save_state(STATE, state),
            now=lambda: datetime.now().astimezone().isoformat(timespec="seconds"),
        ),
        lock=lambda: store.lock(LOCK),
        images=lambda: store.load_watchlist(WATCHLIST).images,
        state=lambda: store.load_state(STATE),
        add=lambda image: store.add_image(WATCHLIST, image),
        remove=lambda name: store.remove_image(WATCHLIST, name),
    )


def process(update: dict, owner_chat: str, telegram: Telegram, fx: commands.CommandEffects) -> None:
    """One bad message must not stop the bot."""
    if "message" not in update:
        return
    try:
        commands.handle(update["message"], owner_chat, fx)
    except Exception as exc:
        traceback.print_exc()
        reason = str(exc) if isinstance(exc, store.ConfigError) else type(exc).__name__
        try:
            telegram.send(f"❌ 處理失敗：{commands.escape(reason[:300])}")
        except SendError:
            pass


def main() -> int:
    token, owner_chat = os.environ.get("TELEGRAM_BOT_TOKEN"), os.environ.get("TELEGRAM_CHAT_ID")
    if not token or not owner_chat:
        print("TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are required", file=sys.stderr)
        return 2
    telegram = Telegram(token, owner_chat)
    fx = effects(telegram)
    offset, menu_set = None, False
    while True:
        try:
            if not menu_set:
                telegram.set_commands(commands.MENU)
                menu_set = True
            updates = telegram.updates(offset)
        except Unauthorized as exc:
            # After a token change, the restart reads the new .env.
            print(exc, file=sys.stderr)
            return 1
        except SendError as exc:
            print(f"cannot reach Telegram: {exc}", file=sys.stderr, flush=True)
            time.sleep(15)
            continue
        for update in updates:
            process(update, owner_chat, telegram, fx)
            offset = update["update_id"] + 1


if __name__ == "__main__":
    sys.exit(main())
