"""Entry point. Exit codes: 0 complete, 1 something failed (the next run retries it), 2 bad setup."""

import argparse
import functools
import os
import sys
from datetime import datetime
from pathlib import Path

import scanner
import store
import tools
import upgrade
from notifier import Telegram
from pipeline import Effects, run

ROOT = Path(__file__).parent


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="print messages; send nothing and keep state as is")
    parser.add_argument("--watchlist", type=Path, default=ROOT / "watchlist.yaml")
    parser.add_argument("--state", type=Path, default=ROOT / "state.json")
    args = parser.parse_args()

    try:
        with store.lock(args.state.with_name("state.lock")):
            return scan_all(args)
    except store.ConfigError as exc:
        print(exc, file=sys.stderr)
        return 2


def scan_all(args) -> int:
    platform, hide, images = store.load_watchlist(args.watchlist)
    scan = functools.cache(lambda name: scanner.scan(name, platform, hide))
    state = store.load_state(args.state)

    if args.dry_run:
        send, save = (lambda text: print(text, end="\n\n")), (lambda state: None)
    else:
        token, chat_id = os.environ.get("TELEGRAM_BOT_TOKEN"), os.environ.get("TELEGRAM_CHAT_ID")
        if not token or not chat_id:
            print("TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are required (or use --dry-run)", file=sys.stderr)
            return 2
        send, save = Telegram(token, chat_id).send, (lambda state: store.save_state(args.state, state))

    report = run(
        images,
        state,
        Effects(
            scan=scan,
            advise=functools.partial(upgrade.advise, list_tags=tools.list_tags, scan=scan),
            fetch_kev=tools.fetch_kev,
            send=send,
            save=save,
            now=lambda: datetime.now().astimezone().isoformat(timespec="seconds"),
        ),
    )
    print(
        f"images={len(images)} sent={report.sent} send_failures={report.send_failures} "
        f"scan_failures={len(report.scan_failures)} advice_failures={len(report.advice_failures)} "
        f"kev={'ok' if report.kev_available else 'unavailable'}",
        file=sys.stderr,
    )
    for name, reason in report.scan_failures.items():
        print(f"scan failed: {name}: {reason}", file=sys.stderr)
    for name, reason in report.advice_failures.items():
        print(f"no upgrade advice: {name}: {reason}", file=sys.stderr)
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
