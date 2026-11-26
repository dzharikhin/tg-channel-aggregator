#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tg_vk_musicbot_retry.py
==============

Recheck "not found" tracks from your dialog with @vkmusic_bot.

Works in 2 phases:

  1. scan  — walk the dialog with the bot in the window
     [SINCE, UNTIL): SINCE is the start date, UNTIL (--until / --to,
     default "now") is the exclusive upper bound that limits how fresh
     the checked messages are. Take all YOUR search requests there
     (free text; /commands such as
     /start, /help and /N picks are not requests) and check whether the
     requested track was found, i.e. the bot's replies carry values
     (a search results list — the bot had 3 layouts over time):

         "Results 1-6 of 44" + "/1 Artist – Title 3:29 8.0/320"   (old)
         "Результаты 1-1 из 1" + "**1.** Artist – Title __2:33 6.0M 326k__"
         "🔍 `query`" + "**1.** Artist – Title __…__" (no header, current)

     or an audio message (sent after a button click). Everything else
     counts as not found: "🔍 `query` Ничего не нашлось 😔" (it has an
     inline keyboard too, so the keyboard alone proves nothing), error
     texts ("Ой, что-то пошло не так", "Search is limited"), ads — or
     no reply at all.

     Requests with no values in the reply are collected (de-duplicated)
     into a not-found list file.

  2. retry — re-send the queries from a not-found list file to the bot
     (with --offset/--limit to process a slice per run) and check the
     fresh replies again. Successfully re-found tracks are removed
     from the list file, so it shrinks from run to run.

Not-found list format: UTF-8 text, one query per line (exactly the text
you sent to the bot). Lines starting with '#' are comments and skipped.

Safe authorization: same conventions as tg_track_forwarder.py —
api_id/api_hash from args, TELEGRAM_API_ID / TELEGRAM_API_HASH env or
interactive prompt (api_hash hidden); --qr for terminal QR login;
--session to pick the session file (default: user).

Usage examples
------------
    export TELEGRAM_API_ID=123456
    export TELEGRAM_API_HASH=0123456789abcdef0123456789abcdef

     # phase 1: collect not-found requests since 2026-11-01 (up to now):
     python3 tg_vk_musicbot_retry.py scan 2026-11-01

     # ... into a custom file:
     python3 tg_vk_musicbot_retry.py scan 2026-11-01 --out not_found.txt

     # ... only up to 2026-11-20 (exclusive) — e.g. to leave out fresh
     # messages, or to scan a big history in chunks:
     python3 tg_vk_musicbot_retry.py scan 2026-11-01 --until 2026-11-20
     python3 tg_vk_musicbot_retry.py scan 2026-10-01 --to "2026-11-01 12:00"

    # phase 2: retry first 20 of them:
    python3 tg_vk_musicbot_retry.py retry not_found.txt --limit 20

    # ... next slice:
    python3 tg_vk_musicbot_retry.py retry not_found.txt --offset 20 --limit 20

    # ... pacing: wait 10 seconds between requests (default: 2.0):
    python3 tg_vk_musicbot_retry.py retry not_found.txt --limit 20 --delay 10

    # offline logic self-test (no network):
    python3 tg_vk_musicbot_retry.py --selftest

Dependencies:
    pip install telethon
    pip install qrcode        # optional, for terminal QR login (--qr)
"""

import argparse
import asyncio
import getpass
import os
import re
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Tuple

try:
    from telethon import TelegramClient, errors
    from telethon.sessions import StringSession
    from telethon.tl.types import DocumentAttributeAudio

    TELETHON_AVAILABLE = True
except ImportError:  # allows --selftest / --help without telethon installed
    TELETHON_AVAILABLE = False

DEFAULT_BOT = "@vkmusic_bot"

# search results header: 'Results 1-6 of 44' (old EN layout) or
# 'Результаты 1-1 из 1' (RU layout, may be wrapped in ** bold **)
RESULTS_RE = re.compile(
    r"(?:Results?|Результаты?)\s+\d+\s*-\s*\d+\s+(?:of|из)\s+\d+", re.IGNORECASE
)

# a numbered result item: '**1.** Artist – Title __4:51 8.9M 256k__'.
# The newest layout has no header, so the items are a signal on their own;
# the 'duration size bitrate' tail keeps numbered ad lists from matching.
ITEM_RE = re.compile(
    r"^\s*\*{0,2}\d+\.\*{0,2}\s+\S.*\d+:\d{2}\s+[\d.]+\s*[KMG]\s+\d+k", re.MULTILINE
)

# bot reply texts that clearly mean "no results / failed" (early stop for retry)
NOT_FOUND_RE = re.compile(
    r"ничего\s+не\s+(нашлось|найдено)|не\s+найдено|i\s+found\s+nothing|"
    r"ой,\s*что-то\s+пошло\s+не\s+так|search\s+is\s+limited|"
    r"nothing\s+(was\s+)?found|no\s+results|not\s+found",
    re.IGNORECASE,
)

# newer replies start with an echoed query line: '🔍 `artist - title`'
ECHO_RE = re.compile(r"^\s*🔍\s*`[^`\n]*`\s*", re.IGNORECASE)

MARKDOWN_RE = re.compile(r"[*_`]+")


# ----------------------------------------------------------------------------
# Reply evaluation
# ----------------------------------------------------------------------------


def is_music_audio(msg) -> bool:
    """True if the message carries an audio document (voice notes excluded)."""
    doc = getattr(msg, "document", None)
    if doc is None:
        return False
    for attr in getattr(doc, "attributes", None) or []:
        if isinstance(attr, DocumentAttributeAudio):
            return not bool(getattr(attr, "voice", False))
    return False


def msg_text(msg) -> str:
    return getattr(msg, "text", None) or getattr(msg, "message", None) or ""


def msg_has_results(msg) -> bool:
    """True if a bot reply carries values: a search results list (header
    or numbered items) or an audio file. The inline keyboard is NOT a
    signal: 'Ничего не нашлось 😔' and ads carry one as well."""
    if is_music_audio(msg):
        return True
    text = msg_text(msg)
    return bool(RESULTS_RE.search(text) or ITEM_RE.search(text))


def reply_text_snippet(msg, width: int = 60) -> str:
    """One-line reply preview for the report (the echoed query line is
    dropped so the actual status stays visible)."""
    text = ECHO_RE.sub("", msg_text(msg).strip(), count=1)
    text = re.sub(r"\s+", " ", text)
    if len(text) > width:
        text = text[: width - 1] + "…"
    return text or "(no text)"


# ----------------------------------------------------------------------------
# Phase 1: scan the dialog and group bot replies per request
# ----------------------------------------------------------------------------


@dataclass
class Request:
    text: str
    msg_id: int
    date: object
    found: bool = False
    replies: int = 0
    snippet: str = ""  # last bot reply text, for the report


def is_command(text: str) -> bool:
    """'/start', '/help', '/N' picks etc. are not search requests."""
    return text.startswith("/")


def group_requests(messages) -> List[Request]:
    """Fold an ascending (oldest-first) message stream into requests.

    Every outgoing message closes the reply window of the previous
    request. An outgoing free-text message opens a new Request; bot
    messages arriving afterwards are attributed to it. Replies that
    follow a non-request (a /command, an audio upload) or precede the
    first request are dropped.
    """
    requests: List[Request] = []
    current: Optional[Request] = None
    for m in messages:
        if getattr(m, "out", False):
            text = msg_text(m).strip()
            current = None
            if text and not is_command(text):
                current = Request(text=text, msg_id=m.id, date=m.date)
                requests.append(current)
        elif current is not None:
            current.replies += 1
            current.found = current.found or msg_has_results(m)
            current.snippet = reply_text_snippet(m)
    return requests


def dedupe_queries(requests: List[Request]) -> List[Request]:
    """Same query asked (and missed) several times -> one retry entry."""
    seen, out = set(), []
    for r in requests:
        key = " ".join(r.text.split()).lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


def fmt_dt(dt: datetime) -> str:
    """'2026-11-20' for a midnight bound, else '2026-11-20 15:30' (local time)."""
    dt = dt.astimezone()
    return dt.strftime(
        "%Y-%m-%d" if not (dt.hour or dt.minute or dt.second) else "%Y-%m-%d %H:%M"
    )


def fmt_window(since: datetime, until: Optional[datetime]) -> str:
    """'since 2026-11-01' or 'from 2026-11-01 until 2026-11-20 (exclusive)'."""
    if until is None:
        return "since %s" % fmt_dt(since)
    return "from %s until %s (exclusive)" % (fmt_dt(since), fmt_dt(until))


def default_out_name(since: datetime, until: Optional[datetime]) -> str:
    """not_found_<since>.txt, or not_found_<since>_to_<until>.txt for a window."""
    name = "not_found_%s" % fmt_dt(since).replace(" ", "_").replace(":", "")
    if until is not None:
        name += "_to_%s" % fmt_dt(until).replace(" ", "_").replace(":", "")
    return name + ".txt"


async def fetch_dialog(
    client, bot, since: datetime, until: Optional[datetime] = None
) -> list:
    """Dialog messages with since <= date < until (until=None: up to now),
    oldest-first.

    Iterates newest-first starting from `until` (offset_date semantics: only
    messages older than it are fetched, so fresher ones are not downloaded)
    and stops once messages older than `since` appear; FloodWait is slept out.
    """
    out: list = []
    seen = set()
    fetched = 0
    tty = sys.stdout.isatty()  # progress line only in a terminal
    while True:
        try:
            async for m in client.iter_messages(
                bot, offset_date=until or datetime.now(timezone.utc)
            ):
                fetched += 1
                if tty and fetched % 100 == 0:
                    print("\r  fetched %d message(s)..." % fetched, end="", flush=True)
                if m.date < since:
                    break
                if until is not None and m.date >= until:
                    continue  # keeps the window exact if the server is inclusive
                if m.id in seen:  # dedupe after a FloodWait restart
                    continue
                seen.add(m.id)
                out.append(m)
            if tty:
                print("\r" + " " * 40 + "\r", end="", flush=True)
            out.sort(key=lambda m: m.id)
            return out
        except errors.FloodWaitError as e:
            wait = int(getattr(e, "seconds", None) or getattr(e, "value", None) or 15)
            print("\n  ! FloodWait %ds — sleeping, then continuing" % wait)
            await asyncio.sleep(wait + 1)


async def phase_scan(
    client, bot, since: datetime, until: Optional[datetime], out_path: str
) -> None:
    messages = await fetch_dialog(client, bot, since, until)
    requests = group_requests(messages)
    missed_all = [r for r in requests if not r.found]
    missed = dedupe_queries(missed_all)
    print(
        "Requests %s: %d. Found: %d. Not found: %d (%d after dedupe)."
        % (
            fmt_window(since, until),
            len(requests),
            len(requests) - len(missed_all),
            len(missed_all),
            len(missed),
        )
    )
    for r in missed:
        print(
            "  [MISS] %s %s\n         reply: %s"
            % (
                r.date.astimezone().strftime("(%Y-%m-%d %H:%M)"),  # local time
                r.text,
                r.snippet or "(no reply)",
            )
        )
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(
            "# not found in %s — scan %s\n" % (DEFAULT_BOT, fmt_window(since, until))
        )
        for r in missed:
            fh.write("%s\n" % " ".join(r.text.split()))
    print("Not-found list written to %s" % out_path)


# ----------------------------------------------------------------------------
# Phase 2: retry queries from a list file
# ----------------------------------------------------------------------------


def load_list(path: str) -> List[str]:
    lines: List[str] = []
    with open(path, encoding="utf-8-sig") as fh:
        for raw in fh:
            s = raw.strip()
            if s and not s.startswith("#"):
                lines.append(s)
    return lines


async def collect_replies(
    client, bot, sent_id: int, timeout: float = 60.0, quiet: float = 3.0
) -> Tuple[list, bool]:
    """Poll the dialog for bot replies newer than sent_id.

    Stops on: a reply with results (found), a reply matching NOT_FOUND_RE,
    `quiet` seconds without new messages after at least one reply (ads may
    arrive before the actual answer), or `timeout` seconds overall.
    Returns (replies, found).
    """
    seen: dict = {}
    found = False
    deadline = time.monotonic() + timeout
    last_change = time.monotonic()
    while time.monotonic() < deadline:
        changed = False
        async for m in client.iter_messages(bot, min_id=sent_id):
            if getattr(m, "out", False) or m.id in seen:
                continue
            seen[m.id] = m
            changed = True
            found = found or msg_has_results(m)
        if changed:
            last_change = time.monotonic()
            if found:
                break
            if any(NOT_FOUND_RE.search(msg_text(m)) for m in seen.values()):
                break
        elif seen and time.monotonic() - last_change >= quiet:
            break
        await asyncio.sleep(0.75)
    return list(seen.values()), found


async def send_query(client, bot, text: str):
    for attempt in (1, 2):
        try:
            return await client.send_message(bot, text)
        except errors.FloodWaitError as e:
            if attempt == 2:
                raise
            wait = int(getattr(e, "seconds", None) or getattr(e, "value", None) or 15)
            print("  ! FloodWait %ds on send — sleeping, then retrying" % wait)
            await asyncio.sleep(wait + 1)


def results_summary(replies, width: int = 60) -> str:
    """'Результаты 1-3 из 3: <first item>' preview of a results list
    ('N result(s): <first item>' for the header-less layout)."""
    for m in replies:
        text = msg_text(m)
        h = RESULTS_RE.search(text)
        items = [MARKDOWN_RE.sub("", ln).strip() for ln in ITEM_RE.findall(text)]
        if h:
            head = h.group(0)
            if not items:  # old '/N Artist – Title' layout
                lines = [ln.strip() for ln in text[h.end() :].splitlines()]
                lines = [MARKDOWN_RE.sub("", ln).strip() for ln in lines]
                items = [ln for ln in lines if ln]
        elif items:
            head = "%d result(s)" % len(items)
        else:
            continue
        first = re.sub(r"\s+", " ", items[0]) if items else ""
        if len(first) > width:
            first = first[: width - 1] + "…"
        return "%s: %s" % (head, first)
    return "audio"


async def phase_retry(
    client,
    bot,
    path: str,
    offset: int,
    limit: Optional[int],
    timeout: float,
    delay: float,
) -> None:
    lines = load_list(path)
    if not lines:
        die("no queries found in %s" % path)
    end = len(lines) if limit is None else min(offset + limit, len(lines))
    targets = list(range(offset, end))
    print(
        "List: %s (%d line(s)). Slice: offset=%d, limit=%s -> %d query(ies), "
        "%gs wait between requests."
        % (path, len(lines), offset, limit, len(targets), delay)
    )

    removed = set()  # indices of successfully re-found queries
    try:
        for n, idx in enumerate(targets, 1):
            q = lines[idx]
            print("\n[%d/%d] %s" % (n, len(targets), q))
            sent = await send_query(client, bot, q)
            replies, found = await collect_replies(client, bot, sent.id, timeout)
            if found:
                removed.add(idx)
                print("  [ok] found: %s" % results_summary(replies))
            else:
                miss = next(
                    (m for m in replies if NOT_FOUND_RE.search(msg_text(m))),
                    replies[-1] if replies else None,
                )
                print(
                    "  [MISS] %s" % (reply_text_snippet(miss) if miss else "no reply")
                )
            if n < len(targets):  # wait between requests, not after the last one
                await asyncio.sleep(delay)
    except KeyboardInterrupt:
        print("\nInterrupted — saving the list before exit...")
    finally:
        remaining = [s for i, s in enumerate(lines) if i not in removed]
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("# not found in %s (retry in progress)\n" % DEFAULT_BOT)
            for s in remaining:
                fh.write("%s\n" % s)
    print("\n" + "=" * 72)
    print(
        "Done. Retried: %d. Re-found: %d. Remaining in list: %d / %d."
        % (len(targets), len(removed), len(remaining), len(lines))
    )


# ----------------------------------------------------------------------------
# Credentials / session (same conventions as tg_track_forwarder.py)
# ----------------------------------------------------------------------------


def phone_prompt() -> str:
    return input(
        "Enter your phone in international format (e.g. +79991234567): "
    ).strip()


def resolve_phone(args):
    p = args.phone or os.getenv("TELEGRAM_PHONE")
    if p:
        p = str(p).strip()
        if not re.fullmatch(r"\+?\d{6,15}", p.replace(" ", "")):
            die(
                "phone must be in international format, e.g. +79991234567 (got: %r)" % p
            )
        return p
    return phone_prompt  # callable; Telethon calls it only if login is needed


def resolve_creds(args) -> Tuple[int, str]:
    api_id = args.api_id or os.getenv("TELEGRAM_API_ID")
    api_hash = args.api_hash or os.getenv("TELEGRAM_API_HASH")
    if not api_id:
        api_id = input("Enter api_id from my.telegram.org: ").strip()
    if not api_hash:
        api_hash = getpass.getpass(
            "Enter api_hash from my.telegram.org (hidden): "
        ).strip()
    api_id = str(api_id).strip()
    api_hash = str(api_hash).strip()
    if not api_id.isdigit():
        die("api_id must be an integer (see my.telegram.org -> API development tools)")
    if not re.fullmatch(r"[0-9a-fA-F]{32}", api_hash):
        die("api_hash must be 32 hex characters (see my.telegram.org)")
    return int(api_id), api_hash


def chmod_session(session_name: str) -> None:
    path = (
        session_name if session_name.endswith(".session") else session_name + ".session"
    )
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def render_qr_terminal(url: str) -> bool:
    try:
        import qrcode
    except ImportError:
        return False
    code = qrcode.QRCode(border=2, error_correction=qrcode.constants.ERROR_CORRECT_L)
    code.add_data(url)
    code.make(fit=True)
    code.print_ascii(invert=True)
    return True


async def qr_login_flow(client, overall_timeout: float = 300.0):
    deadline = time.monotonic() + overall_timeout
    qr = await client.qr_login()
    while True:
        if time.monotonic() > deadline:
            die(
                "QR login timed out after %ds — run the script again and scan promptly"
                % int(overall_timeout)
            )
        print()
        print("Scan the QR below with the Telegram app:")
        print("  Telegram -> Settings -> Devices -> Link Desktop Device")
        if not render_qr_terminal(qr.url):
            print("  [tip] pip install qrcode   <- enables a scannable QR right here")
            print(
                "  Or encode this URL with any QR generator / open it on a logged-in device:"
            )
            print("    %s" % qr.url)
        print(
            "Waiting for the scan... (QR refreshes automatically on expiry, Ctrl+C to abort)"
        )
        try:
            user = await qr.wait()
        except asyncio.TimeoutError:
            print("QR expired — generating a fresh one...")
            qr = await qr.recreate()
            continue
        except errors.SessionPasswordNeededError:
            pw = getpass.getpass("2FA password (hidden): ")
            await client.sign_in(password=pw)
            user = await client.get_me()
        return user


def display(e) -> str:
    t = getattr(e, "title", None)
    if t:
        return "%s (id %s)" % (t, e.id)
    name = " ".join(
        x for x in (getattr(e, "first_name", None), getattr(e, "last_name", None)) if x
    )
    return "%s (id %s)" % (name or getattr(e, "username", None) or "?", e.id)


# ----------------------------------------------------------------------------
# Self-test (offline)
# ----------------------------------------------------------------------------


async def run_selftest() -> None:
    import types as pytypes

    def msg(msg_id, out, text="", audio=False, markup=None):
        doc = None
        if audio and TELETHON_AVAILABLE:
            doc = pytypes.SimpleNamespace(
                attributes=[
                    DocumentAttributeAudio(duration=190, title="X", voice=False)
                ]
            )
        return pytypes.SimpleNamespace(
            id=msg_id,
            out=out,
            text=text,
            date=datetime(2026, 11, 23, 12, msg_id % 60, tzinfo=timezone.utc),
            document=doc,
            reply_markup=markup,
        )

    # real reply shapes of the bot (taken from the dialog history)
    FOUND_RU = (
        "🔍 `Солова - вместе`\n**Результаты 1-1 из 1**\n\n"
        "**1.** Солова – вместе __2:33 6.0M 326k__"
    )
    FOUND_RU2 = (
        "🔍 `Loc Dog - муза`\n**Результаты 1-4 из 4\n**\n\n"
        "**1.** Loc Dog – Муза __3:58 9.1M 320k__\n**2.** loc-dog – муза __3:19 7.7M 323k__"
    )
    FOUND_EN = (
        "🔍 `Polovinka - думаю`\n**Results 1-3 of 3\n**\n\n"
        "**1.** GAZ LIVE – Polovinka — Я думаю про тебя __1:57 1.8M 129k__"
    )
    FOUND_OLD = (
        "Results 1-6 of 44\n/1 Валентин Стрыкало – Наше Лето 3:29 8.0/320\n/2 25-17 – …"
    )
    # current layout: echoed query + numbered items, NO header
    FOUND_NEW = (
        "🔍 `Samaya`\n**1.** Mɪʏᴀɢɪ – Sᴀᴍᴀʏᴀ Sᴀᴍᴀʏᴀ ☔︎ __4:51 8.9M 256k__\n"
        "**2.** Gallina – Samaya-samaya __3:15 3.1M 133k__\n"
        "**3.** ♕︎ʙᴍ.ᴍᴜᴢɪᴋ❣︎ – sᴀᴍᴀʏᴀ sᴀᴍᴀʏᴀ __2:36 2.6M 137k__"
    )
    AD_LIST = (
        "**Как насчёт своего маленького дела в интернете?** 3 факта о бизнесе\n"
        "**1.** Начни с малого\n**2.** Учись у лучших\n**3.** Не бойся ошибок"
    )
    NOT_FOUND = "🔍 `Gysnoize - run that bass`\nНичего не нашлось 😔"
    ERR = "Ой, что-то пошло не так. Повтори запрос попозже."
    LIMITED = "Search is limited. Check @vkmusic_bot_news for details and updates."
    AD = "We would highly appreciate if you could help us with money donation a…"
    HELP = "🔥 Команды Просто отправь мне имя артиста и/или название композиции, и…"
    UPLOADED = "Получилось! Внимание, потребуется некоторое время, чтобы песня появилась в поиске"
    MARKUP = object()  # stands for any inline keyboard

    # reply evaluation: only a results list (header or items) or audio = values
    assert msg_has_results(msg(1, False, FOUND_RU, markup=MARKUP))
    assert msg_has_results(msg(2, False, FOUND_RU2, markup=MARKUP))
    assert msg_has_results(msg(3, False, FOUND_EN, markup=MARKUP))
    assert msg_has_results(msg(4, False, FOUND_OLD, markup=MARKUP))
    assert msg_has_results(msg(5, False, "", audio=True, markup=MARKUP))
    assert msg_has_results(msg(12, False, FOUND_NEW, markup=MARKUP)), "header-less"
    assert not msg_has_results(
        msg(6, False, NOT_FOUND, markup=MARKUP)
    ), "keyboard != found"
    assert not msg_has_results(msg(7, False, ERR))
    assert not msg_has_results(msg(8, False, LIMITED))
    assert not msg_has_results(msg(9, False, AD, markup=MARKUP)), "ad with keyboard"
    assert not msg_has_results(msg(10, False, HELP))
    assert not msg_has_results(msg(11, False, UPLOADED))
    assert not msg_has_results(msg(13, False, AD_LIST, markup=MARKUP)), "numbered ad"

    # not-found / failure texts (early stop for retry) must not hit results
    assert NOT_FOUND_RE.search(NOT_FOUND)
    assert NOT_FOUND_RE.search(ERR)
    assert NOT_FOUND_RE.search(LIMITED)
    assert NOT_FOUND_RE.search("Nothing was found for your query")
    assert NOT_FOUND_RE.search("🔍 `Frequent - Alpha State` I found nothing 😔")
    assert not NOT_FOUND_RE.search(FOUND_RU)
    assert not NOT_FOUND_RE.search(UPLOADED)

    # report snippet drops the echoed query line
    assert reply_text_snippet(msg(1, False, NOT_FOUND)) == "Ничего не нашлось 😔"
    assert reply_text_snippet(msg(2, False, "")) == "(no text)"

    # grouping
    reqs = group_requests(
        [msg(1, True, "Солова - вместе"), msg(2, False, FOUND_RU, markup=MARKUP)]
    )
    assert len(reqs) == 1 and reqs[0].found and reqs[0].replies == 1, reqs

    reqs = group_requests(
        [
            msg(1, True, "Gysnoize - run that bass"),
            msg(2, False, NOT_FOUND, markup=MARKUP),
        ]
    )
    assert len(reqs) == 1 and not reqs[0].found, reqs
    assert reqs[0].snippet == "Ничего не нашлось 😔", reqs[0]

    # /commands are not requests; their replies are not attributed
    reqs = group_requests(
        [
            msg(1, True, "/start"),
            msg(2, False, "Hi! Just send me an artist", markup=MARKUP),
            msg(3, True, "/help"),
            msg(4, False, HELP),
            msg(5, True, "Солова - вместе"),
            msg(6, False, FOUND_RU, markup=MARKUP),
        ]
    )
    assert len(reqs) == 1 and reqs[0].found and reqs[0].replies == 1, reqs

    # a /N pick closes the request window: the picked audio is not its reply
    reqs = group_requests(
        [
            msg(1, True, "q1"),
            msg(2, False, FOUND_RU, markup=MARKUP),
            msg(3, True, "/1"),
            msg(4, False, "", audio=True),
        ]
    )
    assert len(reqs) == 1 and reqs[0].found and reqs[0].replies == 1, reqs

    # audio right after the query (button click) => found
    reqs = group_requests([msg(1, True, "q1"), msg(2, False, "", audio=True)])
    assert reqs[0].found, reqs

    # ad before the answer, several result pages => found
    reqs = group_requests(
        [
            msg(1, True, "q1"),
            msg(2, False, AD, markup=MARKUP),
            msg(3, False, FOUND_EN, markup=MARKUP),
        ]
    )
    assert reqs[0].found and reqs[0].replies == 2, reqs

    # 'nothing found' first, then results after a filter button click => found
    reqs = group_requests(
        [
            msg(1, True, "q1"),
            msg(2, False, NOT_FOUND, markup=MARKUP),
            msg(3, False, FOUND_RU2, markup=MARKUP),
        ]
    )
    assert reqs[0].found, reqs

    # no reply at all => not found; error reply => not found
    reqs = group_requests(
        [
            msg(1, True, "Xanax"),
            msg(2, True, "what so not - better"),
            msg(3, False, ERR),
        ]
    )
    assert len(reqs) == 2, reqs
    assert not reqs[0].found and reqs[0].replies == 0, reqs[0]
    assert not reqs[1].found and reqs[1].replies == 1, reqs[1]

    # my audio upload is not a request and closes the previous window
    reqs = group_requests(
        [msg(1, True, "q1"), msg(2, True, "", audio=True), msg(3, False, UPLOADED)]
    )
    assert len(reqs) == 1 and reqs[0].replies == 0, reqs

    # orphan bot messages before the first request are dropped
    reqs = group_requests([msg(1, False, AD, markup=MARKUP), msg(2, True, "q1")])
    assert len(reqs) == 1 and reqs[0].replies == 0, reqs

    # dedupe: same query (case/whitespace-insensitive) -> one entry
    reqs = group_requests(
        [
            msg(1, True, "what so not - better"),
            msg(2, False, ERR),
            msg(3, True, "What  So Not - better"),
            msg(4, False, ERR),
            msg(5, True, "Xanax"),
        ]
    )
    dd = dedupe_queries(reqs)
    assert [r.text for r in dd] == ["what so not - better", "Xanax"], dd

    # retry report preview
    s = results_summary([msg(1, False, FOUND_RU, markup=MARKUP)])
    assert s == "Результаты 1-1 из 1: 1. Солова – вместе 2:33 6.0M 326k", s
    s = results_summary([msg(1, False, FOUND_RU2, markup=MARKUP)])
    assert s.startswith("Результаты 1-4 из 4: 1. Loc Dog – Муза 3:58"), s
    assert results_summary([msg(1, False, "", audio=True)]) == "audio"
    s = results_summary([msg(1, False, FOUND_NEW, markup=MARKUP)])
    assert s == "3 result(s): 1. Mɪʏᴀɢɪ – Sᴀᴍᴀʏᴀ Sᴀᴍᴀʏᴀ ☔︎ 4:51 8.9M 256k", s
    s = results_summary([msg(1, False, FOUND_OLD, markup=MARKUP)])
    assert s.startswith("Results 1-6 of 44: /1 Валентин Стрыкало – Наше Лето"), s

    # scan window: [since, until), until defaults to "now" (= None)
    since = datetime(2026, 11, 1).astimezone()  # what the parser returns
    until = datetime(2026, 11, 20, 15, 30).astimezone()
    assert parse_until("now") is None and parse_until(" NOW ") is None
    assert parse_since("2026-11-01") == since
    assert parse_until("2026-11-20T15:30") == until
    assert fmt_window(since, None) == "since 2026-11-01"
    assert fmt_window(since, until) == (
        "from 2026-11-01 until 2026-11-20 15:30 (exclusive)"
    )
    assert default_out_name(since, None) == "not_found_2026-11-01.txt"
    assert (
        default_out_name(since, until) == "not_found_2026-11-01_to_2026-11-20_1530.txt"
    )

    # fetch_dialog: [since, until) window on a newest-first stream
    utc = timezone.utc

    def d(day, hour=0, minute=0):
        return datetime(2026, 11, day, hour, minute, tzinfo=utc)

    class FakeClient:
        def __init__(self, msgs):
            self.msgs = msgs  # newest-first, like Telegram
            self.offset_dates = []

        async def iter_messages(self, entity, offset_date=None, **kw):
            self.offset_dates.append(offset_date)
            for m in self.msgs:
                yield m

    stream = [
        pytypes.SimpleNamespace(id=i, date=dt)
        for i, dt in [
            (6, d(24)),
            (5, d(20)),  # == until: skipped even if the server returns it
            (4, d(19, 23, 59)),
            (3, d(10)),
            (2, d(1)),  # == since: kept
            (1, d(1) - timedelta(minutes=1)),  # older than since: stop
        ]
    ]
    win_since, win_until = d(1), d(20)

    fc = FakeClient(stream)
    got = await fetch_dialog(fc, "bot", win_since, win_until)
    assert [m.id for m in got] == [2, 3, 4], [m.id for m in got]  # oldest-first
    assert fc.offset_dates == [win_until], fc.offset_dates  # fresh ones not requested

    fc = FakeClient(stream)
    got = await fetch_dialog(fc, "bot", win_since)  # until=None: up to now
    assert [m.id for m in got] == [2, 3, 4, 5, 6], [m.id for m in got]
    assert fc.offset_dates[0] > win_until, fc.offset_dates

    fc = FakeClient(stream)
    got = await fetch_dialog(fc, "bot", win_since, d(10, 12))  # datetime bound
    assert [m.id for m in got] == [2, 3], [m.id for m in got]
    print("selftest OK: grouping, reply evaluation and scan window passed")


# ----------------------------------------------------------------------------
# CLI / main
# ----------------------------------------------------------------------------


def die(msg: str) -> None:
    print("ERROR: %s" % msg, file=sys.stderr)
    sys.exit(1)


def parse_dt(value: str, label: str) -> datetime:
    """argparse type: 'YYYY-MM-DD' or an ISO datetime (naive = local time)."""
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "%s must be a date in YYYY-MM-DD (or ISO datetime) format, got: %r"
            % (label, value)
        )
    if dt.tzinfo is None:
        dt = dt.astimezone()  # naive date = local midnight
    return dt


def parse_since(value: str) -> datetime:
    return parse_dt(value, "since")


def parse_until(value: str) -> Optional[datetime]:
    """Same as parse_since; the literal 'now' means 'no upper bound'."""
    if value.strip().lower() == "now":
        return None
    return parse_dt(value, "until")


def parse_args() -> argparse.Namespace:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--chat",
        default=DEFAULT_BOT,
        help="bot username to work with (default: %s)" % DEFAULT_BOT,
    )
    common.add_argument(
        "--api-id", help="telegram api_id (else TELEGRAM_API_ID env or prompt)"
    )
    common.add_argument(
        "--api-hash", help="telegram api_hash (else TELEGRAM_API_HASH env or prompt)"
    )
    common.add_argument(
        "--phone", help="phone number for login (else prompted if needed)"
    )
    common.add_argument(
        "--qr",
        action="store_true",
        help="login by scanning a QR code in the terminal (no phone/code input)",
    )
    common.add_argument(
        "--session", default="user", help="session file name (default: user)"
    )

    p = argparse.ArgumentParser(
        description="Recheck not-found tracks from your dialog with @vkmusic_bot "
        "(phase 1: scan the dialog for not-found requests; phase 2: retry "
        "queries from a list file and shrink it).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="examples:\n"
        "  tg_vk_musicbot_retry.py scan 2026-11-01 --out not_found.txt\n"
        "  tg_vk_musicbot_retry.py scan 2026-11-01 --until 2026-11-20\n"
        "  tg_vk_musicbot_retry.py retry not_found.txt --offset 0 --limit 20\n"
        "  tg_vk_musicbot_retry.py --selftest",
    )
    p.add_argument(
        "--selftest",
        action="store_true",
        help="run offline logic self-test and exit",
    )
    sub = p.add_subparsers(dest="phase")

    scan_p = sub.add_parser(
        "scan",
        parents=[common],
        help="phase 1: collect not-found requests in a date window",
    )
    scan_p.add_argument(
        "since",
        type=parse_since,
        help="date to start rescan from, YYYY-MM-DD (or ISO datetime)",
    )
    scan_p.add_argument(
        "--until",
        "--to",
        dest="until",
        type=parse_until,
        default=None,
        metavar="DATE|now",
        help="upper bound of the window, YYYY-MM-DD (or ISO datetime): messages "
        "sent at/after it are not checked, so only [since, until) is scanned. "
        "Default: now",
    )
    scan_p.add_argument(
        "--out",
        default=None,
        help="output file for the not-found list (default: not_found_<since>.txt, "
        "or not_found_<since>_to_<until>.txt when --until is given)",
    )

    retry_p = sub.add_parser(
        "retry",
        parents=[common],
        help="phase 2: retry queries from a list file, remove re-found ones",
    )
    retry_p.add_argument("file", help="file with the not-found track list")
    retry_p.add_argument(
        "--offset",
        type=int,
        default=0,
        help="index of the first list line to retry (default: 0)",
    )
    retry_p.add_argument(
        "--limit",
        type=int,
        default=None,
        help="how many list lines to retry (default: all from offset)",
    )
    retry_p.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="max seconds to wait for the bot reply per query (default: 60)",
    )
    retry_p.add_argument(
        "--delay",
        type=float,
        default=2.0,
        metavar="SECONDS",
        help="wait between requests in seconds (default: 2.0; 0 = no wait)",
    )
    return p.parse_args()


async def start_client(args) -> "TelegramClient":
    if not TELETHON_AVAILABLE:
        die("telethon is not installed:  pip install telethon")
    api_id, api_hash = resolve_creds(args)

    used_string_session = bool(os.getenv("TELEGRAM_SESSION_STRING"))
    if used_string_session:
        client = TelegramClient(
            StringSession(os.environ["TELEGRAM_SESSION_STRING"]), api_id, api_hash
        )
    else:
        client = TelegramClient(args.session, api_id, api_hash)
    client.flood_sleep_threshold = 60  # auto-sleep on small FloodWaits

    if args.qr:
        await client.connect()
        if not await client.is_user_authorized():
            await qr_login_flow(client)
    else:
        await client.start(phone=resolve_phone(args))
    if not used_string_session:
        chmod_session(args.session)
    return client


async def main() -> None:
    args = parse_args()

    if args.selftest:
        await run_selftest()
        return
    if not args.phase:
        die(
            "usage: tg_vk_musicbot_retry.py scan SINCE [--until DATE] | "
            "retry FILE   (or --selftest)"
        )

    # validate before connecting: fail fast on a bad window / slice
    if args.phase == "scan":
        if args.until is not None and args.until <= args.since:
            die(
                "--until must be later than the start date (got %s)"
                % fmt_window(args.since, args.until)
            )
    else:
        if args.offset < 0:
            die("--offset must be >= 0")
        if args.limit is not None and args.limit < 1:
            die("--limit must be >= 1")
        if args.delay < 0:
            die("--delay must be >= 0 seconds")

    client = await start_client(args)
    me = await client.get_me()
    print("Authorized as: %s" % display(me))

    bot = await client.get_entity(args.chat)
    print("Bot:     %s" % display(bot))
    print("-" * 72)

    if args.phase == "scan":
        out_path = args.out or default_out_name(args.since, args.until)
        await phase_scan(client, bot, args.since, args.until, out_path)
    else:
        await phase_retry(
            client, bot, args.file, args.offset, args.limit, args.timeout, args.delay
        )

    await client.disconnect()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nInterrupted by user.")
