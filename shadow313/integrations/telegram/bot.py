# ruff: noqa: S310
"""
shadow313.integrations.telegram.bot
────────────────────────────────────
Shadow313 NEXUS Telegram Alert Bot

Sends 313-BIND security alerts, Ghost-Watch events, and VSAT findings
to a Telegram chat. Runs as a lightweight asyncio service inside Docker.

Environment variables (set in docker-compose.yml or .env):
  TELEGRAM_BOT_TOKEN      — Bot token from @BotFather
  TELEGRAM_CHAT_ID        — Target chat/channel ID (e.g. -1001234567890)
  SHADOW313_API_URL        — FastAPI event bus (default: http://shadow313-api:8313)
  SHADOW313_AI_BACKEND     — ollama | openai | gateway | disabled
  SHADOW313_AI_ENDPOINT    — Optional custom OpenAI-compatible endpoint
  SHADOW313_AI_MODEL       — Model name for the selected backend
  TELEGRAM_MIN_SEVERITY   — Minimum severity: LOW|MEDIUM|HIGH|CRITICAL (default: HIGH)
  TELEGRAM_POLL_INTERVAL  — Seconds between polls (default: 2)

Quick start:
  1. Message @BotFather → /newbot → copy token
  2. Add bot to your channel, get chat ID via @userinfobot
  3. Set TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID, and SHADOW313_API_KEY in .env
  4. docker compose up -d
  5. docker compose --profile telegram up -d telegram-bot
  6. The bot polls authenticated ShiatoAli SOC alerts; event ingestion must be active.
"""

from __future__ import annotations

import asyncio
import datetime
import html
import json
import logging
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

logger = logging.getLogger("shadow313.telegram")

BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")
API_URL = os.getenv("SHADOW313_API_URL", "http://shadow313-api:8313")
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://ollama:11434").strip()
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "matarmohamad313/shadow313-nexus")
AI_BACKEND = os.getenv("SHADOW313_AI_BACKEND", "ollama").strip().lower()


def _resolve_ai_endpoint(backend: str, shared_endpoint: str, ollama_url: str) -> str:
    """Use the host Ollama URL only for Ollama; never leak it into cloud providers."""
    shared = shared_endpoint.strip()
    local_ollama_defaults = {"http://localhost:11434", "http://ollama:11434"}
    if backend == "ollama" and (not shared or shared.rstrip("/") in local_ollama_defaults):
        return ollama_url
    return shared


AI_ENDPOINT = _resolve_ai_endpoint(
    AI_BACKEND,
    os.getenv("SHADOW313_AI_ENDPOINT", ""),
    OLLAMA_URL,
)
AI_MODEL = os.getenv("SHADOW313_AI_MODEL", OLLAMA_MODEL)
PROCESSED_ALERT_IDS: set[str] = set()
PROCESSED_ALERT_TIMESTAMPS: dict[str, float] = {}
CHAT_SESSIONS: dict[str, str] = {}
STATE_PATH = Path(
    os.getenv(
        "TELEGRAM_STATE_PATH",
        "/home/shadow313/.shadow313/telegram-state.json",
    )
).expanduser()
try:
    INITIAL_LOOKBACK_SECONDS = max(0, int(os.getenv("TELEGRAM_INITIAL_LOOKBACK_SECONDS", "900")))
except ValueError:
    INITIAL_LOOKBACK_SECONDS = 900
EVENT_PROVIDER_WARNED = False
MIN_SEVERITY = os.getenv("TELEGRAM_MIN_SEVERITY", "HIGH").upper()
POLL_INTERVAL = int(os.getenv("TELEGRAM_POLL_INTERVAL", "2"))

SEVERITY_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
SEVERITY_EMOJI = {"LOW": "🔵", "MEDIUM": "🟡", "HIGH": "🟠", "CRITICAL": "🔴"}
TELEGRAM_API = f"https://api.telegram.org/bot{BOT_TOKEN}"


def _tg_request(method: str, payload: dict) -> dict | None:
    if not BOT_TOKEN:
        logger.warning("TELEGRAM_BOT_TOKEN not set")
        return None
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/{method}"
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310  # nosec B310
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        logger.error("Telegram API %s: %s", e.code, e.read().decode())
        return None
    except Exception as e:
        logger.error("Telegram request failed: %s", e)
        return None


def _ai_engine():
    """Build the same configured AI engine used by the main Python API."""
    from shadow313.core.ai_engine import AIEngine

    return AIEngine(
        {
            "backend": AI_BACKEND,
            "model": AI_MODEL,
            "endpoint": AI_ENDPOINT,
            "timeout": 120,
        }
    )


def _ai_generate(prompt: str) -> str:
    engine = _ai_engine()
    if not engine.is_available():
        raise RuntimeError(f"{engine.backend} is unavailable or missing provider credentials")
    answer = engine.chat(
        prompt,
        system_prompt=(
            "You are Shadow313 NEXUS, a defensive security analysis assistant. "
            "Give concise, evidence-based guidance and flag uncertainty."
        ),
    )
    if answer.startswith("[AI error"):
        raise RuntimeError("Configured AI provider request failed")
    return answer


def _authorized(chat_id: object) -> bool:
    return str(chat_id) == str(CHAT_ID)


_COMMAND_TASKS: set[asyncio.Task[None]] = set()
_MAX_COMMAND_TASKS = 4


async def _dispatch_update(update: dict) -> None:
    """Keep slow AI/provider commands off the alert-polling event loop."""
    message = update.get("message") or update.get("edited_message") or {}
    chat_id = (message.get("chat") or {}).get("id")
    if not _authorized(chat_id):
        return
    if len(_COMMAND_TASKS) >= _MAX_COMMAND_TASKS:
        logger.warning("Dropping Telegram command: command worker limit reached")
        return
    task = asyncio.create_task(asyncio.to_thread(_handle_update, update))
    _COMMAND_TASKS.add(task)
    task.add_done_callback(_COMMAND_TASKS.discard)


def _send_command_reply(chat_id: object, text: str) -> None:
    result = send_message(text, chat_id=chat_id)
    if not result or not result.get("ok"):
        logger.warning("Failed to reply to Telegram command")


def _api_get(path: str, params: dict[str, object] | None = None) -> dict:
    """Fetch one authenticated, read-only API endpoint for Telegram commands."""
    key = os.environ.get("SHADOW313_API_KEY", "")
    if not key:
        raise RuntimeError("SHADOW313_API_KEY is not configured")
    query = urllib.parse.urlencode(params or {})
    url = f"{API_URL.rstrip('/')}{path}" + (f"?{query}" if query else "")
    req = urllib.request.Request(url, headers={"Accept": "application/json", "X-API-Key": key})
    with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310  # nosec B310
        data = json.loads(resp.read())
    if not isinstance(data, dict):
        raise RuntimeError("API returned an invalid response")
    return data


def _api_post(path: str, payload: dict) -> dict:
    """Send an authenticated JSON request to the local Shadow313 API."""
    key = os.environ.get("SHADOW313_API_KEY", "")
    if not key:
        raise RuntimeError("SHADOW313_API_KEY is not configured")
    request = urllib.request.Request(
        f"{API_URL.rstrip('/')}/{path.lstrip('/')}",
        data=json.dumps(payload).encode(),
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-API-Key": key,
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=15) as response:  # noqa: S310  # nosec B310
        data = json.loads(response.read())
    if not isinstance(data, dict):
        raise RuntimeError("API returned an invalid response")
    return data


def _format_records(title: str, items: list[dict], fields: tuple[str, ...]) -> str:
    if not items:
        return f"<b>{title}</b>\nNo records found."
    lines = [f"<b>{title}</b>"]
    for item in items[:10]:
        values = [str(item.get(field, "")) for field in fields if item.get(field) not in (None, "")]
        lines.append("• " + html.escape(" | ".join(values) or "(empty record)"))
    return "\n".join(lines)


def _handle_update(update: dict) -> None:
    message = update.get("message") or update.get("edited_message") or {}
    chat = message.get("chat", {})
    chat_id = chat.get("id")
    text = str(message.get("text", "")).strip()
    if not text or not _authorized(chat_id):
        return

    head, _, argument = text.partition(" ")
    command = head.split("@", 1)[0].lower()
    argument = argument.strip()

    if command == "/help":
        _send_command_reply(
            chat_id,
            "<b>Shadow313 NEXUS commands</b>\n"
            "/start — initialize a session\n"
            "/status — system posture, API, and AI health\n"
            "/scan &lt;domain&gt; — passive DNS reconnaissance\n"
            "/detect &lt;text&gt; — detect threats in text\n"
            "/bind &lt;text&gt; — create an explicitly unsigned demo receipt\n"
            "/models — list Ollama models\n"
            "/help — show all commands\n"
            "Optional: /alerts, /cases, /events [1-10], /ask &lt;question&gt;",
        )
    elif command == "/start":
        session_id = str(uuid.uuid4())
        CHAT_SESSIONS[str(chat_id)] = session_id
        _send_command_reply(
            chat_id,
            "⬡ <b>Shadow313 NEXUS session initialized</b>\n"
            f"Session: <code>{session_id}</code>\n"
            "Session is held in bot memory and resets if the bot restarts. Use /help.",
        )
    elif command == "/status":
        try:
            api = _api_get("/health")
            api_state = html.escape(str(api.get("status", "unknown")))
        except Exception as exc:
            api_state = f"unavailable ({html.escape(str(exc))})"
        try:
            engine = _ai_engine()
            if not engine.is_available():
                raise RuntimeError("backend unavailable or provider credentials missing")
            if engine.backend == "ollama":
                models = ", ".join(engine.list_models()) or "none"
                ai_state = f"Ollama online; models: {html.escape(models)}"
            else:
                ai_state = f"{html.escape(engine.backend)} credentials configured"
        except Exception as exc:
            ai_state = f"unavailable ({html.escape(str(exc))})"
        session = html.escape(CHAT_SESSIONS.get(str(chat_id), "not initialized; use /start"))
        _send_command_reply(
            chat_id,
            f"<b>Shadow313 NEXUS status</b>\nAPI: <code>{api_state}</code>\n"
            f"AI: <code>{ai_state}</code>\nSession: <code>{session}</code>",
        )
    elif command == "/models":
        try:
            engine = _ai_engine()
            if engine.backend != "ollama":
                raise RuntimeError("/models requires the Ollama backend")
            models = engine.list_models()
            listing = (
                "\n".join("• " + html.escape(name) for name in models) or "No Ollama models found."
            )
            _send_command_reply(chat_id, f"<b>Ollama models</b>\n{listing}"[:3900])
        except Exception as exc:
            _send_command_reply(
                chat_id,
                f"Model list unavailable: <code>{html.escape(str(exc))}</code>",
            )
    elif command == "/scan":
        if not argument:
            _send_command_reply(chat_id, "Usage: /scan &lt;domain&gt; — passive DNS only")
            return
        parsed = urllib.parse.urlsplit(argument if "://" in argument else f"//{argument}")
        target = parsed.hostname
        if not target or parsed.username or parsed.password:
            _send_command_reply(chat_id, "Provide a valid domain or hostname without credentials.")
            return
        try:
            from shadow313.modules.recon.dns_enum import DNSEnumerator

            records = DNSEnumerator(target).resolve()
            if not records:
                detail = "No DNS records resolved."
            else:
                detail = "\n".join(
                    f"<b>{html.escape(kind)}:</b> {html.escape(', '.join(values))}"
                    for kind, values in records.items()
                )
            _send_command_reply(
                chat_id,
                f"<b>Passive DNS recon: {html.escape(target)}</b>\n{detail}"[:3900],
            )
        except Exception as exc:
            _send_command_reply(chat_id, f"Recon failed: <code>{html.escape(str(exc))}</code>")
    elif command == "/detect":
        if not argument:
            _send_command_reply(chat_id, "Usage: /detect &lt;text to analyze&gt;")
            return
        try:
            result = _api_post(
                "/api/detect",
                {"event": {"source": "telegram", "message": argument[:4000]}, "detectors": ["all"]},
            )
            rendered = html.escape(json.dumps(result, indent=2)[:3500])
            _send_command_reply(
                chat_id,
                f"<b>Shadow313 detection results</b>\n<code>{rendered}</code>",
            )
        except Exception as exc:
            _send_command_reply(
                chat_id,
                f"Detection unavailable: <code>{html.escape(str(exc))}</code>",
            )
    elif command == "/bind":
        if not argument:
            _send_command_reply(chat_id, "Usage: /bind &lt;text to bind&gt;")
            return
        try:
            active_session_id = CHAT_SESSIONS.get(str(chat_id))
            receipt = _api_post(
                "/api/bind/create",
                {
                    "payload": {"source": "telegram", "text": argument[:4000]},
                    "metadata": (
                        {"session_id": active_session_id}
                        if active_session_id
                        else {"source": "telegram"}
                    ),
                },
            )
            algorithm = html.escape(str(receipt.get("signature_algorithm", "unknown")))
            bind_id = html.escape(str(receipt.get("bind_id", "unknown")))
            _send_command_reply(
                chat_id,
                "<b>313-BIND demo receipt created</b>\n"
                f"Bind ID: <code>{bind_id}</code>\n"
                f"Algorithm: <code>{algorithm}</code>\n"
                "<i>Unsigned demo receipt; not a cryptographic signature or trusted timestamp.</i>",
            )
        except Exception as exc:
            _send_command_reply(chat_id, f"Detection unavailable: <code>{html.escape(str(exc))}</code>")
    elif command == "/bind":
        if not argument:
            _send_command_reply(chat_id, "Usage: /bind &lt;text to bind&gt;")
            return
        try:
            session_id = CHAT_SESSIONS.get(str(chat_id))
            receipt = _api_post(
                "api/bind/create",
                {
                    "payload": {"source": "telegram", "text": argument[:4000]},
                    "metadata": {"session_id": session_id} if session_id else {"source": "telegram"},
                },
            )
            disclaimer = "UNSIGNED DEMO RECEIPT; not a cryptographic signature."
            _send_command_reply(
                chat_id,
                f"Receipt creation failed: <code>{html.escape(str(exc))}</code>",
            )
    elif command == "/ask":
        if not argument:
            _send_command_reply(chat_id, "Usage: /ask &lt;question&gt;")
            return
        try:
            answer = _ai_generate(
                "You are Shadow313 NEXUS, a defensive security analysis assistant. "
                "Give concise, evidence-based guidance and flag uncertainty.\n\n" + argument[:4000]
            )
            _send_command_reply(chat_id, html.escape(answer[:3900]))
        except Exception as exc:
            _send_command_reply(
                chat_id,
                f"Shadow313 AI request failed: <code>{html.escape(str(exc))}</code>",
            )
    elif command in {"/alerts", "/cases", "/events"}:
        try:
            limit = int(argument) if argument else 5
            if not 1 <= limit <= 10:
                raise ValueError("limit must be between 1 and 10")
            if command == "/alerts":
                data = _api_get("/api/shiatoali/alerts", {"limit": limit, "order": "desc"})
                rendered_records = _format_records(
                    "Recent alerts",
                    data.get("items", []),
                    ("severity", "title", "host", "technique", "created_at"),
                )
            elif command == "/cases":
                data = _api_get("/api/shiatoali/cases", {"limit": limit})
                rendered_records = _format_records(
                    "Recent cases",
                    data.get("items", []),
                    ("status", "priority", "title", "case_id"),
                )
            else:
                data = _api_get("/api/shiatoali/events", {"limit": limit})
                rendered_records = _format_records(
                    "Recent events",
                    data.get("items", []),
                    ("severity", "event_type", "host", "message", "timestamp"),
                )
            _send_command_reply(chat_id, rendered_records[:3900])
        except (ValueError, TypeError) as exc:
            _send_command_reply(chat_id, f"Usage: {command} [1-10] — {html.escape(str(exc))}")
        except Exception as exc:
            _send_command_reply(
                chat_id,
                f"Could not load data: <code>{html.escape(str(exc))}</code>",
            )
    elif command.startswith("/"):
        _send_command_reply(chat_id, "Unknown command. Use /help.")


def _fetch_updates(offset: int) -> list[dict]:
    result = _tg_request(
        "getUpdates",
        {"offset": offset, "timeout": 1, "allowed_updates": ["message"]},
    )
    return result.get("result", []) if result and result.get("ok") else []


def send_message(text: str, parse_mode: str = "HTML", chat_id: object = None) -> dict | None:
    destination = CHAT_ID if chat_id is None else chat_id
    if not destination:
        logger.warning("Telegram chat ID not set")
        return None
    return _tg_request(
        "sendMessage",
        {
            "chat_id": destination,
            "text": text,
            "parse_mode": parse_mode,
            "disable_web_page_preview": True,
        },
    )


def send_alert(event: dict) -> bool:
    severity = str(event.get("severity", "UNKNOWN")).upper()
    emoji = SEVERITY_EMOJI.get(severity, "⚪")
    source = event.get("source", event.get("module", "NEXUS"))
    message = event.get("message", event.get("msg", str(event)))
    ts = event.get("timestamp", datetime.datetime.now(datetime.UTC).isoformat())
    bind_id = event.get("bind_id", "")
    technique = event.get("technique", event.get("tid", ""))

    lines = [
        f"{emoji} <b>Shadow313 NEXUS — {severity}</b>",
        f"<code>[{str(ts)[:19]}]</code>",
        "",
        f"<b>Source:</b> {html.escape(str(source))}",
        f"<b>Alert:</b> {html.escape(str(message))}",
    ]
    if technique:
        lines.append(f"<b>ATT&amp;CK:</b> <code>{html.escape(str(technique))}</code>")
    if bind_id:
        lines.append(f"<b>313-BIND:</b> <code>{html.escape(str(bind_id))}</code>")

    result = send_message("\n".join(lines))
    if result and result.get("ok"):
        logger.info("Alert sent: %s — %s", severity, str(message)[:60])
        return True
    logger.warning("Failed to send alert: %s", str(message)[:60])
    return False


def _fetch_events(since_ts: float) -> list[dict]:
    """Fetch all new ShiatoAli alerts across API pages, oldest first."""
    global EVENT_PROVIDER_WARNED
    if not API_URL:
        return []
    parsed_api_url = urllib.parse.urlsplit(API_URL)
    if parsed_api_url.scheme not in {"http", "https"} or not parsed_api_url.hostname:
        logger.warning("Alert polling disabled: SHADOW313_API_URL must be an HTTP(S) URL")
        return []
    key = os.environ.get("SHADOW313_API_KEY", "")
    if not key:
        if not EVENT_PROVIDER_WARNED:
            logger.warning("Alert polling disabled: configure SHADOW313_API_KEY")
            EVENT_PROVIDER_WARNED = True
        return []

    items: list[dict] = []
    page_size = 500
    max_pages = 20
    try:
        for page in range(max_pages):
            cursor = datetime.datetime.fromtimestamp(since_ts, datetime.UTC).isoformat()
            query = urllib.parse.urlencode(
                {
                    "limit": page_size,
                    "offset": page * page_size,
                    "since": cursor,
                    "order": "asc",
                }
            )
            url = f"{API_URL.rstrip('/')}/api/shiatoali/alerts?{query}"
            req = urllib.request.Request(
                url,
                headers={"Accept": "application/json", "X-API-Key": key},
            )
            with urllib.request.urlopen(req, timeout=8) as resp:  # noqa: S310  # nosec B310
                data = json.loads(resp.read())
            if isinstance(data, dict) and data.get("status") == "unavailable":
                if not EVENT_PROVIDER_WARNED:
                    logger.warning("ShiatoAli alert provider is unavailable")
                    EVENT_PROVIDER_WARNED = True
                return []
            page_items = data.get("items", []) if isinstance(data, dict) else []
            if not isinstance(page_items, list):
                logger.warning("ShiatoAli alert API returned an invalid items payload")
                return []
            items.extend(item for item in page_items if isinstance(item, dict))
            if len(page_items) < page_size:
                break
        else:
            logger.warning(
                "ShiatoAli alert backlog exceeded %s pages; "
                "remaining alerts will be polled next cycle",
                max_pages,
            )

        events = []
        for alert in items:
            alert_id = str(alert.get("alert_id", ""))
            created_at = str(alert.get("created_at", ""))
            try:
                created = datetime.datetime.fromisoformat(created_at.replace("Z", "+00:00"))
                if created.tzinfo is None:
                    created = created.replace(tzinfo=datetime.UTC)
                created_unix = created.timestamp()
            except ValueError:
                logger.warning("Skipping ShiatoAli alert with invalid timestamp: %s", alert_id)
                continue
            if created_unix < since_ts or (alert_id and alert_id in PROCESSED_ALERT_IDS):
                continue
            host = str(alert.get("host") or "unknown host")
            title = str(alert.get("title") or "Security alert")
            events.append(
                {
                    "id": alert_id,
                    "alert_id": alert_id,
                    "severity": str(alert.get("severity", "LOW")).upper(),
                    "source": "ShiatoAli SOC",
                    "message": f"{title} on {host} (risk {alert.get('risk_score', 'n/a')})",
                    "timestamp": created_at,
                    "timestamp_unix": created_unix,
                    "technique": alert.get("technique", ""),
                    "host": host,
                }
            )
        events.sort(key=lambda event: (event["timestamp_unix"], event["alert_id"]))
        return events
    except Exception as exc:
        logger.debug("ShiatoAli alert poll failed (API may be starting): %s", exc)
        return []


def _advance_alert_cursor(since_ts: float) -> float:
    """Advance only after successful delivery, retaining IDs tied to the cursor."""
    global PROCESSED_ALERT_IDS, PROCESSED_ALERT_TIMESTAMPS
    if not PROCESSED_ALERT_TIMESTAMPS:
        return since_ts
    latest = max(PROCESSED_ALERT_TIMESTAMPS.values())
    if latest <= since_ts:
        return since_ts
    PROCESSED_ALERT_TIMESTAMPS = {
        alert_id: timestamp
        for alert_id, timestamp in PROCESSED_ALERT_TIMESTAMPS.items()
        if timestamp == latest
    }
    PROCESSED_ALERT_IDS = set(PROCESSED_ALERT_TIMESTAMPS)
    return latest


def _load_delivery_state() -> tuple[float, set[str], dict[str, float]]:
    """Restore the delivery cursor so bot restarts do not skip SOC alerts."""
    try:
        state = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        since_ts = float(state["since_ts"])
        timestamps = {
            str(alert_id): float(timestamp)
            for alert_id, timestamp in state.get("processed_alert_timestamps", {}).items()
        }
        processed_ids = {
            str(alert_id) for alert_id in state.get("processed_alert_ids", []) if alert_id
        }
        processed_ids.update(timestamps)
        return since_ts, processed_ids, timestamps
    except FileNotFoundError:
        return time.time() - INITIAL_LOOKBACK_SECONDS, set(), {}
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        logger.warning("Could not restore Telegram delivery state: %s", exc)
        return time.time() - INITIAL_LOOKBACK_SECONDS, set(), {}


def _save_delivery_state(since_ts: float) -> None:
    """Atomically persist the cursor and IDs already delivered in its batch."""
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    state = {
        "since_ts": since_ts,
        "processed_alert_ids": sorted(PROCESSED_ALERT_IDS),
        "processed_alert_timestamps": PROCESSED_ALERT_TIMESTAMPS,
    }
    temporary_path = STATE_PATH.with_suffix(STATE_PATH.suffix + ".tmp")
    temporary_path.write_text(json.dumps(state), encoding="utf-8")
    os.replace(temporary_path, STATE_PATH)


def _severity_passes(event: dict) -> bool:
    sev = str(event.get("severity", "LOW")).upper()
    return SEVERITY_ORDER.get(sev, 0) >= SEVERITY_ORDER.get(MIN_SEVERITY, 2)


def send_startup_message() -> None:
    text = (
        "⬡ <b>Shadow313 NEXUS Bot Online</b>\n"
        f"<code>{datetime.datetime.now(datetime.UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}</code>\n\n"
        f"Monitoring: <code>{html.escape(API_URL)}</code>\n"
        f"Min severity: <b>{MIN_SEVERITY}</b>\n"
        f"Poll interval: <b>{POLL_INTERVAL}s</b>\n\n"
        "313-BIND · FIPS 205 · Ottawa, ON, Canada"
    )
    send_message(text)


async def run_bot() -> None:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    )
    if not BOT_TOKEN:
        logger.error("TELEGRAM_BOT_TOKEN is not set. Set it in .env or docker-compose.yml")
        return
    if not CHAT_ID:
        logger.error("TELEGRAM_CHAT_ID is not set. Set it in .env or docker-compose.yml")
        return

    logger.info(
        "Shadow313 Telegram Bot starting — min_severity=%s poll=%ss", MIN_SEVERITY, POLL_INTERVAL
    )
    send_startup_message()
    since_ts, saved_ids, saved_timestamps = _load_delivery_state()
    PROCESSED_ALERT_IDS.update(saved_ids)
    PROCESSED_ALERT_TIMESTAMPS.update(saved_timestamps)
    logger.info(
        "Restored Telegram alert cursor; pending IDs at cursor: %s",
        len(PROCESSED_ALERT_IDS),
    )
    update_offset = 0

    while True:
        try:
            for update in _fetch_updates(update_offset):
                update_offset = max(update_offset, int(update.get("update_id", 0)) + 1)
                await _dispatch_update(update)
            events = _fetch_events(since_ts) if API_URL else []
            batch_failed = False
            for event in events:
                alert_id = str(event.get("alert_id") or event.get("id") or "")
                if alert_id and alert_id in PROCESSED_ALERT_IDS:
                    continue
                delivered = not _severity_passes(event) or send_alert(event)
                if delivered and alert_id:
                    PROCESSED_ALERT_IDS.add(alert_id)
                    event_ts = event.get("timestamp_unix")
                    if isinstance(event_ts, (int, float)):
                        PROCESSED_ALERT_TIMESTAMPS[alert_id] = float(event_ts)
                elif not delivered:
                    batch_failed = True
            if events:
                if not batch_failed:
                    since_ts = _advance_alert_cursor(since_ts)
                try:
                    _save_delivery_state(since_ts)
                except OSError as state_error:
                    logger.error("Could not persist Telegram delivery state: %s", state_error)
        except Exception as e:
            logger.error("Polling loop error: %s", e)
        await asyncio.sleep(POLL_INTERVAL)


def main() -> None:
    asyncio.run(run_bot())


if __name__ == "__main__":
    main()
