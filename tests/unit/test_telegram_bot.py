"""Telegram bot integration tests for ShiatoAli alerts and shared AI backends."""

import json
from datetime import datetime, timezone

from shadow313.integrations.telegram import bot


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def read(self):
        return json.dumps(self.payload).encode()


def test_fetch_events_reads_authenticated_shiatoali_alerts(monkeypatch):
    created_at = datetime.now(timezone.utc).isoformat()
    monkeypatch.setattr(bot, "API_URL", "http://shadow313-api:8313")
    monkeypatch.setattr(bot, "EVENT_PROVIDER_WARNED", False)
    monkeypatch.setattr(bot, "PROCESSED_ALERT_IDS", set())
    monkeypatch.setenv("SHADOW313_API_KEY", "test-api-key")
    seen = {}

    def fake_urlopen(request, timeout):
        seen["url"] = request.full_url
        seen["headers"] = {key.lower(): value for key, value in request.headers.items()}
        seen["timeout"] = timeout
        return FakeResponse({
            "items": [{
                "alert_id": "alert-123",
                "title": "Repeated authentication failures",
                "severity": "high",
                "risk_score": 80,
                "technique": "T1110",
                "created_at": created_at,
                "host": "server-01",
            }]
        })

    monkeypatch.setattr(bot.urllib.request, "urlopen", fake_urlopen)
    events = bot._fetch_events(0)

    assert seen["url"] == "http://shadow313-api:8313/api/shiatoali/alerts?limit=500&offset=0&since=1970-01-01T00%3A00%3A00%2B00%3A00&order=asc"
    assert seen["headers"]["x-api-key"] == "test-api-key"
    assert seen["timeout"] == 8
    assert len(events) == 1
    assert events[0]["alert_id"] == "alert-123"
    assert events[0]["source"] == "ShiatoAli SOC"
    assert events[0]["host"] == "server-01"
    assert events[0]["technique"] == "T1110"


def test_fetch_events_skips_processed_and_old_alerts(monkeypatch):
    monkeypatch.setattr(bot, "API_URL", "http://shadow313-api:8313")
    monkeypatch.setattr(bot, "PROCESSED_ALERT_IDS", {"already-sent"})
    monkeypatch.setenv("SHADOW313_API_KEY", "test-api-key")
    created_at = datetime.now(timezone.utc).isoformat()

    monkeypatch.setattr(
        bot.urllib.request,
        "urlopen",
        lambda request, timeout: FakeResponse({
            "items": [
                {"alert_id": "already-sent", "created_at": created_at},
                {"alert_id": "too-old", "created_at": "2020-01-01T00:00:00+00:00"},
            ]
        }),
    )

    cutoff = datetime(2021, 1, 1, tzinfo=timezone.utc).timestamp()
    assert bot._fetch_events(cutoff) == []


def test_telegram_ai_uses_the_configured_gateway(monkeypatch):
    from shadow313.core import ai_engine

    captured = {}

    class FakeAIEngine:
        def __init__(self, config):
            captured["config"] = config
            self.backend = config["backend"]

        def is_available(self):
            return True

        def chat(self, prompt, system_prompt=None):
            captured["prompt"] = prompt
            captured["system_prompt"] = system_prompt
            return "Gateway response"

    monkeypatch.setattr(ai_engine, "AIEngine", FakeAIEngine)
    monkeypatch.setattr(bot, "AI_BACKEND", "gateway")
    monkeypatch.setattr(bot, "AI_ENDPOINT", "https://ai-gateway.vercel.sh/v1")
    monkeypatch.setattr(bot, "AI_MODEL", "provider/model")

    assert bot._ai_generate("Analyze this alert") == "Gateway response"
    assert captured["config"]["backend"] == "gateway"
    assert captured["config"]["model"] == "provider/model"
    assert captured["prompt"] == "Analyze this alert"


def test_send_alert_reports_delivery_result(monkeypatch):
    monkeypatch.setattr(bot, "CHAT_ID", "test-chat")
    monkeypatch.setattr(bot, "send_message", lambda *args, **kwargs: {"ok": True})
    assert bot.send_alert({"severity": "HIGH", "message": "test alert"}) is True

    monkeypatch.setattr(bot, "send_message", lambda *args, **kwargs: None)
    assert bot.send_alert({"severity": "HIGH", "message": "test alert"}) is False


def test_fetch_events_paginates_backlog_and_orders_alerts(monkeypatch):
    from urllib.parse import parse_qs, urlsplit

    monkeypatch.setattr(bot, "API_URL", "http://shadow313-api:8313")
    monkeypatch.setattr(bot, "PROCESSED_ALERT_IDS", set())
    monkeypatch.setenv("SHADOW313_API_KEY", "test-api-key")
    created_at = datetime.now(timezone.utc).isoformat()
    offsets = []

    def fake_urlopen(request, timeout):
        offset = int(parse_qs(urlsplit(request.full_url).query)["offset"][0])
        offsets.append(offset)
        if offset == 0:
            alerts = [
                {"alert_id": f"alert-{index:03}", "created_at": created_at}
                for index in range(500)
            ]
        else:
            alerts = [{"alert_id": "alert-500", "created_at": created_at}]
        return FakeResponse({"items": alerts})

    monkeypatch.setattr(bot.urllib.request, "urlopen", fake_urlopen)
    events = bot._fetch_events(0)

    assert offsets == [0, 500]
    assert len(events) == 501
    assert events[0]["alert_id"] == "alert-000"
    assert events[-1]["alert_id"] == "alert-500"


def test_alert_cursor_keeps_newer_successes_after_older_delivery_retry(monkeypatch):
    monkeypatch.setattr(bot, "PROCESSED_ALERT_IDS", {"older-retry", "newer-success"})
    monkeypatch.setattr(
        bot,
        "PROCESSED_ALERT_TIMESTAMPS",
        {"older-retry": 100.0, "newer-success": 200.0},
    )

    cursor = bot._advance_alert_cursor(50.0)

    assert cursor == 200.0
    assert bot.PROCESSED_ALERT_IDS == {"newer-success"}
    assert bot.PROCESSED_ALERT_TIMESTAMPS == {"newer-success": 200.0}


def test_help_lists_requested_shadow313_commands(monkeypatch):
    monkeypatch.setattr(bot, "CHAT_ID", "42")
    replies = []
    monkeypatch.setattr(bot, "_send_command_reply", lambda chat_id, text: replies.append(text))

    bot._handle_update({"message": {"chat": {"id": 42}, "text": "/help"}})

    assert len(replies) == 1
    for command in ("/start", "/status", "/scan", "/detect", "/bind", "/models", "/help"):
        assert command in replies[0]
    assert "SATExpert" not in replies[0]


def test_start_initializes_authorized_chat_session(monkeypatch):
    monkeypatch.setattr(bot, "CHAT_ID", "42")
    monkeypatch.setattr(bot, "CHAT_SESSIONS", {})
    replies = []
    monkeypatch.setattr(bot, "_send_command_reply", lambda chat_id, text: replies.append(text))

    bot._handle_update({"message": {"chat": {"id": 42}, "text": "/start"}})

    assert bot.CHAT_SESSIONS["42"]
    assert "Shadow313 NEXUS session initialized" in replies[0]


def test_unauthorized_chat_cannot_start_session(monkeypatch):
    monkeypatch.setattr(bot, "CHAT_ID", "42")
    monkeypatch.setattr(bot, "CHAT_SESSIONS", {})
    replies = []
    monkeypatch.setattr(bot, "_send_command_reply", lambda chat_id, text: replies.append(text))

    bot._handle_update({"message": {"chat": {"id": 99}, "text": "/start"}})

    assert not bot.CHAT_SESSIONS
    assert not replies


def test_telegram_api_helpers_include_authentication(monkeypatch):
    import os

    monkeypatch.setenv("SHADOW313_API_KEY", "test-key")
    monkeypatch.setattr(bot, "API_URL", "http://shadow313-api:8313")
    captured = {}

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def read(self):
            return b'{"status":"ok"}'

    def fake_urlopen(request, timeout):
        captured["request"] = request
        captured["timeout"] = timeout
        return Response()

    monkeypatch.setattr(bot.urllib.request, "urlopen", fake_urlopen)
    assert bot._api_post("/api/detect", {"event": {}}) == {"status": "ok"}
    assert captured["request"].get_header("X-api-key") == os.environ["SHADOW313_API_KEY"]
    assert captured["timeout"] == 15


def test_delivery_state_persists_cursor_and_processed_alerts(tmp_path, monkeypatch):
    monkeypatch.setattr(bot, "STATE_PATH", tmp_path / "telegram-state.json")
    monkeypatch.setattr(bot, "PROCESSED_ALERT_IDS", {"alert-001", "alert-002"})
    monkeypatch.setattr(
        bot,
        "PROCESSED_ALERT_TIMESTAMPS",
        {"alert-001": 123.0, "alert-002": 123.0},
    )

    bot._save_delivery_state(120.0)
    cursor, processed_ids, timestamps = bot._load_delivery_state()

    assert cursor == 120.0
    assert processed_ids == {"alert-001", "alert-002"}
    assert timestamps == {"alert-001": 123.0, "alert-002": 123.0}


def test_telegram_package_exports_are_lazy_for_module_entrypoint():
    import sys

    namespace = dict(sys.modules)
    for name in ("shadow313.integrations.telegram", "shadow313.integrations.telegram.bot"):
        sys.modules.pop(name, None)
    try:
        import shadow313.integrations.telegram

        assert "shadow313.integrations.telegram.bot" not in sys.modules
    finally:
        sys.modules.clear()
        sys.modules.update(namespace)


def test_help_lists_all_supported_commands(monkeypatch):
    monkeypatch.setattr(bot, "CHAT_ID", "42")
    replies = []
    monkeypatch.setattr(bot, "_send_command_reply", lambda chat_id, text: replies.append(text))

    bot._handle_update({"message": {"chat": {"id": 42}, "text": "/help"}})

    assert len(replies) == 1
    for command in ("/status", "/models", "/ask", "/alerts", "/cases", "/events"):
        assert command in replies[0]


def test_bot_commands_fetch_alerts_and_escape_response(monkeypatch):
    monkeypatch.setattr(bot, "CHAT_ID", "42")
    monkeypatch.setenv("SHADOW313_API_KEY", "test-key")
    replies = []
    monkeypatch.setattr(bot, "_send_command_reply", lambda chat_id, text: replies.append(text))
    monkeypatch.setattr(bot, "_api_get", lambda path, params: {
        "items": [{"severity": "high", "title": "<script>", "host": "srv", "technique": "T1110"}]
    })

    bot._handle_update({"message": {"chat": {"id": 42}, "text": "/alerts 3"}})

    assert "Recent alerts" in replies[0]
    assert "&lt;script&gt;" in replies[0]
    assert "<script>" not in replies[0]


def test_bot_commands_validate_record_limit(monkeypatch):
    monkeypatch.setattr(bot, "CHAT_ID", "42")
    replies = []
    monkeypatch.setattr(bot, "_send_command_reply", lambda chat_id, text: replies.append(text))

    bot._handle_update({"message": {"chat": {"id": 42}, "text": "/events 11"}})

    assert "Usage" in replies[0]



def test_telegram_ollama_endpoint_is_backend_specific():
    host_ollama = "http://host.docker.internal:11434"
    local_default = "http://ollama:11434"

    assert bot._resolve_ai_endpoint("ollama", local_default, host_ollama) == host_ollama
    assert bot._resolve_ai_endpoint("gateway", local_default, host_ollama) == local_default
    assert bot._resolve_ai_endpoint("gateway", "https://gateway.example/v1", host_ollama) == (
        "https://gateway.example/v1"
    )
    assert bot._resolve_ai_endpoint("disabled", "", host_ollama) == ""


def test_slow_telegram_command_runs_off_polling_loop(monkeypatch):
    import asyncio
    import threading
    import time

    finished = threading.Event()
    monkeypatch.setattr(bot, "CHAT_ID", "42")
    monkeypatch.setattr(bot, "_COMMAND_TASKS", set())

    def slow_handler(update):
        time.sleep(0.15)
        finished.set()

    monkeypatch.setattr(bot, "_handle_update", slow_handler)

    async def scenario():
        started = time.monotonic()
        await bot._dispatch_update({"message": {"chat": {"id": "42"}}})
        assert time.monotonic() - started < 0.05
        await asyncio.sleep(0.2)

    asyncio.run(scenario())
    assert finished.is_set()
