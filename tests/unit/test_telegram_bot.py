"""Telegram bot integration tests for ShiatoAli alerts and shared AI backends."""

from datetime import datetime, timezone

from shadow313.integrations.telegram import bot


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload
        self.status_code = 200

    def json(self):
        return self.payload

    def raise_for_status(self):
        return None


def test_fetch_events_reads_authenticated_shiatoali_alerts(monkeypatch):
    created_at = datetime.now(timezone.utc).isoformat()
    monkeypatch.setattr(bot, "API_URL", "http://shadow313-api:8313")
    monkeypatch.setattr(bot, "EVENT_PROVIDER_WARNED", False)
    monkeypatch.setattr(bot, "PROCESSED_ALERT_IDS", set())
    monkeypatch.setenv("SHADOW313_API_KEY", "test-api-key")
    seen = {}

    def fake_get(url, params, headers, timeout, allow_redirects):
        seen["url"] = url
        seen["params"] = params
        seen["headers"] = {key.lower(): value for key, value in headers.items()}
        seen["timeout"] = timeout
        seen["allow_redirects"] = allow_redirects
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

    monkeypatch.setattr(bot.requests, "get", fake_get)
    events = bot._fetch_events(0)

    assert seen["url"] == "http://shadow313-api:8313/api/shiatoali/alerts"
    assert seen["params"] == {
        "limit": 500,
        "offset": 0,
        "since": "1970-01-01T00:00:00+00:00",
        "order": "asc",
    }
    assert seen["headers"]["x-api-key"] == "test-api-key"
    assert seen["timeout"] == 10
    assert seen["allow_redirects"] is False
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
        bot.requests,
        "get",
        lambda url, params, headers, timeout, allow_redirects: FakeResponse({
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
    monkeypatch.setattr(bot, "AI_ENDPOINT", "https://ai-gateway.example.invalid/v1")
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
    monkeypatch.setattr(bot, "API_URL", "http://shadow313-api:8313")
    monkeypatch.setattr(bot, "PROCESSED_ALERT_IDS", set())
    monkeypatch.setenv("SHADOW313_API_KEY", "test-api-key")
    created_at = datetime.now(timezone.utc).isoformat()
    offsets = []

    def fake_get(url, params, headers, timeout, allow_redirects):
        offsets.append(params["offset"])
        if params["offset"] == 0:
            alerts = [
                {"alert_id": f"alert-{index:03}", "created_at": created_at}
                for index in range(500)
            ]
        else:
            alerts = [{"alert_id": "alert-500", "created_at": created_at}]
        return FakeResponse({"items": alerts})

    monkeypatch.setattr(bot.requests, "get", fake_get)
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
    monkeypatch.setenv("SHADOW313_API_KEY", "test-key")
    monkeypatch.setattr(bot, "API_URL", "http://shadow313-api:8313")
    captured = {}

    def fake_post(url, json, headers, timeout, allow_redirects):
        captured["url"] = url
        captured["json"] = json
        captured["headers"] = headers
        captured["timeout"] = timeout
        captured["allow_redirects"] = allow_redirects
        return FakeResponse({"status": "ok"})

    monkeypatch.setattr(bot.requests, "post", fake_post)
    assert bot._api_post("/api/detect", {"event": {}}) == {"status": "ok"}
    assert captured["headers"]["X-API-Key"] == "test-key"
    assert captured["timeout"] == 15
    assert captured["allow_redirects"] is False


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
    import importlib
    import sys

    for name in ("shadow313.integrations.telegram", "shadow313.integrations.telegram.bot"):
        sys.modules.pop(name, None)
    try:
        importlib.import_module("shadow313.integrations.telegram")

        assert "shadow313.integrations.telegram.bot" not in sys.modules
    finally:
        sys.modules.pop("shadow313.integrations.telegram", None)
        sys.modules.pop("shadow313.integrations.telegram.bot", None)


def test_help_lists_all_supported_commands(monkeypatch):
    monkeypatch.setattr(bot, "CHAT_ID", "42")
    replies = []
    monkeypatch.setattr(bot, "_send_command_reply", lambda chat_id, text: replies.append(text))

    bot._handle_update({"message": {"chat": {"id": 42}, "text": "/help"}})

    assert len(replies) == 1
    for command in ("/start", "/status", "/scan", "/detect", "/bind", "/models", "/help", "/ask", "/alerts", "/cases", "/events"):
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
