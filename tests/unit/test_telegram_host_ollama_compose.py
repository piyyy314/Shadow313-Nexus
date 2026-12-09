"""Compose contract tests for Telegram's Windows-host Ollama provider."""

from pathlib import Path

import yaml


def test_telegram_service_uses_host_ollama_and_keeps_state_volume():
    compose = yaml.safe_load(Path("docker-compose.yml").read_text(encoding="utf-8"))
    service = compose["services"]["telegram-bot"]

    assert "host.docker.internal:host-gateway" in service["extra_hosts"]
    assert "ollama-init" not in service.get("depends_on", {})
    assert "shadow313_data:/home/shadow313/.shadow313:rw" in service["volumes"]

    environment = dict(item.split("=", 1) for item in service["environment"])
    assert "host.docker.internal:11434" in environment["OLLAMA_URL"]
    assert "host.docker.internal:11434" in environment["SHADOW313_AI_ENDPOINT"]
    assert "matarmohamad313/shadow313-nexus:latest" in environment["SHADOW313_AI_MODEL"]
