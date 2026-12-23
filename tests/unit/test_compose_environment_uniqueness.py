"""Compose must not override a service's AI endpoint through duplicate environment entries."""

from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]


def test_compose_environment_keys_are_unique():
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    for service_name, service in compose["services"].items():
        environment = service.get("environment", [])
        if isinstance(environment, dict):
            keys = list(environment)
        else:
            keys = [entry.split("=", 1)[0] for entry in environment if isinstance(entry, str)]
        duplicates = sorted({key for key in keys if keys.count(key) > 1})
        assert not duplicates, f"{service_name} has duplicate environment keys: {duplicates}"


def test_compose_ai_endpoint_has_one_explicit_value_per_service():
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    for service_name, service in compose["services"].items():
        environment = service.get("environment", [])
        if isinstance(environment, dict):
            entries = [f"{key}={value}" for key, value in environment.items()]
        else:
            entries = environment
        ai_endpoints = [entry for entry in entries if entry.startswith("SHADOW313_AI_ENDPOINT=")]
        if ai_endpoints:
            assert len(ai_endpoints) == 1, f"{service_name} must define SHADOW313_AI_ENDPOINT once"
