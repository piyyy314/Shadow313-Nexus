"""Regression tests for duplicate Docker Compose environment keys.

PyYAML's safe_load silently overwrites duplicate mapping keys, so inspect the
YAML node tree to preserve and detect duplicate keys before construction.
"""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE_FILE = ROOT / "docker-compose.yml"


def _service_environment_keys():
    document = yaml.compose(
        COMPOSE_FILE.read_text(encoding="utf-8"),
        Loader=yaml.SafeLoader,
    )
    root_fields = {key.value: value for key, value in document.value}
    services = root_fields["services"]
    for service_key, service_node in services.value:
        service_fields = {key.value: value for key, value in service_node.value}
        environment = service_fields.get("environment")
        if isinstance(environment, yaml.MappingNode):
            keys = [key.value for key, _ in environment.value]
        elif isinstance(environment, yaml.SequenceNode):
            keys = [
                entry.value.split("=", 1)[0]
                for entry in environment.value
                if isinstance(entry, yaml.ScalarNode)
            ]
        else:
            keys = []
        yield service_key.value, keys


def test_each_service_has_unique_environment_keys():
    duplicates = {}
    for service, keys in _service_environment_keys():
        repeated = sorted({key for key in keys if keys.count(key) > 1})
        if repeated:
            duplicates[service] = repeated
    assert not duplicates, f"Duplicate Docker Compose environment keys: {duplicates}"


def test_api_gateway_endpoint_is_not_self_referential():
    document = yaml.safe_load(COMPOSE_FILE.read_text(encoding="utf-8"))
    for service_name in ("shadow313-cli", "shadow313-api"):
        environment = document["services"][service_name]["environment"]
        if isinstance(environment, list):
            environment = dict(item.split("=", 1) for item in environment)
        assert environment["AI_GATEWAY_ENDPOINT"] == "${AI_GATEWAY_ENDPOINT:-}"
