"""Regression tests for immutable GitHub Action reference validation."""

from scripts.check_action_pins import (
    extract_action_reference,
    is_immutable_action,
)


def test_extracts_unquoted_action_reference():
    line = (
        "      - uses: actions/checkout@"
        "0123456789abcdef0123456789abcdef01234567"
    )
    assert extract_action_reference(line) == (
        "actions/checkout@0123456789abcdef0123456789abcdef01234567"
    )


def test_extracts_quoted_key_and_value():
    line = (
        '      - "uses": "actions/checkout@'
        '0123456789abcdef0123456789abcdef01234567"'
    )
    assert extract_action_reference(line) == (
        "actions/checkout@0123456789abcdef0123456789abcdef01234567"
    )


def test_quoted_mutable_tag_is_rejected():
    line = '      - "uses": "actions/checkout@v7"'
    reference = extract_action_reference(line)
    assert reference == "actions/checkout@v7"
    assert not is_immutable_action(reference)


def test_full_commit_sha_is_accepted():
    assert is_immutable_action(
        "actions/checkout@0123456789abcdef0123456789abcdef01234567"
    )


def test_local_action_is_accepted():
    assert is_immutable_action("./.github/actions/local-check")


def test_docker_action_requires_digest():
    assert not is_immutable_action("docker://alpine:3.19")
    assert is_immutable_action(
        "docker://alpine:3.19@sha256:" + "a" * 64
    )
