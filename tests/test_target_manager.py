"""Tests for target identification and validation."""

import pytest

from core.target_manager import TargetManager
from main import main


@pytest.fixture
def manager() -> TargetManager:
    return TargetManager()


@pytest.mark.parametrize(
    ("value", "expected_type"),
    [
        ("Example.COM", "domain"),
        ("alice@example.com", "email"),
        ("analyst_123", "username"),
    ],
)
def test_supported_target_types(
    manager: TargetManager,
    value: str,
    expected_type: str,
) -> None:
    target = manager.validate(value)

    assert target.type == expected_type
    assert target.normalized
    assert target.validated_at.endswith("Z")


@pytest.mark.parametrize(
    "value",
    [
        "",
        "localhost",
        "127.0.0.1",
        "bad@@example.com",
    ],
)
def test_invalid_targets(manager: TargetManager, value: str) -> None:
    with pytest.raises(ValueError):
        manager.validate(value)


def test_authorization_is_required() -> None:
    with pytest.raises(SystemExit) as exc:
        main(["investigate", "--target", "example.com"])

    assert exc.value.code == 2


def test_authorized_cli_creates_target_record(tmp_path) -> None:
    assert main(
        [
            "investigate",
            "--target",
            "example.com",
            "--authorized",
            "--output",
            str(tmp_path),
        ]
    ) == 0

    assert (tmp_path / "target.json").is_file()
