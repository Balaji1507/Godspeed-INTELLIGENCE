"""Tests for the Sherlock username integration."""

import json
import subprocess
from pathlib import Path

from modules.username.sherlock import SherlockModule


def test_sherlock_normalizes_claimed_profiles() -> None:
    module = SherlockModule(executable="sherlock")
    raw = {
        "status": "completed",
        "target": "analyst",
        "source": "Sherlock",
        "source_url": "https://github.com/sherlock-project/sherlock",
        "collected_at": "2026-12-07T08:00:00Z",
        "sha256": "abc",
        "raw": {
            "analyst": {
                "GitHub": {
                    "url_user": "https://github.com/analyst",
                    "status": {"status": "Claimed"},
                }
            }
        },
    }

    normalized = module.normalize(raw)

    assert normalized["findings"][0]["platform"] == "GitHub"
    assert normalized["findings"][0]["value"] == "https://github.com/analyst"
    assert normalized["findings"][0]["verification_status"] == "unverified"


def test_sherlock_collect_reads_json_file(tmp_path: Path) -> None:
    def runner(
        command: list[str],
        capture_output: bool,
        text: bool,
        timeout: int,
        check: bool,
    ) -> subprocess.CompletedProcess[str]:
        json_path = Path(command[command.index("--json") + 1])
        json_path.write_text(
            json.dumps(
                {
                    "analyst": {
                        "Reddit": {
                            "url_user": "https://reddit.com/user/analyst",
                            "status": {"status": "Claimed"},
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(command, 0, "", "")

    module = SherlockModule(executable="mock-sherlock", runner=runner)
    collected = module.collect("analyst")

    assert collected["status"] == "completed"
    assert collected["sha256"]
    assert "Reddit" in json.dumps(collected["raw"])


def test_sherlock_returns_status_when_tool_missing() -> None:
    module = SherlockModule(executable=None)
    collected = module.collect("analyst")

    assert collected["status"] in {"tool_not_available", "invalid_target"}
