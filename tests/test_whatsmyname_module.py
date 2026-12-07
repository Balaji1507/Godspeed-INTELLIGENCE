"""Tests for the WhatsMyName username integration."""

import json

import requests

from modules.username.whatsmyname import WhatsMyNameModule


class MockResponse:
    def __init__(
        self,
        status_code: int = 200,
        text: str = "",
        json_data: dict | None = None,
    ) -> None:
        self.status_code = status_code
        self.text = text
        self._json_data = json_data

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError("mock HTTP error")

    def json(self) -> dict:
        if self._json_data is None:
            raise json.JSONDecodeError("invalid", "", 0)
        return self._json_data


class MockSession:
    def __init__(self) -> None:
        self.catalog = {
            "sites": [
                {
                    "name": "ExampleSocial",
                    "uri_check": "https://example.social/{account}",
                    "e_code": 200,
                    "e_string": "public-profile",
                }
            ]
        }

    def get(self, url: str, **kwargs) -> MockResponse:
        if url == WhatsMyNameModule.catalog_url:
            return MockResponse(200, json_data=self.catalog)
        return MockResponse(
            200,
            text="public-profile",
        )


def test_whatsmyname_collects_and_normalizes_profile() -> None:
    module = WhatsMyNameModule(session=MockSession(), max_sites=10)

    collected = module.collect("analyst")
    normalized = module.normalize(collected)

    assert collected["status"] == "completed"
    assert collected["sha256"]
    assert normalized["findings"][0]["platform"] == "ExampleSocial"
    assert normalized["findings"][0]["value"] == "https://example.social/analyst"
    assert normalized["findings"][0]["verification_status"] == "unverified"


def test_whatsmyname_rejects_invalid_target() -> None:
    module = WhatsMyNameModule(session=MockSession())

    collected = module.collect("bad target")

    assert collected["status"] == "invalid_target"


def test_whatsmyname_filters_missing_profile() -> None:
    class MissingSession(MockSession):
        def get(self, url: str, **kwargs) -> MockResponse:
            if url == WhatsMyNameModule.catalog_url:
                return super().get(url, **kwargs)
            return MockResponse(404, text="not found")

    module = WhatsMyNameModule(session=MissingSession(), max_sites=10)
    normalized = module.normalize(module.collect("analyst"))

    assert normalized["findings"] == []
