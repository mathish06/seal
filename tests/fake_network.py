# SPDX-License-Identifier: AGPL-3.0-or-later
"""A network for the anchor tests: canned answers, and a record of what was asked."""

import io
import urllib.error
import urllib.request
from collections.abc import Mapping
from http.client import HTTPMessage

import pytest

from seal.anchors.http import _OPENER

# The body to send back, or the status code of an error.
Answer = bytes | int


class Network:
    def __init__(self, monkeypatch: pytest.MonkeyPatch, answers: Mapping[str, Answer]) -> None:
        self.answers = dict(answers)
        self.urls: list[str] = []
        self.sent: dict[str, object] = {}
        monkeypatch.setattr(_OPENER, "open", self._open)

    def _open(self, request: urllib.request.Request, timeout: float) -> io.BytesIO:
        url = request.full_url
        self.urls.append(url)
        self.sent[url] = request.data
        # An AssertionError is not caught by seal: an unexpected request fails the test.
        assert url in self.answers, f"unexpected request: {url}"
        answer = self.answers[url]
        if isinstance(answer, int):
            raise urllib.error.HTTPError(url, answer, "error", HTTPMessage(), io.BytesIO())
        return io.BytesIO(answer)
