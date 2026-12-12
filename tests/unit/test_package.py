# SPDX-License-Identifier: AGPL-3.0-or-later
"""Smoke test: the package is installed and importable."""

from importlib.metadata import version

import seal.core


def test_package_is_installed() -> None:
    assert version("seal") == "0.1.0"
    assert seal.core.__doc__
