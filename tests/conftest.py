from __future__ import annotations

import zipfile

import pytest
from fandraudit.dexbuild import build_fixture_dex
from fandraudit.rules import load_rules
from fandraudit.selftest import build_fixture_apk

from .axml_fixture import sample_manifest


@pytest.fixture()
def positive_apk(tmp_path):
    path = tmp_path / "positive-control.apk"
    path.write_bytes(build_fixture_apk(positive=True))
    return path


@pytest.fixture()
def negative_apk(tmp_path):
    path = tmp_path / "negative-control.apk"
    path.write_bytes(build_fixture_apk(positive=False))
    return path


@pytest.fixture()
def manifest_apk(tmp_path):
    """A positive-control APK with a real manifest, so package metadata exists."""
    path = tmp_path / "fixture.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", sample_manifest())
        archive.writestr("classes.dex", build_fixture_dex(True))
    return path


@pytest.fixture(scope="session")
def rules():
    return load_rules()
