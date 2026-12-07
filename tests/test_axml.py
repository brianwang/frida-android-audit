from __future__ import annotations

import zipfile

from fandraudit.apk import load_apk
from fandraudit.axml import parse_axml
from fandraudit.dexbuild import build_fixture_dex

from .axml_fixture import sample_manifest


def test_parse_axml_reads_attributes():
    document = parse_axml(sample_manifest())
    assert document.root is not None
    assert document.root.name == "manifest"
    assert document.root.attributes["package"] == "com.example.auditfixture"
    assert document.root.attributes["versionCode"] == 7

    sdk = document.root.find("uses-sdk")
    assert sdk is not None
    assert sdk.attributes["minSdkVersion"] == 21
    assert sdk.attributes["targetSdkVersion"] == 33

    application = document.root.find("application")
    assert application is not None
    assert application.attributes["debuggable"] is True
    assert application.attributes["usesCleartextTraffic"] is False


def test_load_apk_reads_manifest_and_dex(tmp_path):
    path = tmp_path / "fixture.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", sample_manifest())
        archive.writestr("classes.dex", build_fixture_dex(True))

    apk = load_apk(path)
    assert apk.errors == []
    assert apk.package == "com.example.auditfixture"
    assert apk.version_name == "1.2.3"
    assert apk.version_code == 7
    assert apk.min_sdk == 21
    assert apk.target_sdk == 33
    assert apk.debuggable is True
    assert apk.activities == ["com.example.auditfixture.MainActivity"]
    assert apk.main_activity == "com.example.auditfixture.MainActivity"
    assert len(apk.dexes) == 1
    assert apk.dexes[0].classes


def test_bad_zip_is_reported(tmp_path):
    path = tmp_path / "not-an-apk.apk"
    path.write_bytes(b"not a zip")
    apk = load_apk(path)
    assert apk.errors
    assert apk.dexes == []
