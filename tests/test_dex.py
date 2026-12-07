from __future__ import annotations

from fandraudit.dex import descriptor_to_java, parse_dex
from fandraudit.dexbuild import build_fixture_dex


def test_positive_fixture_has_expected_tables():
    dex = parse_dex(build_fixture_dex(True))
    assert dex.name == "classes.dex"
    assert len(dex.classes) == 2
    assert len(dex.methods) == 7

    refs = {method.ref for method in dex.methods}
    assert "Landroid/os/Debug;->isDebuggerConnected" in refs
    assert "Landroid/content/pm/PackageManager;->getPackageInfo" in refs
    assert "Landroid/content/pm/Signature;->toByteArray" in refs
    assert "Ljava/lang/Throwable;->getStackTrace" in refs

    fields = {field.ref for field in dex.fields}
    assert "Landroid/os/Build;->TAGS" in fields
    assert "Landroid/content/pm/PackageInfo;->signatures" in fields

    trust = next(c for c in dex.classes if c.java_name.endswith("PinningTrustManager"))
    assert "Ljavax/net/ssl/X509TrustManager;" in trust.interfaces
    assert [m.ref for m in trust.methods] == [
        "Lcom/example/auditfixture/PinningTrustManager;->checkServerTrusted"
    ]


def test_negative_fixture_is_clean():
    dex = parse_dex(build_fixture_dex(False))
    assert len(dex.classes) == 1
    assert [m.ref for m in dex.methods] == ["Lcom/example/auditfixture/MainActivity;->hello"]


def test_class_methods_are_split_between_direct_and_virtual_lists():
    # Regression: both method lists in class_data carry independent diff chains.
    dex = parse_dex(build_fixture_dex(True))
    main = next(c for c in dex.classes if c.java_name.endswith("MainActivity"))
    assert len(main.methods) == 6
    assert len({m.ref for m in main.methods}) == 6


def test_descriptor_to_java():
    assert descriptor_to_java("Lsg/vantagepoint/a/a;") == "sg.vantagepoint.a.a"
    assert descriptor_to_java("Ljava/lang/String;") == "java.lang.String"
    assert descriptor_to_java("I") == "I"
