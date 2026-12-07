# fandraudit report — owasp.mstg.uncrackable1

Generated 2026-12-07T15:01:08+00:00 by fandraudit 0.1.0 · mode: static + dynamic

> This report was produced for an authorized security assessment of the listed application. Only run fandraudit against applications you own or have explicit written permission to test.

## Target

| Field | Value |
| --- | --- |
| File | <code>UnCrackable-Level1.apk</code> |
| SHA-256 | <code>1da8bf57d266109f9a07c01bf7111a1975ce01f190b9d914bcd3ae3dbef96f21</code> |
| Size | <code>66651 bytes</code> |
| Package | <code>owasp.mstg.uncrackable1</code> |
| Version | <code>1.0 (1)</code> |
| SDK | <code>min 19 / target 28</code> |
| Debuggable | <code>—</code> |
| Native libs | <code>0</code> |
| Activities | <code>sg.vantagepoint.uncrackable1.MainActivity</code> |

## Summary

| Check | Verdict | Confidence | Runtime evidence |
| --- | --- | --- | --- |
| `root_detection` | **found** | high | yes |
| `anti_debug` | **found** | high | no |
| `ssl_pinning` | **not-found** | high | no |
| `signature_verification` | **not-found** | high | no |

`found` means the protection's capability was observed; `not-found` means no signal matched a parsed artifact; `inconclusive` means a single weak signal or incomplete coverage. See each section for why.

## Root detection (`root_detection`)

**Verdict: found** · confidence: high

Looks for checks that decide whether the device is rooted: su binaries, Superuser/Magisk package names, Build.TAGS test-keys, and process execution used to probe for su.

### Static signals

| Signal | Strength | Source | Location | Evidence |
| --- | --- | --- | --- | --- |
| `root_binary_paths` | strong | dex_string | <code>classes.dex#strings[1]</code> | <code>/system/app/Superuser.apk</code> |
| `root_binary_paths` | strong | dex_string | <code>classes.dex#strings[2]</code> | <code>/system/bin/.ext/.su</code> |
| `root_binary_paths` | strong | dex_string | <code>classes.dex#strings[6]</code> | <code>/system/xbin/daemonsu</code> |
| `su_command_literal` | strong | dex_string | <code>classes.dex#strings[117]</code> | <code>su</code> |
| `test_keys_literal` | strong | dex_string | <code>classes.dex#strings[118]</code> | <code>test-keys</code> |
| `build_tags_access` | weak | dex_field | <code>classes.dex#fields[1]</code> | <code>Landroid/os/Build;-&gt;TAGS</code> |

### Runtime observations

- `root_binary_paths` via `File.exists` — /product/bin/su -> false

```text
at java.io.File.exists(Native Method)
at sg.vantagepoint.a.c.a(Unknown Source:26)
at sg.vantagepoint.uncrackable1.MainActivity.onCreate(Unknown Source:0)
at android.app.Activity.performCreate(Activity.java:9290)
at android.app.Activity.performCreate(Activity.java:9268)
at android.app.Instrumentation.callActivityOnCreate(Instrumentation.java:1543)
at android.app.ActivityThread.performLaunchActivity(ActivityThread.java:4503)
at android.app.ActivityThread.handleLaunchActivity(ActivityThread.java:4723)
```

- `root_binary_paths` via `File.exists` — /apex/com.android.runtime/bin/su -> false

```text
at java.io.File.exists(Native Method)
at sg.vantagepoint.a.c.a(Unknown Source:26)
at sg.vantagepoint.uncrackable1.MainActivity.onCreate(Unknown Source:0)
at android.app.Activity.performCreate(Activity.java:9290)
at android.app.Activity.performCreate(Activity.java:9268)
at android.app.Instrumentation.callActivityOnCreate(Instrumentation.java:1543)
at android.app.ActivityThread.performLaunchActivity(ActivityThread.java:4503)
at android.app.ActivityThread.handleLaunchActivity(ActivityThread.java:4723)
```

- `root_binary_paths` via `File.exists` — /apex/com.android.art/bin/su -> false

```text
at java.io.File.exists(Native Method)
at sg.vantagepoint.a.c.a(Unknown Source:26)
at sg.vantagepoint.uncrackable1.MainActivity.onCreate(Unknown Source:0)
at android.app.Activity.performCreate(Activity.java:9290)
at android.app.Activity.performCreate(Activity.java:9268)
at android.app.Instrumentation.callActivityOnCreate(Instrumentation.java:1543)
at android.app.ActivityThread.performLaunchActivity(ActivityThread.java:4503)
at android.app.ActivityThread.handleLaunchActivity(ActivityThread.java:4723)
```

- `root_binary_paths` via `File.exists` — /apex/com.android.virt/bin/su -> false

```text
at java.io.File.exists(Native Method)
at sg.vantagepoint.a.c.a(Unknown Source:26)
at sg.vantagepoint.uncrackable1.MainActivity.onCreate(Unknown Source:0)
at android.app.Activity.performCreate(Activity.java:9290)
at android.app.Activity.performCreate(Activity.java:9268)
at android.app.Instrumentation.callActivityOnCreate(Instrumentation.java:1543)
at android.app.ActivityThread.performLaunchActivity(ActivityThread.java:4503)
at android.app.ActivityThread.handleLaunchActivity(ActivityThread.java:4723)
```

- `root_binary_paths` via `File.exists` — /system_ext/bin/su -> true

```text
at java.io.File.exists(Native Method)
at sg.vantagepoint.a.c.a(Unknown Source:26)
at sg.vantagepoint.uncrackable1.MainActivity.onCreate(Unknown Source:0)
at android.app.Activity.performCreate(Activity.java:9290)
at android.app.Activity.performCreate(Activity.java:9268)
at android.app.Instrumentation.callActivityOnCreate(Instrumentation.java:1543)
at android.app.ActivityThread.performLaunchActivity(ActivityThread.java:4503)
at android.app.ActivityThread.handleLaunchActivity(ActivityThread.java:4723)
```


### Limitations

String and API-reference scanning cannot see checks built from encrypted or dynamically generated strings, nor checks performed entirely in native code without recognisable strings. Conversely, a bundled library may contain such strings without the app ever calling them; the dynamic pass disambiguates when a device is available.

## Anti-debugging (`anti_debug`)

**Verdict: found** · confidence: high

Looks for debugger checks: Debug.isDebuggerConnected / waitingForDebugger, stack-trace inspection, TracerPid reads, ptrace, debuggable-build checks and native anti-Frida strings.

### Static signals

| Signal | Strength | Source | Location | Evidence |
| --- | --- | --- | --- | --- |
| `debuggable_check` | strong | dex_string | <code>classes.dex#strings[14]</code> | <code>App is debuggable!</code> |
| `application_info_flags` | weak | dex_field | <code>classes.dex#fields[0]</code> | <code>Landroid/content/pm/ApplicationInfo;-&gt;flags</code> |

### Runtime observations

None captured for this check in this session.

### Notes

- No runtime observation for this check in this session; this is not evidence that the check is absent.
- Verdict rests on static evidence only; no runtime confirmation was captured.

### Limitations

Native checks that use direct syscalls, inline syscall stubs or encrypted strings are invisible to this scan. A hit is evidence that the capability is present, not proof that every code path reaches it. The runtime pass is deliberately not stealthy and will be visible to the target.

## SSL pinning / certificate trust hardening (`ssl_pinning`)

**Verdict: not-found** · confidence: high

Looks for OkHttp CertificatePinner, custom X509TrustManager implementations, checkServerTrusted hooks and a network security config with pins.

### Static signals

No static signal matched.

### Runtime observations

None captured for this check in this session.

### Notes

- No runtime observation for this check in this session; this is not evidence that the check is absent.

### Limitations

Pinning can live in native code, in a vendor SDK with obfuscated names, or behind a server-delivered config; those are not visible here. The presence of a pinning library is capability evidence, not proof that a particular connection is pinned.

## Signature verification (`signature_verification`)

**Verdict: not-found** · confidence: high

Looks for PackageManager.getPackageInfo combined with Signature/signatures, Signature.toByteArray, certificate hashing and integrity-check classes.

### Static signals

No static signal matched.

### Runtime observations

None captured for this check in this session.

### Notes

- No runtime observation for this check in this session; this is not evidence that the check is absent.

### Limitations

Repackaging protection may compare a native checksum (as UnCrackable L3 does) instead of the signing certificate; that is reported as an integrity-check signal but is not literally signature verification. Checks using the Play Integrity API or server-side verification are out of scope.

## Runtime session

| Field | Value |
| --- | --- |
| Attempted | <code>True</code> |
| Connected | <code>True</code> |
| Package | <code>owasp.mstg.uncrackable1</code> |
| PID | <code>30717</code> |
| Serial | <code><serial></code> |
| Duration | <code>15.7s</code> |
| Frida | <code>17.31.0</code> |
| Hooks installed | <code>23</code> |
| Agent SHA-256 | <code>58931c2b6a66412ed527e065feef925804bb6197b4276a28bab47b098a59debb</code> |
| Events | <code>5</code> |

Scenario steps:

1. `am start -n owasp.mstg.uncrackable1/sg.vantagepoint.uncrackable1.MainActivity -f 0x18000000  # start app for attach`
1. `am start -n owasp.mstg.uncrackable1/sg.vantagepoint.uncrackable1.MainActivity -f 0x18000000  # relaunch activity under hooks`

Errors:

- session detached: application-requested

## Coverage

| Artifact | Count |
| --- | --- |
| DEX files | 1 |
| Classes | 7 |
| Methods | 55 |
| Fields | 4 |
| Native libraries | 0 |
| Resource XML files | 0 |
| AndroidManifest.xml parsed | yes |

Static coverage is limited to the tables above. Bytecode is not decompiled, so a check assembled from computed values or hidden behind reflection can be missed; native code is searched as ASCII strings only.

## Reproduce

```sh
fandraudit --apk /tmp/fandraudit-targets/UnCrackable-Level1.apk --package owasp.mstg.uncrackable1 --serial <serial> --dynamic --duration 15 --verbose --report reports/uncrackable-l1
```
