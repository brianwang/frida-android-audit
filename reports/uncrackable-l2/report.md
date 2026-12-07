# fandraudit report — owasp.mstg.uncrackable2

Generated 2026-12-07T15:02:47+00:00 by fandraudit 0.1.0 · mode: static + dynamic

> This report was produced for an authorized security assessment of the listed application. Only run fandraudit against applications you own or have explicit written permission to test.

## Target

| Field | Value |
| --- | --- |
| File | <code>UnCrackable-Level2.apk</code> |
| SHA-256 | <code>4c7980ef1f6cc29508f38417c2a5b5b7721eeb4a3d7f00a0c1a08f5192fa6ddd</code> |
| Size | <code>901022 bytes</code> |
| Package | <code>owasp.mstg.uncrackable2</code> |
| Version | <code>1.0 (1)</code> |
| SDK | <code>min 19 / target 28</code> |
| Debuggable | <code>—</code> |
| Native libs | <code>4</code> |
| Activities | <code>sg.vantagepoint.uncrackable2.MainActivity</code> |

## Summary

| Check | Verdict | Confidence | Runtime evidence |
| --- | --- | --- | --- |
| `root_detection` | **found** | high | yes |
| `anti_debug` | **found** | high | yes |
| `ssl_pinning` | **not-found** | high | no |
| `signature_verification` | **found** | high | no |

`found` means the protection's capability was observed; `not-found` means no signal matched a parsed artifact; `inconclusive` means a single weak signal or incomplete coverage. See each section for why.

## Root detection (`root_detection`)

**Verdict: found** · confidence: high

Looks for checks that decide whether the device is rooted: su binaries, Superuser/Magisk package names, Build.TAGS test-keys, and process execution used to probe for su.

### Static signals

| Signal | Strength | Source | Location | Evidence |
| --- | --- | --- | --- | --- |
| `root_binary_paths` | strong | dex_string | <code>classes.dex#strings[203]</code> | <code>/system/app/Superuser.apk</code> |
| `root_binary_paths` | strong | dex_string | <code>classes.dex#strings[204]</code> | <code>/system/bin/.ext/.su</code> |
| `root_binary_paths` | strong | dex_string | <code>classes.dex#strings[208]</code> | <code>/system/xbin/daemonsu</code> |
| `su_command_literal` | strong | dex_string | <code>classes.dex#strings[5265]</code> | <code>su</code> |
| `test_keys_literal` | strong | dex_string | <code>classes.dex#strings[5303]</code> | <code>test-keys</code> |
| `build_tags_access` | weak | dex_field | <code>classes.dex#fields[132]</code> | <code>Landroid/os/Build;-&gt;TAGS</code> |

### Runtime observations

- `root_binary_paths` via `File.exists` — /product/bin/su -> false

```text
at java.io.File.exists(Native Method)
at sg.vantagepoint.a.b.a(Unknown Source:26)
at sg.vantagepoint.uncrackable2.MainActivity.onCreate(Unknown Source:3)
at android.app.Activity.performCreate(Activity.java:9290)
at android.app.Activity.performCreate(Activity.java:9268)
at android.app.Instrumentation.callActivityOnCreate(Instrumentation.java:1543)
at android.app.ActivityThread.performLaunchActivity(ActivityThread.java:4503)
at android.app.ActivityThread.handleLaunchActivity(ActivityThread.java:4723)
```

- `root_binary_paths` via `File.exists` — /apex/com.android.runtime/bin/su -> false

```text
at java.io.File.exists(Native Method)
at sg.vantagepoint.a.b.a(Unknown Source:26)
at sg.vantagepoint.uncrackable2.MainActivity.onCreate(Unknown Source:3)
at android.app.Activity.performCreate(Activity.java:9290)
at android.app.Activity.performCreate(Activity.java:9268)
at android.app.Instrumentation.callActivityOnCreate(Instrumentation.java:1543)
at android.app.ActivityThread.performLaunchActivity(ActivityThread.java:4503)
at android.app.ActivityThread.handleLaunchActivity(ActivityThread.java:4723)
```

- `root_binary_paths` via `File.exists` — /apex/com.android.art/bin/su -> false

```text
at java.io.File.exists(Native Method)
at sg.vantagepoint.a.b.a(Unknown Source:26)
at sg.vantagepoint.uncrackable2.MainActivity.onCreate(Unknown Source:3)
at android.app.Activity.performCreate(Activity.java:9290)
at android.app.Activity.performCreate(Activity.java:9268)
at android.app.Instrumentation.callActivityOnCreate(Instrumentation.java:1543)
at android.app.ActivityThread.performLaunchActivity(ActivityThread.java:4503)
at android.app.ActivityThread.handleLaunchActivity(ActivityThread.java:4723)
```

- `root_binary_paths` via `File.exists` — /apex/com.android.virt/bin/su -> false

```text
at java.io.File.exists(Native Method)
at sg.vantagepoint.a.b.a(Unknown Source:26)
at sg.vantagepoint.uncrackable2.MainActivity.onCreate(Unknown Source:3)
at android.app.Activity.performCreate(Activity.java:9290)
at android.app.Activity.performCreate(Activity.java:9268)
at android.app.Instrumentation.callActivityOnCreate(Instrumentation.java:1543)
at android.app.ActivityThread.performLaunchActivity(ActivityThread.java:4503)
at android.app.ActivityThread.handleLaunchActivity(ActivityThread.java:4723)
```

- `root_binary_paths` via `File.exists` — /system_ext/bin/su -> true

```text
at java.io.File.exists(Native Method)
at sg.vantagepoint.a.b.a(Unknown Source:26)
at sg.vantagepoint.uncrackable2.MainActivity.onCreate(Unknown Source:3)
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
| `debuggable_check` | strong | dex_string | <code>classes.dex#strings[384]</code> | <code>App is debuggable!</code> |
| `debugger_detected_literal` | strong | dex_string | <code>classes.dex#strings[794]</code> | <code>Debugger detected!</code> |
| `is_debugger_connected` | strong | dex_method | <code>classes.dex#methods[714]</code> | <code>Landroid/os/Debug;-&gt;isDebuggerConnected</code> |
| `native_ptrace` | strong | native_string | <code>lib/arm64-v8a/libfoo.so+0x5b3</code> | <code>ptrace</code> |
| `stack_trace_inspection` | strong | dex_method | <code>classes.dex#methods[7510]</code> | <code>Ljava/lang/Throwable;-&gt;getStackTrace</code> |
| `application_info_flags` | weak | dex_field | <code>classes.dex#fields[85]</code> | <code>Landroid/content/pm/ApplicationInfo;-&gt;flags</code> |

### Runtime observations

- `is_debugger_connected` via `Debug.isDebuggerConnected` — returned false

```text
at android.os.Debug.isDebuggerConnected(Native Method)
at sg.vantagepoint.uncrackable2.MainActivity$2.a(Unknown Source:0)
at sg.vantagepoint.uncrackable2.MainActivity$2.doInBackground(Unknown Source:2)
at android.os.AsyncTask$3.call(AsyncTask.java:396)
at java.util.concurrent.FutureTask.run(FutureTask.java:317)
at android.os.AsyncTask$SerialExecutor$1.run(AsyncTask.java:307)
at java.util.concurrent.ThreadPoolExecutor.runWorker(ThreadPoolExecutor.java:1154)
at java.util.concurrent.ThreadPoolExecutor$Worker.run(ThreadPoolExecutor.java:652)
```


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

**Verdict: found** · confidence: high

Looks for PackageManager.getPackageInfo combined with Signature/signatures, Signature.toByteArray, certificate hashing and integrity-check classes.

### Static signals

| Signal | Strength | Source | Location | Evidence |
| --- | --- | --- | --- | --- |
| `package_info_signatures` | strong | dex_method | <code>classes.dex#methods[378]</code> | <code>Landroid/content/pm/PackageManager;-&gt;getPackageInfo</code> |
| `package_info_signatures` | strong | dex_field | <code>classes.dex#fields[88]</code> | <code>Landroid/content/pm/PackageInfo;-&gt;signatures</code> |
| `package_info_signatures` | strong | dex_type | <code>classes.dex#types[103]</code> | <code>Landroid/content/pm/Signature;</code> |
| `signature_to_byte_array` | strong | dex_method | <code>classes.dex#methods[388]</code> | <code>Landroid/content/pm/Signature;-&gt;toByteArray</code> |

### Runtime observations

None captured for this check in this session.

### Notes

- No runtime observation for this check in this session; this is not evidence that the check is absent.
- Verdict rests on static evidence only; no runtime confirmation was captured.

### Limitations

Repackaging protection may compare a native checksum (as UnCrackable L3 does) instead of the signing certificate; that is reported as an integrity-check signal but is not literally signature verification. Checks using the Play Integrity API or server-side verification are out of scope.

## Runtime session

| Field | Value |
| --- | --- |
| Attempted | <code>True</code> |
| Connected | <code>True</code> |
| Package | <code>owasp.mstg.uncrackable2</code> |
| PID | <code>31861</code> |
| Serial | <code><serial></code> |
| Duration | <code>7.3s</code> |
| Frida | <code>17.31.0</code> |
| Hooks installed | <code>23</code> |
| Agent SHA-256 | <code>58931c2b6a66412ed527e065feef925804bb6197b4276a28bab47b098a59debb</code> |
| Events | <code>6</code> |

Scenario steps:

1. `frida spawn owasp.mstg.uncrackable2  # suspended; hooks load before resume`

Errors:

- session detached: process-terminated

## Coverage

| Artifact | Count |
| --- | --- |
| DEX files | 1 |
| Classes | 625 |
| Methods | 7700 |
| Fields | 3727 |
| Native libraries | 4 |
| Resource XML files | 0 |
| AndroidManifest.xml parsed | yes |

Static coverage is limited to the tables above. Bytecode is not decompiled, so a check assembled from computed values or hidden behind reflection can be missed; native code is searched as ASCII strings only.

## Reproduce

```sh
fandraudit --apk /tmp/fandraudit-targets/UnCrackable-Level2.apk --package owasp.mstg.uncrackable2 --serial <serial> --dynamic --spawn --duration 12 --verbose --report reports/uncrackable-l2
```
