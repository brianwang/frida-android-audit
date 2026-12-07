# fandraudit report — owasp.mstg.uncrackable3

Generated 2026-12-07T15:02:55+00:00 by fandraudit 0.1.0 · mode: static + dynamic

> This report was produced for an authorized security assessment of the listed application. Only run fandraudit against applications you own or have explicit written permission to test.

## Target

| Field | Value |
| --- | --- |
| File | <code>UnCrackable-Level3.apk</code> |
| SHA-256 | <code>6827f776b7d2844342711be6f13695ae8d1a5f209fc0072dbaf8b85e2fcff4b7</code> |
| Size | <code>1460555 bytes</code> |
| Package | <code>owasp.mstg.uncrackable3</code> |
| Version | <code>1.0 (1)</code> |
| SDK | <code>min 19 / target 28</code> |
| Debuggable | <code>—</code> |
| Native libs | <code>4</code> |
| Activities | <code>sg.vantagepoint.uncrackable3.MainActivity</code> |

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
| `root_binary_paths` | strong | dex_string | <code>classes.dex#strings[469]</code> | <code>/system/app/Superuser.apk</code> |
| `root_binary_paths` | strong | dex_string | <code>classes.dex#strings[470]</code> | <code>/system/bin/.ext/.su</code> |
| `root_binary_paths` | strong | dex_string | <code>classes.dex#strings[474]</code> | <code>/system/xbin/daemonsu</code> |
| `su_command_literal` | strong | dex_string | <code>classes.dex#strings[16686]</code> | <code>su</code> |
| `test_keys_literal` | strong | dex_string | <code>classes.dex#strings[16765]</code> | <code>test-keys</code> |
| `build_tags_access` | weak | dex_field | <code>classes.dex#fields[227]</code> | <code>Landroid/os/Build;-&gt;TAGS</code> |

### Runtime observations

- `root_binary_paths` via `File.exists` — /product/bin/su -> false
- `root_binary_paths` via `File.exists` — /apex/com.android.runtime/bin/su -> false
- `root_binary_paths` via `File.exists` — /apex/com.android.art/bin/su -> false
- `root_binary_paths` via `File.exists` — /apex/com.android.virt/bin/su -> false
- `root_binary_paths` via `File.exists` — /system_ext/bin/su -> true

### Limitations

String and API-reference scanning cannot see checks built from encrypted or dynamically generated strings, nor checks performed entirely in native code without recognisable strings. Conversely, a bundled library may contain such strings without the app ever calling them; the dynamic pass disambiguates when a device is available.

## Anti-debugging (`anti_debug`)

**Verdict: found** · confidence: high

Looks for debugger checks: Debug.isDebuggerConnected / waitingForDebugger, stack-trace inspection, TracerPid reads, ptrace, debuggable-build checks and native anti-Frida strings.

### Static signals

| Signal | Strength | Source | Location | Evidence |
| --- | --- | --- | --- | --- |
| `anti_frida_native` | strong | native_string | <code>lib/arm64-v8a/libfoo.so+0x34da</code> | <code>frida</code> |
| `anti_frida_native` | strong | native_string | <code>lib/arm64-v8a/libfoo.so+0x34c8</code> | <code>/proc/self/maps</code> |
| `debugger_detected_literal` | strong | dex_string | <code>classes.dex#strings[2023]</code> | <code>Debugger detected!</code> |
| `is_debugger_connected` | strong | dex_method | <code>classes.dex#methods[1421]</code> | <code>Landroid/os/Debug;-&gt;isDebuggerConnected</code> |
| `native_ptrace` | strong | native_string | <code>lib/arm64-v8a/libfoo.so+0x8e2</code> | <code>ptrace</code> |
| `stack_trace_inspection` | strong | dex_method | <code>classes.dex#methods[15726]</code> | <code>Ljava/lang/Throwable;-&gt;getStackTrace</code> |
| `application_info_flags` | weak | dex_field | <code>classes.dex#fields[150]</code> | <code>Landroid/content/pm/ApplicationInfo;-&gt;flags</code> |

### Runtime observations

- `is_debugger_connected` via `Debug.isDebuggerConnected` — returned false

```text
at android.os.Debug.isDebuggerConnected(Native Method)
at sg.vantagepoint.uncrackable3.MainActivity$2.doInBackground(MainActivity.java:113)
at sg.vantagepoint.uncrackable3.MainActivity$2.doInBackground(MainActivity.java:109)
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
| `package_info_signatures` | strong | dex_method | <code>classes.dex#methods[802]</code> | <code>Landroid/content/pm/PackageManager;-&gt;getPackageInfo</code> |
| `package_info_signatures` | strong | dex_field | <code>classes.dex#fields[154]</code> | <code>Landroid/content/pm/PackageInfo;-&gt;signatures</code> |
| `package_info_signatures` | strong | dex_type | <code>classes.dex#types[188]</code> | <code>Landroid/content/pm/Signature;</code> |
| `signature_to_byte_array` | strong | dex_method | <code>classes.dex#methods[830]</code> | <code>Landroid/content/pm/Signature;-&gt;toByteArray</code> |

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
| Package | <code>owasp.mstg.uncrackable3</code> |
| PID | <code>31960</code> |
| Serial | <code><serial></code> |
| Duration | <code>1.1s</code> |
| Frida | <code>17.31.0</code> |
| Hooks installed | <code>23</code> |
| Agent SHA-256 | <code>58931c2b6a66412ed527e065feef925804bb6197b4276a28bab47b098a59debb</code> |
| Events | <code>6</code> |

Scenario steps:

1. `frida spawn owasp.mstg.uncrackable3  # suspended; hooks load before resume`

Errors:

- session detached: process-terminated (Crash(pid=31960, process_name='tg.uncrackable3', summary='Trace/BPT trap', report="*** *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***\nBuild fingerprint: 'google/bluejay/bluejay:16/CP1A.260405.005/15001963:user/release-keys'\nKernel Release: '6.1.145-android14-11-gfa1d6308d1fe-ab14691759'\nRevision: 'MP1.0'\nABI: 'arm64'\nTimestamp: 2026-12-07 23:02:53.614225134+0800\nProcess uptime: 2s\nExecutable: /system/bin/app_process64\nCmdline: owasp.mstg.uncrackable3\npid: 31960, tid: 31982, name: tg.uncrackable3  >>> owasp.mstg.uncrackable3 <<<\nuid: 10303\ntagged_addr_ctrl: 0000000000000001 (PR_TAGGED_ADDR_ENABLE)\nesr: 0000000092000006 (Data Abort Exception 0x24)\nsignal 6 (SIGABRT), code -1 (SI_QUEUE), fault addr --------\n    x0  0000000000000000  x1  0000000000007cee  x2  0000000000000006  x3  00000078aa140b50\n    x4  2d666d6873606d68  x5  2d666d6873606d68  x6  2d666d6873606d68  x7  7f7f7f7f7f7f7f7f\n    x8  00000000000000f0  x9  a492a6e752aa52fd  x10 0000000000000002  x11 0000000000000000\n    x12 000000006b16ca9d  x13 000000007fffffff  x14 00000000002e5c9c  x15 00000023ca1d5f83\n    x16 0000007b617d0118  x17 0000007b617b89c0  x18 0000007808da0000  x19 0000000000000006\n    x20 0000000000007cd8  x21 0000000000007cee  x22 00000078aa141240  x23 b40000799297b888\n    x24 00000078aa140ec0  x25 00000078aa140ec0  x26 00000078aa141228  x27 00000078aa141280\n    x28 00000000000fc000  x29 00000078aa140be0\n    lr  0000007b61766f70  sp  00000078aa140b50  pc  0000007b61766f94  pst 0000000000001000\n    esr 0000000092000006  vg  0000000000000000\n5 total frames\nbacktrace:\n      #00 pc 000000000008bf94  /apex/com.android.runtime/lib64/bionic/libc.so (raise+132) (BuildId: c472e218ac90e8dc08384b3b62c55961)\n      #01 pc 000000000000308c  /data/app/~~2vyTYokjPlF9nC3R0sz9uQ==/owasp.mstg.uncrackable3-Wx4u_d8XMH5zpKkZF2_Gng==/lib/arm64/libfoo.so (goodbye()+12) (BuildId: 7f891562d834beba2a395a2a6c5ab8d4e55cb3d8)\n      #02 pc 00000000000031ac  /data/app/~~2vyTYokjPlF9nC3R0sz9uQ==/owasp.mstg.uncrackable3-Wx4u_d8XMH5zpKkZF2_Gng==/lib/arm64/libfoo.so (BuildId: 7f891562d834beba2a395a2a6c5ab8d4e55cb3d8)\n      #03 pc 0000000000087d9c  /apex/com.android.runtime/lib64/bionic/libc.so (__pthread_start(void*) (.__uniq.67847048707805468364044055584648682506)+236) (BuildId: c472e218ac90e8dc08384b3b62c55961)\n      #04 pc 0000000000078950  /apex/com.android.runtime/lib64/bionic/libc.so (__start_thread+64) (BuildId: c472e218ac90e8dc08384b3b62c55961)\n"))

## Coverage

| Artifact | Count |
| --- | --- |
| DEX files | 1 |
| Classes | 1396 |
| Methods | 16058 |
| Fields | 11384 |
| Native libraries | 4 |
| Resource XML files | 0 |
| AndroidManifest.xml parsed | yes |

Static coverage is limited to the tables above. Bytecode is not decompiled, so a check assembled from computed values or hidden behind reflection can be missed; native code is searched as ASCII strings only.

## Reproduce

```sh
fandraudit --apk /tmp/fandraudit-targets/UnCrackable-Level3.apk --package owasp.mstg.uncrackable3 --serial <serial> --dynamic --spawn --duration 12 --verbose --report reports/uncrackable-l3
```
