# Validation reports

These reports are real output from `fandraudit`, not illustrative examples.
They cover the official OWASP MASTG UnCrackable crackmes, which are published
specifically for security training.

## Targets and provenance

The APKs were downloaded from the OWASP MASTG repository, then the local
SHA-256 was compared against a fresh fetch of the same upstream file:

| Target | Package | SHA-256 | Upstream path |
| --- | --- | --- | --- |
| UnCrackable Level 1 | `owasp.mstg.uncrackable1` | `1da8bf57d266109f9a07c01bf7111a1975ce01f190b9d914bcd3ae3dbef96f21` | `Crackmes/Android/Level_01/UnCrackable-Level1.apk` |
| UnCrackable Level 2 | `owasp.mstg.uncrackable2` | `4c7980ef1f6cc29508f38417c2a5b5b7721eeb4a3d7f00a0c1a08f5192fa6ddd` | `Crackmes/Android/Level_02/UnCrackable-Level2.apk` |
| UnCrackable Level 3 | `owasp.mstg.uncrackable3` | `6827f776b7d2844342711be6f13695ae8d1a5f209fc0072dbaf8b85e2fcff4b7` | `Crackmes/Android/Level_03/UnCrackable-Level3.apk` |

Repository: <https://github.com/OWASP/mastg>. The local and upstream hashes
matched for all three files. APKs are not committed to this repository; the
hashes above let you confirm that your copy is the same artifact.

Device: Pixel 6a (`bluejay`), Android 16 / SDK 36, arm64-v8a, rooted with
Magisk, frida-server 17.31.0 running as root. The device's adb serial is
redacted as `<serial>` in the committed reports and transcripts; nothing else
in them was edited.

## Static results

Commands (run from the repository root):

```sh
fandraudit --apk UnCrackable-Level1.apk --report reports/uncrackable-l1
fandraudit --apk UnCrackable-Level2.apk --report reports/uncrackable-l2
fandraudit --apk UnCrackable-Level3.apk --report reports/uncrackable-l3
```

| Check | L1 | L2 | L3 |
| --- | --- | --- | --- |
| `root_detection` | found (high) | found (high) | found (high) |
| `anti_debug` | found (high) | found (high) | found (high) |
| `ssl_pinning` | not-found | not-found | not-found |
| `signature_verification` | not-found | found (high) | found (high) |

The `ssl_pinning` results are correct for these targets: none of the three
crackmes implements certificate pinning. That is why the detector is also
exercised against a generated positive control, both in `--self-test` and in
`tests/test_rules.py`; the control proves the SSL rules fire on real matching
artifacts rather than merely returning a clean result for everything.

Level 1 does not verify signatures; Level 2 and Level 3 do. Level 3 additionally
contains native anti-Frida checks, which is why its `anti_debug` evidence
includes `anti_frida_native` and `native_ptrace` from `libfoo.so`.

Each report's evidence table names the exact DEX string index, method, field,
type or native-library offset that caused the verdict. `report.json` carries
the same evidence in structured form plus coverage counts and parse errors.

## Dynamic results

Dynamic captures use the same report directories, regenerated with `--dynamic`
on the lab device, so their mode line reads `static + dynamic`; runtime
observations include the Java/native hook that fired and a stack trace where
one was captured. Terminal transcripts are in `reports/logs/`.

| Target | How the session was established | Hooks | Runtime events | Measured session |
| --- | --- | ---: | ---: | --- |
| L1 | attach to PID, relaunch with `am start -f 0x18000000` | 23 | 5 | 15.7 s, clean detach |
| L2 | `--spawn` (suspended, hooks loaded, then resumed) | 23 | 6 | 7.3 s, app died after the checks |
| L3 | `--spawn` | 23 | 6 | 1.1 s, app died after the checks |

Commands:

```sh
fandraudit --apk UnCrackable-Level1.apk --package owasp.mstg.uncrackable1 \
  --serial "$SERIAL" --dynamic --duration 15 --report reports/uncrackable-l1
fandraudit --apk UnCrackable-Level2.apk --package owasp.mstg.uncrackable2 \
  --serial "$SERIAL" --dynamic --spawn --duration 12 --report reports/uncrackable-l2
fandraudit --apk UnCrackable-Level3.apk --package owasp.mstg.uncrackable3 \
  --serial "$SERIAL" --dynamic --spawn --duration 12 --report reports/uncrackable-l3
```

What the runtime pass added:

- **L1 and L2:** `java.io.File.exists` probes for `/product/bin/su`,
  `/apex/*/bin/su` and `/system_ext/bin/su`, all called from
  `sg.vantagepoint.a.b.a` inside `MainActivity.onCreate`; the last path
  returned `true` on this rooted device. L2 also called
  `android.os.Debug.isDebuggerConnected` from an `AsyncTask` and got `false`.
- **L3:** the same five `File.exists` probes and the `Debug.isDebuggerConnected`
  check, captured before the process died. The session error preserves the
  tombstone: `libfoo.so` `goodbye()+12` called `raise` and the process died on
  `SIGABRT`. That is the native anti-Frida path found statically actually
  firing once the agent was attached — the run was cut short by the target,
  not by the harness.

Why L2 and L3 needed `--spawn`: both run their startup checks in `onCreate`
and then terminate. L2 crashes at ~1 s while building its "Root detected"
dialog (`BinderProxy.transactNative: Bad file descriptor` on Android 16);
L3 dies on a `Trace/BPT trap`, consistent with its native anti-debug, once
Frida is attached. Attaching by PID after `am start` cannot win that race.
`--spawn` starts the process suspended, loads the agent, and resumes it, so
the hooks are in place when `onCreate` runs. The reports record the resulting
`process-terminated` / `Crash(...)` detach reasons verbatim, and the duration
is measured wall-clock time rather than the requested window.

Level 3's signature/integrity check is native and did not produce a runtime
event in this short session; its `signature_verification` verdict rests on the
static evidence. The runtime agent is deliberately not stealthy. If a target
detects it and exits (Level 3 contains anti-Frida checks), that is recorded in
the runtime session errors and in the per-check notes rather than hidden or
worked around. A missing runtime observation never downgrades a static
`found`.
