# fandraudit

A small, white-hat Android protection audit toolkit. It answers four questions
about an APK, statically by default and optionally with a live Frida session:

| Check | Question |
| --- | --- |
| `root_detection` | Does the app try to detect a rooted device? |
| `anti_debug` | Does it try to detect a debugger or instrumentation? |
| `ssl_pinning` | Does it pin certificates or replace the platform trust store? |
| `signature_verification` | Does it verify its own signing certificate / integrity? |

Every verdict is one of **found**, **not-found** or **inconclusive**, and every
hit carries concrete evidence: the matched string, class, method, field, type,
resource or native-library offset that made the detector fire. Reports are
written as Markdown and JSON.

The reference targets are the official OWASP MASTG UnCrackable Level 1-3
crackmes. They are deliberately vulnerable training apps, which makes them a
good calibration set: the tool must find what is there, and must not invent
what is not.

## White-hat scope

This tool is for **authorized** security work only:

- your own lab devices and applications;
- the OWASP MASTG UnCrackable crackmes;
- applications you have explicit written permission to assess.

It is **not** for attacking third-party commercial apps, cracking paid
software or licences, bypassing DRM or anti-cheat, or building evasion. The
runtime agent is deliberately visible: it installs Java and native hooks and
makes no attempt to hide from anti-Frida checks. If a target detects it and
exits, that is reported as an observation, not worked around.

No APKs, signing keys, tokens, cookies or device data belong in this
repository. The synthetic fixtures generated for tests are detector inputs,
not installable applications.

## Install

Python 3.10+.

```sh
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"        # static analysis + tests
pip install -e ".[dynamic]"    # adds frida for live sessions
```

The Frida agent is shipped pre-bundled as `fandraudit/agent.bundle.js`, so the
static and dynamic paths work from a plain install. Rebuilding the agent is
only needed after editing `agent/audit.ts` (see [Building the agent](#building-the-agent)).

`adb` is required only for `--package` (pull from a device) and `--dynamic`.
Set `ADB=/path/to/adb` if it is not on `PATH`; the usual SDK locations are also
searched.

## Quick start

```sh
fandraudit --self-test
```

The self-test builds a positive-control DEX (root paths, debugger checks,
certificate pinner, signature comparison) and a negative-control DEX, runs the
full rule engine against both, and prints one `[PASS]`/`[FAIL]` line per check.
It exits non-zero on any failure. The official crackmes do not use certificate
pinning, so this synthetic positive control is what proves the SSL detector can
fire at all.

Static audit of an APK file:

```sh
fandraudit --apk UnCrackable-Level1.apk --report reports/uncrackable-l1
```

Audit an installed package (the APK is pulled with `adb`):

```sh
fandraudit --package owasp.mstg.uncrackable1 --report reports/uncrackable-l1
```

Live audit on a device with frida-server running:

```sh
fandraudit --package owasp.mstg.uncrackable1 --dynamic \
  --serial <serial> --duration 15 --report reports/uncrackable-l1
```

Useful options:

```
--apk PATH            APK file to inspect
--package NAME        installed package; pulled via adb when --apk is absent
--serial SERIAL       adb/frida device serial (default: the only attached device)
--dynamic             attach the Frida agent and record runtime observations
--duration SECONDS    observation window after the agent is ready (default 12)
--activity NAME       activity relaunched once hooks are installed
--spawn               spawn the app suspended; install hooks before it starts
--no-relaunch         do not relaunch the activity after attaching
--report DIR          write report.md and report.json into DIR
--rules PATH          alternative rules.json
--self-test           run generated positive/negative controls
--verbose             print runtime events as they arrive
```

Exit codes: `0` audit completed (regardless of verdicts), `2` usage / device /
parse error, `3` self-test failure.

## How detection works

### Static engine

The APK is opened as a zip. `AndroidManifest.xml` and `res/xml/*.xml` are
decoded with a small AXML parser; every `classes*.dex` is parsed with a
pure-Python DEX reader (string, type, proto, field, method, class-def and
class-data tables); native libraries are scanned as ASCII strings. No
decompiler and no external tooling are involved.

The parsers produce an index with one text per item and a source label:
`dex_string`, `dex_type`, `dex_method`, `dex_field`, `dex_class`,
`class_implements`, `manifest_string`, `resource_string`, `native_string`,
`file_name`.

`fandraudit/rules.json` defines checks and their signals. A signal matches
only within its declared sources, and supports:

- `any`: at least one regex must match;
- `all`: every regex must match somewhere in the declared sources;
- `none`: no regex may match (used to exclude known-benign combinations).

Signals are `strong` (the capability is explicit) or `weak` (suggestive but
common). A check's static verdict is:

| Condition | Verdict | Confidence |
| --- | --- | --- |
| any strong signal | found | high |
| at least two weak signals | found | medium |
| exactly one weak signal | inconclusive | low |
| no signal | not-found | high |
| no DEX parsed and parse errors exist | inconclusive | low |

Evidence is retained per signal (up to six indexed items), so a report can show
exactly which artifact matched.

### Dynamic pass

With `--dynamic`, the tool:

1. resolves the package to a PID with `adb shell pidof` (launching the app if
   needed);
2. attaches Frida to that PID;
3. loads `agent.bundle.js`, which installs Java and native hooks and reports
   `ready` with the number of hooks installed;
4. relaunches the manifest's main activity with
   `am start -f 0x18000000` (`NEW_TASK | MULTIPLE_TASK`) while the hooks stay
   installed, so `onCreate` runs again under observation;
5. records events for the configured duration, then detaches.

`CLEAR_TASK` was avoided on purpose: destroying the previous activity while
the Frida Java bridge is loaded crashed ART on the Android 16 validation
device (`FindFieldJNI` during `handleDestroyActivity`). `MULTIPLE_TASK` starts
a fresh instance without tearing the old one down. The reported duration is
measured wall-clock time, so a session that detaches early (crash, app exit)
says so instead of claiming the full window.

If the app exits during startup — UnCrackable L2 dies in `onCreate` while
showing its root dialog on Android 16, before an attach can land — use
`--spawn`. The app is spawned suspended, the agent is loaded, and only then is
the process resumed, so the startup checks run with hooks already in place.
`--spawn` ignores `--no-relaunch`/`--activity`: the process is launched once.

A strong runtime observation is proof that the protection executed, so it
promotes the check to **found / high**. Weak runtime signals are treated like
weak static signals (two distinct signals → **found / medium**, one →
**inconclusive / low**); a weak signal never lowers a static **found**. The
absence of an observation proves nothing: it never turns a static found into
not-found. This asymmetry is stated in the report.

Hooks include file existence/readability probes (root paths, `/proc/self/status`,
`/proc/self/maps`), `Runtime.exec` / `ProcessBuilder.start`,
`Debug.isDebuggerConnected` / `waitingForDebugger`, stack-trace APIs,
`System.getProperty`, `PackageManager.getPackageInfo` with signature flags,
`Signature.toByteArray`, `MessageDigest.digest`,
`SSLContext.init`, OkHttp `CertificatePinner.check`,
`HttpsURLConnection.setHostnameVerifier`,
`X509TrustManagerExtensions.checkServerTrusted`, and native
`ptrace` / `open` / `openat`. Stack traces are captured where useful.

Attach-by-PID is deliberate. On the lab device used for validation,
`device.spawn()` timed out, while attaching to a running PID was reliable.
Relaunching the activity is what recovers startup checks.

## What can fool each check

Each check's `limitations` field is included verbatim in the report. In
short:

- **Root detection**: encrypted or computed strings, checks implemented purely
  in native code without recognisable literals, or a root-hiding solution that
  makes the classic paths invisible. Conversely, a bundled third-party library
  may contain root-related strings without the app calling that code.
- **Anti-debug**: direct `syscall` instructions, inline syscall stubs, native
  `ptrace` calls whose symbols are stripped, or checks hidden behind
  obfuscation. A static hit shows capability, not that every path reaches it.
- **SSL pinning**: pins stored server-side, inside a vendor SDK, in native code,
  or expressed through a framework not covered by the rules. A pinning library
  being present is capability evidence, not proof that a given connection is
  pinned. The official UnCrackable apps do not use pinning at all; the
  self-test positive control covers this detector.
- **Signature verification**: repackaging protection that compares a native
  checksum instead of the signing certificate (as UnCrackable L3 does) is
  reported under signature verification as an integrity signal, but it is not
  literally certificate comparison. Play Integrity and server-side checks are
  out of scope.

Static coverage is reported per run. Bytecode is not decompiled, so checks
assembled from computed values or reached only through reflection can be
missed; native code is searched as ASCII strings only.

## Reproducing on a physical device

The validation device was a Pixel 6a (`bluejay`), Android 16 / SDK 36,
arm64-v8a, rooted with Magisk. Any rooted arm64 device with USB debugging
should work.

1. **Install the official crackmes.** Download `UnCrackable-Level1.apk`,
   `Level2.apk` and `Level3.apk` from the OWASP MASTG repository:
   <https://github.com/OWASP/mastg/tree/master/Crackmes/Android>. Verify the
   package names are `owasp.mstg.uncrackable1`, `owasp.mstg.uncrackable2` and
   `owasp.mstg.uncrackable3`. Install them with `adb install`.

   On Android 16 the package verifier may block sideloaded debug-signed APKs.
   For the duration of the lab run it was disabled with:

   ```sh
   adb shell settings put global verifier_verify_adb_installs 0
   adb shell settings put global package_verifier_enable 0
   ```

   Restore the defaults afterwards:

   ```sh
   adb shell settings delete global verifier_verify_adb_installs
   adb shell settings delete global package_verifier_enable
   ```

2. **Start frida-server as root.** The server binary must match the installed
   Frida client major version. The validated setup used frida-server 17.31.0
   at `/data/local/tmp/frida-server`:

   ```sh
   adb push frida-server-17.31.0-android-arm64 /data/local/tmp/frida-server
   adb shell "su -c 'chmod 755 /data/local/tmp/frida-server'"
   adb shell 'su -c "nohup /data/local/tmp/frida-server >/data/local/tmp/fs.log 2>&1 &"'
   adb shell "su -c 'ps -A | grep frida-server'"
   ```

   `frida-ps -U` on the host should list device processes.

3. **Run the audit.** Static and dynamic, per crackme:

   ```sh
   fandraudit --package owasp.mstg.uncrackable1 --dynamic \
     --serial "$SERIAL" --duration 15 --report reports/uncrackable-l1
   fandraudit --package owasp.mstg.uncrackable2 --dynamic --spawn \
     --serial "$SERIAL" --duration 12 --report reports/uncrackable-l2
   fandraudit --package owasp.mstg.uncrackable3 --dynamic --spawn \
     --serial "$SERIAL" --duration 12 --report reports/uncrackable-l3
   ```

   L2 and L3 terminate during startup on this Android version (see the
   dynamic-pass notes above), so the recorded runs spawn them suspended and
   load the hooks before resuming. Replace `--spawn` with a plain `--dynamic`
   on a device where they stay alive.

4. **Stop frida-server** when finished:

   ```sh
   adb shell "su -c 'pkill -f frida-server'"
   ```

5. **Run the device tests** (skipped by default):

   ```sh
   FANDRAUDIT_DEVICE=1 FANDRAUDIT_SERIAL="$SERIAL" \
     python -m pytest tests/test_device.py -v
   ```

   `FANDRAUDIT_PACKAGE` overrides the package used by the installed-app test.

The real terminal transcripts and reports from the validation run are under
`reports/`; see `reports/README.md` for what was run and which caveats apply.

### Building the agent

Frida 17 removed the global `Java` bridge from plain scripts, so
`Java.perform(...)` is undefined in a script loaded as-is. The agent therefore
imports `frida-java-bridge@7.1.0` and is compiled ahead of time. If you edit
`agent/audit.ts`:

```sh
cd agent && npm install
cd .. && scripts/build-agent.sh
```

`FRIDA_COMPILE=/path/to/frida-compile` overrides the compiler binary; it ships
with `frida-tools` (`pip install frida-tools`) or as the `frida-compile` npm
package. `agent/node_modules` is not committed; the compiled bundle is.

## Reports

`--report DIR` writes:

- `report.md` — human-readable: target metadata and SHA-256, summary table,
  per-check verdict/confidence, static evidence table, runtime observations
  with stack traces, notes, limitations, runtime session details, coverage and
  the exact command to reproduce;
- `report.json` — the same data as structured JSON, including per-signal
  evidence and every dynamic event.

Reports state the mode (`static` or `static + dynamic`), the ruleset SHA-256,
the agent SHA-256, tool version and environment. A report is only as good as
its coverage section: parse errors are listed there and downgrade the affected
verdicts to `inconclusive`.

## Testing

```sh
pytest                  # 56 fast tests, no device required
ruff check .
ruff format --check .
```

Tests cover the DEX and AXML parsers, the rule engine and verdict thresholds,
`any`/`all`/`none` semantics, static/dynamic merging, JSON and Markdown
rendering, CLI behaviour, dynamic event normalization, and end-to-end runs
against generated positive and negative APK fixtures. Device tests are skipped
unless `FANDRAUDIT_DEVICE=1`; the manual procedure is above.

GitHub Actions runs lint, the test suite and `fandraudit --self-test` on
ubuntu-latest without a device or emulator.

## Repository layout

```
fandraudit/
  apk.py        zip/APK reader, manifest metadata, native strings
  axml.py       binary Android XML parser
  dex.py        DEX parser
  rules.py      rule loading, index building, static evaluation
  assess.py     static + dynamic verdict merging
  dynamic.py    Frida session orchestration
  device.py     adb helpers
  report.py     Markdown / JSON rendering
  rules.json    detection rules
  selftest.py   generated positive/negative controls
  dexbuild.py   synthetic DEX builder (used by tests and self-test)
  agent.bundle.js  compiled Frida agent
agent/          TypeScript source for the agent
scripts/        agent build script
tests/          pytest suite and AXML fixture writer
reports/        real validation output
```

## License

MIT. See [LICENSE](LICENSE).

Use only where you are authorized to do so.
