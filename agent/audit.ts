// fandraudit runtime agent.
//
// Frida 17 removed the implicit global `Java` bridge, so this agent imports
// frida-java-bridge explicitly and is bundled with frida-compile.  It only
// observes: every hook calls the original implementation and returns its
// result unchanged.

/// <reference path="./globals.d.ts" />
import Java from 'frida-java-bridge';

declare const rpc: any;

let installed = 0;
let stopped = false;
let captureDepth = 0;
let sawSignature = false;
let Log: any = null;
let Throwable: any = null;

const seen = new Set<string>();

const ROOT_PACKAGES = new Set([
  'com.topjohnwu.magisk',
  'eu.chainfire.supersu',
  'com.koushikdutta.superuser',
  'com.noshufou.android.su',
  'com.thirdparty.superuser',
  'me.phh.supersu',
  'com.zachsparrow.superuser',
]);

const SU_PATH =
  /^(?:\/system\/app\/Superuser\.apk|\/system\/bin\/\.ext\/\.su|\/system\/xbin\/daemonsu|\/system\/sd\/xbin\/su|\/system\/bin\/failsafe\/su|\/data\/local\/xbin\/su|\/data\/local\/bin\/su|\/data\/local\/su|\/sbin\/su|\/su\/bin\/su|\/system\/etc\/\.has_su_daemon|\/system\/etc\/\.installed_su_daemon|\/system\/etc\/init\.d\/99SuperSUDaemon)$/;

function stack(): string[] {
  if (captureDepth > 0 || !Log || !Throwable) return [];
  captureDepth++;
  try {
    const text: string = Log.getStackTraceString(Throwable.$new());
    return text
      .split('\n')
      .slice(1, 9)
      .map((line: string) => line.trim())
      .filter(
        (line: string) =>
          line.length > 0 &&
          !/fandraudit|frida|java\.lang\.reflect/.test(line),
      );
  } catch (e) {
    return [];
  } finally {
    captureDepth--;
  }
}

function ev(
  check: string,
  signal: string,
  source: string,
  hook: string,
  detail: string,
  withStack = true,
): void {
  if (stopped) return;
  const key = `${check}|${signal}|${detail}`;
  if (seen.has(key)) return;
  seen.add(key);
  send({
    type: 'event',
    check,
    signal,
    source,
    hook,
    detail: detail.slice(0, 1000),
    stack: withStack ? stack() : [],
    ts: Date.now() / 1000,
  });
}

function hookError(target: string, error: any): void {
  send({ type: 'hook_error', hook: target, message: String(error) });
}

function textOf(value: any): string {
  try {
    if (value === null || value === undefined) return '';
    if (typeof value === 'string') return value;
    const className = value.$className;
    if (className && className.startsWith('[')) {
      const parts: string[] = [];
      for (let i = 0; i < value.length; i++) parts.push(String(value[i]));
      return parts.join(' ');
    }
    if (typeof value.getAbsolutePath === 'function') {
      return String(value.getAbsolutePath());
    }
    return String(value);
  } catch (e) {
    return '';
  }
}

function packageNameOf(value: any): string {
  try {
    if (typeof value === 'string') return value;
    if (value && typeof value.getPackageName === 'function') {
      return String(value.getPackageName());
    }
  } catch (e) {
    // fall through
  }
  return textOf(value);
}

function classifyPath(
  path: string,
  hook: string,
  source: string,
  suffix = '',
): void {
  if (!path) return;
  const withStack = source === 'java';
  const detail = suffix ? `${path} -> ${suffix}` : path;
  if (
    SU_PATH.test(path) ||
    /\/su$/.test(path) ||
    /superuser/i.test(path) ||
    /daemonsu/i.test(path) ||
    /magisk/i.test(path)
  ) {
    ev('root_detection', 'root_binary_paths', source, hook, detail, withStack);
  }
  if (path === '/proc/self/status' || /^\/proc\/\d+\/status$/.test(path)) {
    ev('anti_debug', 'tracer_pid', source, hook, detail, withStack);
  }
  if (path === '/proc/self/maps') {
    ev('anti_debug', 'anti_frida_native', source, hook, detail, withStack);
  }
  if (/frida|gum-js-loop|gadget/i.test(path)) {
    ev('anti_debug', 'anti_frida_native', source, hook, detail, withStack);
  }
}

function eachOverload(
  className: string,
  method: string,
  handler: (self: any, args: any[], call: () => any) => any,
): boolean {
  let cls: any;
  try {
    cls = Java.use(className);
  } catch (e) {
    hookError(`${className}.${method}`, e);
    return false;
  }
  try {
    const target = cls[method];
    if (!target) return false;
    const overloads = target.overloads;
    for (const overload of overloads) {
      overload.implementation = function (this: any, ...args: any[]) {
        return handler(this, args, () => overload.call(this, ...args));
      };
    }
    installed++;
    return true;
  } catch (e) {
    hookError(`${className}.${method}`, e);
    return false;
  }
}

function eachConstructor(
  className: string,
  handler: (self: any, args: any[]) => void,
): boolean {
  let cls: any;
  try {
    cls = Java.use(className);
  } catch (e) {
    hookError(`${className}.$init`, e);
    return false;
  }
  try {
    for (const overload of cls.$init.overloads) {
      overload.implementation = function (this: any, ...args: any[]) {
        const result = overload.call(this, ...args);
        handler(this, args);
        return result;
      };
    }
    installed++;
    return true;
  } catch (e) {
    hookError(`${className}.$init`, e);
    return false;
  }
}

function installFileHooks(): void {
  eachOverload('java.io.File', 'exists', (self, args, call) => {
    const path = String(self.getAbsolutePath());
    const result = call();
    classifyPath(path, 'File.exists', 'java', String(result));
    return result;
  });
  eachOverload('java.io.File', 'canRead', (self, args, call) => {
    const path = String(self.getAbsolutePath());
    const result = call();
    classifyPath(path, 'File.canRead', 'java', String(result));
    return result;
  });
  eachConstructor('java.io.FileInputStream', (self, args) => {
    classifyPath(textOf(args[0]), 'FileInputStream.<init>', 'java');
  });
  eachConstructor('java.io.FileReader', (self, args) => {
    classifyPath(textOf(args[0]), 'FileReader.<init>', 'java');
  });
}

function installExecHooks(): void {
  eachOverload('java.lang.Runtime', 'exec', (self, args, call) => {
    const command = textOf(args[0]);
    const result = call();
    ev('root_detection', 'runtime_exec_api', 'java', 'Runtime.exec', command);
    return result;
  });
  eachOverload('java.lang.ProcessBuilder', 'start', (self, args, call) => {
    let command = '';
    try {
      command = textOf(self.command());
    } catch (e) {
      command = '';
    }
    const result = call();
    ev('root_detection', 'runtime_exec_api', 'java', 'ProcessBuilder.start', command);
    return result;
  });
}

function installDebugHooks(): void {
  eachOverload('android.os.Debug', 'isDebuggerConnected', (self, args, call) => {
    const result = call();
    ev('anti_debug', 'is_debugger_connected', 'java', 'Debug.isDebuggerConnected', `returned ${result}`);
    return result;
  });
  eachOverload('android.os.Debug', 'waitingForDebugger', (self, args, call) => {
    const result = call();
    ev('anti_debug', 'waiting_for_debugger', 'java', 'Debug.waitingForDebugger', `returned ${result}`);
    return result;
  });
  eachOverload('java.lang.Throwable', 'getStackTrace', (self, args, call) => {
    const result = call();
    if (captureDepth === 0) {
      ev('anti_debug', 'stack_trace_inspection', 'java', 'Throwable.getStackTrace', '');
    }
    return result;
  });
  eachOverload('java.lang.Thread', 'getStackTrace', (self, args, call) => {
    const result = call();
    if (captureDepth === 0) {
      ev('anti_debug', 'stack_trace_inspection', 'java', 'Thread.getStackTrace', '');
    }
    return result;
  });
  eachOverload('java.lang.Thread', 'getAllStackTraces', (self, args, call) => {
    const result = call();
    if (captureDepth === 0) {
      ev('anti_debug', 'stack_trace_inspection', 'java', 'Thread.getAllStackTraces', '');
    }
    return result;
  });
  eachOverload('java.lang.System', 'getProperty', (self, args, call) => {
    const key = textOf(args[0]);
    const result = call();
    if (/^ro\.(build\.tags|debuggable)$/.test(key)) {
      ev('root_detection', 'test_keys_literal', 'java', 'System.getProperty', `${key}=${result}`);
    }
    return result;
  });
}

function installPackageHooks(): void {
  eachOverload(
    'android.content.pm.PackageManager',
    'getPackageInfo',
    (self, args, call) => {
      const name = packageNameOf(args[0]);
      let flags = 0;
      for (const arg of args) {
        if (typeof arg === 'number') flags = arg;
      }
      const result = call();
      const wantsSignatures = (flags & 0x00000040) !== 0 || (flags & 0x08000000) !== 0;
      if (wantsSignatures) {
        ev(
          'signature_verification',
          'package_info_signatures',
          'java',
          'PackageManager.getPackageInfo',
          `${name} flags=0x${flags.toString(16)}`,
        );
      }
      if (ROOT_PACKAGES.has(name)) {
        ev('root_detection', 'root_package_names', 'java', 'PackageManager.getPackageInfo', name);
      }
      return result;
    },
  );
  eachOverload(
    'android.content.pm.PackageManager',
    'getApplicationInfo',
    (self, args, call) => {
      const name = packageNameOf(args[0]);
      const result = call();
      let flags = 0;
      try {
        flags = result.flags.value;
      } catch (e) {
        flags = 0;
      }
      ev(
        'anti_debug',
        'application_info_flags',
        'java',
        'PackageManager.getApplicationInfo',
        `${name} flags=0x${flags.toString(16)}`,
      );
      return result;
    },
  );
}

function installSignatureHooks(): void {
  eachOverload(
    'android.content.pm.Signature',
    'toByteArray',
    (self, args, call) => {
      const result = call();
      sawSignature = true;
      let length = -1;
      try {
        length = result.length;
      } catch (e) {
        length = -1;
      }
      ev(
        'signature_verification',
        'signature_to_byte_array',
        'java',
        'Signature.toByteArray',
        `length=${length}`,
      );
      return result;
    },
  );
  eachOverload('java.security.MessageDigest', 'digest', (self, args, call) => {
    const result = call();
    if (sawSignature) {
      ev(
        'signature_verification',
        'signature_hash_comparison',
        'java',
        'MessageDigest.digest',
        'digest computed after a signature read',
      );
    }
    return result;
  });
}

function trustManagerNames(value: any): string[] {
  const names: string[] = [];
  try {
    for (let i = 0; i < value.length; i++) {
      names.push(String(value[i].$className));
    }
  } catch (e) {
    // ignore
  }
  return names;
}

function installSslHooks(): void {
  eachOverload(
    'javax.net.ssl.SSLContext',
    'init',
    (self, args, call) => {
      const result = call();
      const managers = trustManagerNames(args[1]);
      const custom = managers.some(
        (name) =>
          !/TrustManagerImpl|X509TrustManagerImpl|X509TrustManager|TrustManagerFactory/i.test(
            name,
          ),
      );
      ev(
        'ssl_pinning',
        custom ? 'custom_trust_manager' : 'ssl_context_init',
        'java',
        'SSLContext.init',
        `trustManagers=[${managers.join(', ')}]`,
      );
      return result;
    },
  );
  for (const className of ['okhttp3.CertificatePinner', 'com.android.okhttp.CertificatePinner']) {
    try {
      Java.use(className);
    } catch (e) {
      continue; // pinning library not present in this app
    }
    eachOverload(className, 'check', (self, args, call) => {
      const host = textOf(args[0]);
      const result = call();
      ev('ssl_pinning', 'okhttp_certificate_pinner', 'java', `${className}.check`, host);
      return result;
    });
  }
  eachOverload(
    'javax.net.ssl.HttpsURLConnection',
    'setHostnameVerifier',
    (self, args, call) => {
      const result = call();
      let name = '';
      try {
        name = String(args[0].$className);
      } catch (e) {
        name = '';
      }
      ev('ssl_pinning', 'hostname_verifier', 'java', 'HttpsURLConnection.setHostnameVerifier', name);
      return result;
    },
  );
  eachOverload(
    'android.net.http.X509TrustManagerExtensions',
    'checkServerTrusted',
    (self, args, call) => {
      const result = call();
      ev(
        'ssl_pinning',
        'x509_trust_manager_extensions',
        'java',
        'X509TrustManagerExtensions.checkServerTrusted',
        textOf(args[1]),
      );
      return result;
    },
  );
}

function nativeExport(name: string): NativePointer | null {
  try {
    return Process.getModuleByName('libc.so').getExportByName(name);
  } catch (e) {
    // fall through
  }
  try {
    return (Module as any).getGlobalExportByName(name);
  } catch (e) {
    // fall through
  }
  return null;
}

function installNativeHooks(): void {
  const ptrace = nativeExport('ptrace');
  if (ptrace) {
    Interceptor.attach(ptrace, {
      onEnter(args) {
        const request = args[0].toInt32();
        const pid = args[1].toInt32();
        ev(
          'anti_debug',
          'native_ptrace',
          'native',
          'ptrace',
          `request=${request} pid=${pid}`,
          false,
        );
      },
    });
    installed++;
  }

  for (const name of ['open', 'openat']) {
    const address = nativeExport(name);
    if (!address) continue;
    Interceptor.attach(address, {
      onEnter(args) {
        try {
          const pointer = name === 'open' ? args[0] : args[1];
          const path = pointer.readUtf8String(4096);
          if (path) classifyPath(path, name, 'native');
        } catch (e) {
          // not a readable path (AT_FDCWD variants, etc.)
        }
      },
    });
    installed++;
  }
}

function installAll(): void {
  Log = Java.use('android.util.Log');
  Throwable = Java.use('java.lang.Throwable');
  installFileHooks();
  installExecHooks();
  installDebugHooks();
  installPackageHooks();
  installSignatureHooks();
  installSslHooks();
  installNativeHooks();
}

rpc.exports = {
  start(_config: any) {
    stopped = false;
    Java.perform(() => {
      try {
        installAll();
        send({
          type: 'ready',
          hooks: installed,
          java: true,
          android: (Java as any).androidVersion,
        });
      } catch (e) {
        send({ type: 'fatal', message: String(e) });
      }
    });
    return true;
  },
  stop() {
    stopped = true;
    return true;
  },
};
