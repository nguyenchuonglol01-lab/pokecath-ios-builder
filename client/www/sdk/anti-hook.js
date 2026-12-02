/**
 * client/www/sdk/anti-hook.js
 * Runtime Anti-Hook & Anti-Tamper Guard (MUST be loaded as the very first script).
 * Captures immutable references to native Fetch, WebCrypto, Blob URL, and DOM APIs
 * before any injected script or extension can hook them, and continuously audits
 * for monkey-patching / Proxy hooks / Frida markers.
 */
(function (global) {
  'use strict';

  const SEAL = Symbol('pc_vault_official_wrapper');
  const nativeFnToString = Function.prototype.toString;
  const nativeFetch = typeof global.fetch === 'function' ? global.fetch.bind(global) : null;
  const nativeCreateObjectURLRaw = global.URL && typeof global.URL.createObjectURL === 'function'
    ? global.URL.createObjectURL : null;
  const nativeCreateObjectURL = nativeCreateObjectURLRaw ? nativeCreateObjectURLRaw.bind(global.URL) : null;
  const createObjectUrlWasNative = nativeCreateObjectURLRaw
    ? (() => { try { return nativeFnToString.call(nativeCreateObjectURLRaw).indexOf('[native code]') !== -1; } catch { return false; } })()
    : false;
  const nativeRevokeObjectURL = global.URL && typeof global.URL.revokeObjectURL === 'function'
    ? global.URL.revokeObjectURL.bind(global.URL) : null;
  const nativeToDataURL = global.HTMLCanvasElement && global.HTMLCanvasElement.prototype
    ? global.HTMLCanvasElement.prototype.toDataURL : null;
  const nativeToBlob = global.HTMLCanvasElement && global.HTMLCanvasElement.prototype
    ? global.HTMLCanvasElement.prototype.toBlob : null;
  const nativeImgSrcDesc = global.HTMLImageElement && global.HTMLImageElement.prototype
    ? Object.getOwnPropertyDescriptor(global.HTMLImageElement.prototype, 'src') : null;
  const nativeSetAttribute = global.Element && global.Element.prototype
    ? global.Element.prototype.setAttribute : null;

  const subtle = global.crypto && global.crypto.subtle ? global.crypto.subtle : null;
  const nativeSubtle = subtle ? Object.freeze({
    generateKey: subtle.generateKey.bind(subtle),
    exportKey: subtle.exportKey.bind(subtle),
    importKey: subtle.importKey.bind(subtle),
    deriveBits: subtle.deriveBits.bind(subtle),
    decrypt: subtle.decrypt.bind(subtle),
    encrypt: subtle.encrypt.bind(subtle),
    sign: subtle.sign.bind(subtle),
    digest: subtle.digest.bind(subtle),
    _refs: {
      decrypt: subtle.decrypt,
      sign: subtle.sign,
      deriveBits: subtle.deriveBits,
      importKey: subtle.importKey,
      exportKey: subtle.exportKey
    }
  }) : null;

  let expectedFetchRef = global.fetch;
  let expectedImgSetRef = nativeImgSrcDesc ? nativeImgSrcDesc.set : null;
  let bootstrapLocked = false;
  let tripped = false;
  let tripReason = null;
  let auditTimer = null;
  const tamperListeners = new Set();

  function isNativeCode(fn) {
    if (typeof fn !== 'function') return false;
    try {
      const s = nativeFnToString.call(fn);
      return s.indexOf('[native code]') !== -1;
    } catch {
      return false;
    }
  }

  function detectNativeHookMarkers() {
    const suspiciousGlobals = [
      '__FRIDA__', '_frida_', 'frida', '__OBJECTION__', '__XPOSED__',
      '__PC_RIPPER__', '__HOOK_DUMP__', 'mitmproxy_hook'
    ];
    for (let i = 0; i < suspiciousGlobals.length; i++) {
      if (suspiciousGlobals[i] in global) {
        return 'suspicious_global:' + suspiciousGlobals[i];
      }
    }
    return null;
  }

  function runAudit() {
    if (tripped) return { ok: false, reason: tripReason };

    // 1. Check fetch integrity (must be original or our sealed official wrapper)
    if (global.fetch !== expectedFetchRef) {
      if (!(global.fetch && global.fetch[SEAL] === true)) {
        return { ok: false, reason: 'fetch_hook_detected' };
      }
    }

    // 2. Check URL.createObjectURL has not been hooked to steal decrypted Blobs
    if (global.URL && typeof global.URL.createObjectURL === 'function') {
      if (nativeCreateObjectURLRaw && global.URL.createObjectURL !== nativeCreateObjectURLRaw) {
        return { ok: false, reason: 'createObjectURL_hook_detected' };
      }
      if (createObjectUrlWasNative && !isNativeCode(global.URL.createObjectURL)) {
        return { ok: false, reason: 'createObjectURL_hook_detected' };
      }
    }

    // 3. Check WebCrypto subtle primitives have not been monkey-patched to dump keys/plaintext
    if (subtle && nativeSubtle) {
      const r = nativeSubtle._refs;
      if (
        subtle.decrypt !== r.decrypt ||
        subtle.sign !== r.sign ||
        subtle.deriveBits !== r.deriveBits ||
        subtle.importKey !== r.importKey ||
        subtle.exportKey !== r.exportKey
      ) {
        return { ok: false, reason: 'webcrypto_hook_detected' };
      }
    }

    // 4. Check Canvas readback methods against silent sprite-ripping hooks
    if (global.HTMLCanvasElement && global.HTMLCanvasElement.prototype) {
      if (nativeToDataURL && global.HTMLCanvasElement.prototype.toDataURL !== nativeToDataURL) {
        return { ok: false, reason: 'canvas_toDataURL_hook_detected' };
      }
      if (nativeToBlob && global.HTMLCanvasElement.prototype.toBlob !== nativeToBlob) {
        return { ok: false, reason: 'canvas_toBlob_hook_detected' };
      }
    }

    // 5. Check HTMLImageElement.prototype.src descriptor wasn't hijacked by a 3rd-party ripper
    if (global.HTMLImageElement && global.HTMLImageElement.prototype && expectedImgSetRef) {
      const cur = Object.getOwnPropertyDescriptor(global.HTMLImageElement.prototype, 'src');
      if (!cur || cur.set !== expectedImgSetRef) {
        return { ok: false, reason: 'image_src_hook_detected' };
      }
    }

    // 6. Check Frida / instrumentation global markers
    const marker = detectNativeHookMarkers();
    if (marker) {
      return { ok: false, reason: marker };
    }

    return { ok: true, reason: null };
  }

  function trip(reason, detail) {
    if (tripped) return;
    tripped = true;
    tripReason = String(reason || 'tamper_detected');
    if (auditTimer) {
      clearInterval(auditTimer);
      auditTimer = null;
    }
    for (const fn of tamperListeners) {
      try { fn(tripReason, detail || null); } catch {}
    }
  }

  function startWatchdog(intervalMs = 3500) {
    if (auditTimer) clearInterval(auditTimer);
    auditTimer = setInterval(() => {
      const res = runAudit();
      if (!res.ok) trip(res.reason, { at: Date.now() });
    }, intervalMs);
  }

  function registerOfficialFetch(wrapperFn) {
    if (bootstrapLocked) return;
    Object.defineProperty(wrapperFn, SEAL, { value: true, enumerable: false, configurable: false, writable: false });
    expectedFetchRef = wrapperFn;
    global.fetch = wrapperFn;
  }

  function adoptTrustedBootstrapFetch() {
    if (bootstrapLocked) return;
    if (typeof global.fetch === 'function' && global.fetch !== expectedFetchRef) {
      try {
        Object.defineProperty(global.fetch, SEAL, { value: true, enumerable: false, configurable: false, writable: false });
      } catch {}
      expectedFetchRef = global.fetch;
    }
  }

  function sealBootstrapComplete() {
    adoptTrustedBootstrapFetch();
    bootstrapLocked = true;
  }

  function registerOfficialImgSetter(setterFn) {
    expectedImgSetRef = setterFn;
  }

  const guardApi = Object.freeze({
    get tripped() { return tripped; },
    get tripReason() { return tripReason; },
    nativeFetch,
    nativeCreateObjectURL,
    nativeRevokeObjectURL,
    nativeSubtle,
    nativeImgSrcDesc,
    nativeSetAttribute,
    runAudit,
    trip,
    startWatchdog,
    registerOfficialFetch,
    adoptTrustedBootstrapFetch,
    sealBootstrapComplete,
    registerOfficialImgSetter,
    onTamper(cb) {
      if (typeof cb === 'function') tamperListeners.add(cb);
      return () => tamperListeners.delete(cb);
    }
  });

  // Expose strictly non-configurable so attackers cannot overwrite the guard object
  Object.defineProperty(global, '__PC_ANTI_HOOK__', {
    value: guardApi,
    writable: false,
    configurable: false,
    enumerable: false
  });
})(typeof window !== 'undefined' ? window : globalThis);
