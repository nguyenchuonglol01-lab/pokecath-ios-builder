/**
 * client/www/sdk/vault-crypto.js
 * Pure WebCrypto (non-extractable CryptoKey) implementation for:
 *  - Ephemeral ECDH P-256 keypair + HKDF-SHA256 -> AES-256-GCM + HMAC-SHA256
 *  - AES-256-GCM authenticated envelope unsealing with AAD verification
 *  - Canonical HTTP request HMAC-SHA256 signing + anti-replay nonce generation
 *  - Attestation PoW solver & Thin-Client SDK SHA-256 self-integrity verifier
 */
(function (global) {
  'use strict';

  const guard = global.__PC_ANTI_HOOK__;
  if (!guard || !guard.nativeSubtle) {
    throw new Error('WebCrypto subtle API unavailable (use HTTPS, localhost, Capacitor, or Electron)');
  }
  const subtle = guard.nativeSubtle;
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  function toHex(buf) {
    const u8 = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let out = '';
    for (let i = 0; i < u8.length; i++) out += u8[i].toString(16).padStart(2, '0');
    return out;
  }

  function toBase64Url(buf) {
    const u8 = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function fromBase64Url(str) {
    const pad = '='.repeat((4 - (str.length % 4)) % 4);
    const b64 = (str + pad).replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function randomHex(byteLen = 16) {
    const u8 = new Uint8Array(byteLen);
    global.crypto.getRandomValues(u8);
    return toHex(u8);
  }

  async function sha256Bytes(data) {
    const input = typeof data === 'string' ? enc.encode(data) : data;
    return new Uint8Array(await subtle.digest('SHA-256', input));
  }

  async function sha256Hex(data) {
    return toHex(await sha256Bytes(data));
  }

  function countLeadingZeroBits(u8) {
    let bits = 0;
    for (let i = 0; i < u8.length; i++) {
      const b = u8[i];
      if (b === 0) bits += 8;
      else {
        bits += Math.clz32(b) - 24;
        break;
      }
    }
    return bits;
  }

  async function solvePow(nonceHex, deviceFp, powBits) {
    let sol = 0;
    while (true) {
      const s = sol.toString(36);
      const digest = await sha256Bytes(`${nonceHex}:${deviceFp}:${s}`);
      if (countLeadingZeroBits(digest) >= powBits) return s;
      sol++;
      if ((sol & 255) === 0) await Promise.resolve();
    }
  }

  async function generateEcdhKeyPair() {
    // Private key is NON-EXTRACTABLE in RAM!
    const kp = await subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      ['deriveBits']
    );
    const rawPub = new Uint8Array(await subtle.exportKey('raw', kp.publicKey));
    return {
      privateKey: kp.privateKey,
      publicKeyRawB64Url: toBase64Url(rawPub)
    };
  }

  /**
   * Derive NON-EXTRACTABLE AES-256-GCM + HMAC-SHA256 CryptoKeys matching server/security/crypto.mjs!
   */
  async function deriveVaultKeys(clientPrivateKey, serverPubRawB64Url, sessionId, epoch) {
    const serverPubBytes = fromBase64Url(serverPubRawB64Url);
    const serverPubKey = await subtle.importKey(
      'raw',
      serverPubBytes,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      []
    );
    const sharedBits = await subtle.deriveBits(
      { name: 'ECDH', public: serverPubKey },
      clientPrivateKey,
      256
    );
    const hkdfKey = await subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveBits']);
    // Wipe temporary sharedBits buffer immediately
    new Uint8Array(sharedBits).fill(0);

    const salt = enc.encode(`pc-vault-v1:${sessionId}:${epoch}`);
    const aesBits = await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('pokecath-aes-256-gcm') },
      hkdfKey,
      256
    );
    const hmacBits = await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('pokecath-hmac-sha256') },
      hkdfKey,
      256
    );

    // Non-extractable keys: even DevTools heap inspection cannot call exportKey()!
    const aesKey = await subtle.importKey('raw', aesBits, { name: 'AES-GCM' }, false, ['decrypt']);
    const hmacKey = await subtle.importKey('raw', hmacBits, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    new Uint8Array(aesBits).fill(0);
    new Uint8Array(hmacBits).fill(0);
    return { aesKey, hmacKey };
  }

  async function signRequest(hmacKey, { method, path, ts, nonce, epoch, deviceFp, bodyBytes }) {
    const bodyHash = await sha256Hex(bodyBytes || new Uint8Array(0));
    const canonical = [
      String(method || 'POST').toUpperCase(),
      String(path || '/'),
      String(ts),
      String(nonce),
      String(epoch),
      String(deviceFp),
      bodyHash
    ].join('\n');
    const sigBuf = await subtle.sign('HMAC', hmacKey, enc.encode(canonical));
    return toHex(sigBuf);
  }

  /**
   * Unseal server binary AES-256-GCM envelope:
   *   [0]=ver(1) [1..4]=epoch(u32BE) [5..16]=iv(12) [17..32]=tag(16) [33..]=ct
   */
  async function openEnvelope(envBuf, aesKey, { sessionId, purpose }) {
    const u8 = envBuf instanceof Uint8Array ? envBuf : new Uint8Array(envBuf);
    if (u8.length < 33 || u8[0] !== 0x01) {
      throw new Error('corrupt_vault_envelope');
    }
    const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    const epoch = dv.getUint32(1, false);
    const iv = u8.subarray(5, 17);
    const tag = u8.subarray(17, 33);
    const ct = u8.subarray(33);

    // WebCrypto expects ciphertext || authTag concatenated
    const combined = new Uint8Array(ct.length + 16);
    combined.set(ct, 0);
    combined.set(tag, ct.length);

    const aad = enc.encode(`${sessionId}|${epoch}|${purpose}`);
    const plainBuf = await subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
      aesKey,
      combined
    );
    return { epoch, plaintext: new Uint8Array(plainBuf) };
  }

  async function gunzipBytes(u8) {
    if (typeof global.DecompressionStream !== 'function') {
      throw new Error('DecompressionStream_unavailable');
    }
    const ds = new global.DecompressionStream('gzip');
    const writer = ds.writable.getWriter();
    writer.write(u8);
    writer.close();
    const out = await new Response(ds.readable).arrayBuffer();
    return new Uint8Array(out);
  }

  function detectPlatform() {
    if (global.__PC_DESKTOP__ && global.__PC_DESKTOP__.platform === 'pc-desktop') return 'pc-desktop';
    if (global.Capacitor && typeof global.Capacitor.getPlatform === 'function') {
      const p = global.Capacitor.getPlatform();
      if (p === 'android') return 'android-apk';
      if (p === 'ios') return 'ios-ipa';
    }
    const proto = global.location ? global.location.protocol : '';
    if (proto === 'capacitor:') return 'android-apk';
    if (proto === 'ionic:') return 'ios-ipa';
    return 'web-thin';
  }

  async function computeDeviceFingerprint() {
    if (global.__PC_DESKTOP__ && global.__PC_DESKTOP__.deviceHash) {
      return String(global.__PC_DESKTOP__.deviceHash).toLowerCase();
    }
    let stableId = '';
    try {
      stableId = global.localStorage.getItem('pc_vault_dev_id') || '';
      if (!stableId) {
        stableId = randomHex(16);
        global.localStorage.setItem('pc_vault_dev_id', stableId);
      }
    } catch {
      stableId = randomHex(16);
    }
    const nav = global.navigator || {};
    const scr = global.screen || {};
    const raw = [
      detectPlatform(),
      stableId,
      nav.language || '',
      nav.hardwareConcurrency || 0,
      scr.width || 0,
      scr.height || 0
    ].join('|');
    return sha256Hex(raw);
  }

  async function computeLocalSdkHash(sdkFiles) {
    const list = (Array.isArray(sdkFiles) && sdkFiles.length)
      ? sdkFiles
      : ['sdk/anti-hook.js', 'sdk/vault-crypto.js', 'sdk/asset-bridge.js', 'sdk/bootstrap.js'];
    let manifestStr = '';
    for (let i = 0; i < list.length; i++) {
      const rel = list[i];
      const resp = await guard.nativeFetch(rel, { cache: 'no-store' });
      if (!resp.ok) throw new Error('sdk_self_read_failed:' + rel);
      const bytes = new Uint8Array(await resp.arrayBuffer());
      const digest = await sha256Hex(bytes);
      manifestStr += rel + ':' + digest + '\n';
    }
    return sha256Hex(manifestStr);
  }

  Object.defineProperty(global, '__PC_VAULT_CRYPTO__', {
    value: Object.freeze({
      enc,
      dec,
      toHex,
      toBase64Url,
      fromBase64Url,
      randomHex,
      sha256Hex,
      solvePow,
      generateEcdhKeyPair,
      deriveVaultKeys,
      signRequest,
      openEnvelope,
      gunzipBytes,
      detectPlatform,
      computeDeviceFingerprint,
      computeLocalSdkHash
    }),
    writable: false,
    configurable: false,
    enumerable: false
  });
})(typeof window !== 'undefined' ? window : globalThis);
