/**
 * client/www/sdk/asset-bridge.js
 * Transparent RAM-Only Encrypted HTTP Asset Bridge:
 *  - Intercepts PokeCath asset URLs (<img src="assets/...">, new Image(), CSS url(...), fetch('assets/...'))
 *  - Coalesces concurrent requests into signed encrypted HTTP micro-batches (up to 16 assets / request)
 *  - Decrypts AES-256-GCM batches ONLY in volatile RAM -> ephemeral Blob URLs (ZERO disk persistence!)
 *  - Routes relative /api/* calls transparently to configured Server Base URL (works in APK/iOS/Electron/Web!)
 */
(function (global) {
  'use strict';

  const guard = global.__PC_ANTI_HOOK__;
  const vc = global.__PC_VAULT_CRYPTO__;

  const BLANK_PIXEL = 'data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7';
  const MAX_BLOB_CACHE = 1200;
  const MAX_BATCH = 16;

  // Private closure state (NOT exposed on window!)
  let serverBase = '';
  let authToken = '';
  let deviceFp = '';
  let sessionId = '';
  let epoch = 1;
  let aesKey = null;
  let hmacKey = null;
  let pathToId = Object.create(null);
  let active = false;
  let rotateTimer = null;

  const blobCache = new Map();       // aid -> { url, mime, size }
  const inFlight = new Map();        // aid -> Promise<{ url, mime, bytes }>
  const pendingQueue = [];           // Array<{ aid, resolve, reject }>
  let batchTimer = null;
  let stats = { batches: 0, assetsDecrypted: 0, cacheHits: 0 };

  function normalizeAssetPath(raw) {
    if (typeof raw !== 'string') return null;
    const s = raw.trim();
    if (!s || /^(data:|blob:|https?:|capacitor:|ionic:|file:|javascript:|#)/i.test(s)) {
      // Check if it is an absolute URL pointing to our own origin's /assets/ or /icons/
      if (/^https?:\/\//i.test(s) && global.location) {
        try {
          const u = new URL(s);
          if (u.origin === global.location.origin && /^\/(assets|icons)\//i.test(u.pathname)) {
            return u.pathname.replace(/^\/+/, '').toLowerCase();
          }
        } catch {}
      }
      return null;
    }
    const clean = s.split('?')[0].split('#')[0].replace(/^\.\//, '').replace(/^\/+/, '');
    if (/^(assets|icons)\//i.test(clean)) {
      return clean.toLowerCase();
    }
    return null;
  }

  function resolveAssetId(rawPath) {
    const norm = normalizeAssetPath(rawPath);
    if (!norm) return null;
    return pathToId[norm] || null;
  }

  async function signedVaultPost(path, payloadObj) {
    if (!active || !hmacKey || !aesKey) throw new Error('vault_session_inactive');
    const audit = guard.runAudit();
    if (!audit.ok) {
      await reportTamperAndLock(audit.reason);
      throw new Error('anti_hook_triggered:' + audit.reason);
    }

    const bodyText = JSON.stringify(payloadObj || {});
    const bodyBytes = vc.enc.encode(bodyText);
    const ts = String(Date.now());
    const nonce = vc.randomHex(16);
    const sig = await vc.signRequest(hmacKey, {
      method: 'POST',
      path,
      ts,
      nonce,
      epoch,
      deviceFp,
      bodyBytes
    });

    const resp = await guard.nativeFetch(serverBase + path, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'authorization': 'Bearer ' + authToken,
        'x-pc-session': sessionId,
        'x-pc-device': deviceFp,
        'x-pc-ts': ts,
        'x-pc-nonce': nonce,
        'x-pc-epoch': String(epoch),
        'x-pc-sig': sig
      },
      body: bodyText
    });
    if (!resp.ok) {
      const txt = await resp.text().catch(() => '');
      throw new Error(`vault_http_${resp.status}:${txt}`);
    }
    return resp;
  }

  function unpackAssetBatchFrame(u8) {
    const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    let off = 0;
    const count = dv.getUint16(off, false);
    off += 2;
    const items = [];
    for (let i = 0; i < count; i++) {
      const idLen = u8[off++];
      const aid = vc.dec.decode(u8.subarray(off, off + idLen));
      off += idLen;
      const mimeLen = u8[off++];
      const mime = vc.dec.decode(u8.subarray(off, off + mimeLen));
      off += mimeLen;
      const dataLen = dv.getUint32(off, false);
      off += 4;
      const data = u8.slice(off, off + dataLen);
      off += dataLen;
      items.push({ aid, mime, data });
    }
    return items;
  }

  function putBlobCache(aid, url, mime, size) {
    if (blobCache.has(aid)) {
      const old = blobCache.get(aid);
      blobCache.delete(aid);
      if (old.url !== url) {
        try { guard.nativeRevokeObjectURL(old.url); } catch {}
      }
    }
    while (blobCache.size >= MAX_BLOB_CACHE) {
      const oldestKey = blobCache.keys().next().value;
      const oldest = blobCache.get(oldestKey);
      blobCache.delete(oldestKey);
      if (oldest) {
        try { guard.nativeRevokeObjectURL(oldest.url); } catch {}
      }
    }
    blobCache.set(aid, { url, mime, size });
  }

  async function flushBatch() {
    batchTimer = null;
    if (!pendingQueue.length || !active) return;

    // Drain up to MAX_BATCH unique asset IDs
    const batchEntries = [];
    const seen = new Set();
    while (pendingQueue.length && batchEntries.length < MAX_BATCH) {
      const job = pendingQueue.shift();
      if (seen.has(job.aid)) {
        // Attach to already-collected job in same batch
        batchEntries.find((b) => b.aid === job.aid).waiters.push(job);
      } else {
        seen.add(job.aid);
        batchEntries.push({ aid: job.aid, waiters: [job] });
      }
    }
    if (pendingQueue.length) {
      batchTimer = setTimeout(flushBatch, 4);
    }

    const ids = batchEntries.map((b) => b.aid);
    try {
      const resp = await signedVaultPost('/api/v1/vault/asset', { ids });
      const envBuf = new Uint8Array(await resp.arrayBuffer());
      const { plaintext } = await vc.openEnvelope(envBuf, aesKey, {
        sessionId,
        purpose: 'asset-batch'
      });
      const unpacked = unpackAssetBatchFrame(plaintext);
      const byId = new Map();
      for (const it of unpacked) byId.set(it.aid, it);
      stats.batches++;

      for (const entry of batchEntries) {
        const it = byId.get(entry.aid);
        if (!it) {
          for (const w of entry.waiters) w.reject(new Error('asset_not_in_batch:' + entry.aid));
          continue;
        }
        const blob = new Blob([it.data], { type: it.mime });
        const url = guard.nativeCreateObjectURL(blob);
        putBlobCache(entry.aid, url, it.mime, it.data.length);
        stats.assetsDecrypted++;
        const result = { url, mime: it.mime, bytes: it.data };
        for (const w of entry.waiters) w.resolve(result);
      }
    } catch (err) {
      for (const entry of batchEntries) {
        for (const w of entry.waiters) w.reject(err);
      }
    }
  }

  function fetchAssetById(aid) {
    const cached = blobCache.get(aid);
    if (cached) {
      blobCache.delete(aid);
      blobCache.set(aid, cached);
      stats.cacheHits++;
      return Promise.resolve({ url: cached.url, mime: cached.mime, bytes: null });
    }
    if (inFlight.has(aid)) return inFlight.get(aid);

    const p = new Promise((resolve, reject) => {
      pendingQueue.push({ aid, resolve, reject });
      if (pendingQueue.length >= MAX_BATCH) {
        if (batchTimer) { clearTimeout(batchTimer); batchTimer = null; }
        flushBatch();
      } else if (!batchTimer) {
        batchTimer = setTimeout(flushBatch, 10);
      }
    }).finally(() => {
      inFlight.delete(aid);
    });
    inFlight.set(aid, p);
    return p;
  }

  function fetchAssetByPath(rawPath) {
    const aid = resolveAssetId(rawPath);
    if (!aid) return Promise.reject(new Error('asset_not_in_manifest:' + rawPath));
    return fetchAssetById(aid);
  }

  async function rewriteCssUrls(cssText) {
    const refs = new Set();
    const re = /url\(\s*(['"]?)([^)'"]+)\1\s*\)/gi;
    let m;
    while ((m = re.exec(cssText)) !== null) {
      const norm = normalizeAssetPath(m[2]);
      if (norm && pathToId[norm]) refs.add(norm);
    }
    const urlMap = new Map();
    const arr = Array.from(refs);
    // Load CSS assets in encrypted micro-batches
    for (let i = 0; i < arr.length; i += MAX_BATCH) {
      const slice = arr.slice(i, i + MAX_BATCH);
      await Promise.all(slice.map(async (norm) => {
        try {
          const r = await fetchAssetById(pathToId[norm]);
          urlMap.set(norm, r.url);
        } catch {}
      }));
    }
    return cssText.replace(/url\(\s*(['"]?)([^)'"]+)\1\s*\)/gi, (full, q, rawUrl) => {
      const norm = normalizeAssetPath(rawUrl);
      if (norm && urlMap.has(norm)) return `url("${urlMap.get(norm)}")`;
      return full;
    });
  }

  function resolveInlineStyleBg(el) {
    if (!el || !el.style || !el.style.backgroundImage) return;
    const bg = el.style.backgroundImage;
    if (bg.indexOf('assets/') === -1 && bg.indexOf('icons/') === -1) return;
    const m = /url\(\s*(['"]?)([^)'"]+)\1\s*\)/i.exec(bg);
    if (!m) return;
    const aid = resolveAssetId(m[2]);
    if (!aid) return;
    fetchAssetById(aid).then(({ url }) => {
      if (el.style) el.style.backgroundImage = `url("${url}")`;
    }).catch(() => {});
  }

  function hydrateImgElement(img, rawSrc) {
    const aid = resolveAssetId(rawSrc);
    if (!aid) return false;
    const cached = blobCache.get(aid);
    if (cached) {
      guard.nativeImgSrcDesc.set.call(img, cached.url);
      return true;
    }
    img.dataset.pcVaultAid = aid;
    guard.nativeImgSrcDesc.set.call(img, BLANK_PIXEL);
    fetchAssetById(aid).then(({ url }) => {
      if (img.dataset.pcVaultAid === aid) {
        guard.nativeImgSrcDesc.set.call(img, url);
      }
    }).catch(() => {});
    return true;
  }

  function installDomAndNetworkHooks() {
    // 1. Sealed window.fetch wrapper: routes /api/* -> serverBase + intercepts /assets/* via Encrypted Vault
    const vaultFetch = function (input, init) {
      const urlStr = typeof input === 'string' ? input : (input && input.url ? input.url : '');
      // Intercept asset fetches
      const aid = resolveAssetId(urlStr);
      if (aid) {
        return fetchAssetById(aid).then(async ({ url, mime, bytes }) => {
          if (bytes) {
            return new Response(bytes, { status: 200, headers: { 'content-type': mime } });
          }
          const r = await guard.nativeFetch(url);
          return new Response(await r.arrayBuffer(), { status: 200, headers: { 'content-type': mime } });
        });
      }
      // Rewrite relative /api/* to configured HTTP/HTTPS serverBase (essential for APK/iOS/Electron PC!)
      if (serverBase && typeof urlStr === 'string' && urlStr.startsWith('/api/')) {
        const nextUrl = serverBase + urlStr;
        if (typeof input === 'string') return guard.nativeFetch(nextUrl, init);
        return guard.nativeFetch(new Request(nextUrl, input), init);
      }
      if (serverBase && typeof urlStr === 'string' && urlStr.startsWith('/?clock=')) {
        return guard.nativeFetch(serverBase + urlStr, init);
      }
      return guard.nativeFetch(input, init);
    };
    guard.registerOfficialFetch(vaultFetch);

    // 2. Patch HTMLImageElement.prototype.src setter
    if (guard.nativeImgSrcDesc && guard.nativeImgSrcDesc.set) {
      const origSet = guard.nativeImgSrcDesc.set;
      const origGet = guard.nativeImgSrcDesc.get;
      const customSet = function (val) {
        if (active && typeof val === 'string' && hydrateImgElement(this, val)) return;
        return origSet.call(this, val);
      };
      guard.registerOfficialImgSetter(customSet);
      Object.defineProperty(HTMLImageElement.prototype, 'src', {
        configurable: false,
        enumerable: true,
        get: origGet,
        set: customSet
      });
    }

    // 3. Patch Element.prototype.setAttribute for img.setAttribute('src', 'assets/...')
    if (guard.nativeSetAttribute) {
      const origSetAttr = guard.nativeSetAttribute;
      Element.prototype.setAttribute = function (name, value) {
        if (active && this instanceof HTMLImageElement && String(name).toLowerCase() === 'src' && typeof value === 'string') {
          if (hydrateImgElement(this, value)) return;
        }
        const r = origSetAttr.call(this, name, value);
        if (active && String(name).toLowerCase() === 'style') resolveInlineStyleBg(this);
        return r;
      };
    }

    // 4. MutationObserver catches innerHTML insertions (<img src="assets/..."> & inline background-image)
    const mo = new MutationObserver((mutations) => {
      if (!active) return;
      for (const mut of mutations) {
        if (mut.type === 'attributes' && mut.target instanceof HTMLElement) {
          if (mut.attributeName === 'style') resolveInlineStyleBg(mut.target);
          else if (mut.attributeName === 'src' && mut.target instanceof HTMLImageElement) {
            const raw = mut.target.getAttribute('src');
            if (raw && !raw.startsWith('blob:') && !raw.startsWith('data:')) hydrateImgElement(mut.target, raw);
          }
        }
        for (const node of mut.addedNodes) {
          if (!(node instanceof HTMLElement)) continue;
          if (node instanceof HTMLImageElement) {
            const raw = node.getAttribute('src');
            if (raw && !raw.startsWith('blob:') && !raw.startsWith('data:')) hydrateImgElement(node, raw);
          } else {
            resolveInlineStyleBg(node);
            const imgs = node.querySelectorAll ? node.querySelectorAll('img[src]') : [];
            for (let i = 0; i < imgs.length; i++) {
              const raw = imgs[i].getAttribute('src');
              if (raw && !raw.startsWith('blob:') && !raw.startsWith('data:')) hydrateImgElement(imgs[i], raw);
            }
            const styled = node.querySelectorAll ? node.querySelectorAll('[style*="assets/"], [style*="icons/"]') : [];
            for (let i = 0; i < styled.length; i++) resolveInlineStyleBg(styled[i]);
          }
        }
      }
    });
    mo.observe(document.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['src', 'style']
    });
  }

  async function rotateKeysNow() {
    if (!active) return;
    try {
      const kp = await vc.generateEcdhKeyPair();
      const resp = await signedVaultPost('/api/v1/vault/rotate-key', {
        clientPubKey: kp.publicKeyRawB64Url
      });
      const data = await resp.json();
      if (data && data.ok && data.vault) {
        const nextKeys = await vc.deriveVaultKeys(
          kp.privateKey,
          data.vault.serverPubRawB64Url,
          sessionId,
          data.vault.epoch
        );
        epoch = data.vault.epoch;
        aesKey = nextKeys.aesKey;
        hmacKey = nextKeys.hmacKey;
      }
    } catch (err) {
      console.warn('[vault] key rotation skipped:', err && err.message);
    }
  }

  function wipeAll() {
    active = false;
    if (rotateTimer) { clearInterval(rotateTimer); rotateTimer = null; }
    if (batchTimer) { clearTimeout(batchTimer); batchTimer = null; }
    aesKey = null;
    hmacKey = null;
    authToken = '';
    sessionId = '';
    pathToId = Object.create(null);
    for (const entry of blobCache.values()) {
      try { guard.nativeRevokeObjectURL(entry.url); } catch {}
    }
    blobCache.clear();
    inFlight.clear();
    pendingQueue.length = 0;
  }

  async function reportTamperAndLock(reason, detail) {
    const sid = sessionId;
    const fp = deviceFp;
    const base = serverBase;
    wipeAll();
    if (base && sid) {
      try {
        await guard.nativeFetch(base + '/api/v1/security/report', {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'x-pc-session': sid,
            'x-pc-device': fp
          },
          body: JSON.stringify({ sessionId: sid, deviceFp: fp, reason, detail })
        });
      } catch {}
    }
    if (typeof document !== 'undefined' && document.body) {
      document.body.innerHTML = `
        <div style="position:fixed;inset:0;background:#0b0714;color:#ff5c7c;display:flex;flex-direction:column;align-items:center;justify-content:center;font-family:system-ui,sans-serif;text-align:center;padding:24px;z-index:999999;">
          <h2 style="margin:0 0 8px;">Phiên bảo mật đã bị ngắt</h2>
          <p style="color:#d6cce8;max-width:460px;margin:0 0 16px;">Phát hiện can thiệp/hook vào trình tải tài nguyên (${String(reason)}). Khóa giải mã trong RAM và toàn bộ tài nguyên tạm đã bị xóa sạch.</p>
          <button onclick="location.reload()" style="padding:10px 18px;border:0;border-radius:8px;background:#ffd942;color:#12091e;font-weight:700;cursor:pointer;">Khởi động lại Client</button>
        </div>`;
    }
  }

  guard.onTamper((reason, detail) => {
    reportTamperAndLock(reason, detail);
  });

  Object.defineProperty(global, '__PC_ASSET_BRIDGE__', {
    value: Object.freeze({
      init(cfg) {
        serverBase = String(cfg.serverBase || '').replace(/\/+$/, '');
        authToken = cfg.authToken;
        deviceFp = cfg.deviceFp;
        sessionId = cfg.sessionId;
        epoch = cfg.epoch;
        aesKey = cfg.aesKey;
        hmacKey = cfg.hmacKey;
        active = true;
        installDomAndNetworkHooks();
        if (cfg.keyTtlMs) {
          rotateTimer = setInterval(rotateKeysNow, Math.max(60_000, cfg.keyTtlMs - 30_000));
        }
      },
      setManifest(mapObj) {
        pathToId = mapObj || Object.create(null);
      },
      signedVaultPost,
      fetchAssetByPath,
      rewriteCssUrls,
      hydrateDomTree(root) {
        if (!root || !root.querySelectorAll) return;
        const imgs = root.querySelectorAll('img[src]');
        for (let i = 0; i < imgs.length; i++) {
          const raw = imgs[i].getAttribute('src');
          if (raw && !raw.startsWith('blob:') && !raw.startsWith('data:')) hydrateImgElement(imgs[i], raw);
        }
      },
      rotateKeysNow,
      wipeAll,
      getStats() { return { ...stats, cachedBlobs: blobCache.size, epoch, active }; }
    }),
    writable: false,
    configurable: false,
    enumerable: false
  });
})(typeof window !== 'undefined' ? window : globalThis);
