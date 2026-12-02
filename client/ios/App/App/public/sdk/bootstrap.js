/**
 * client/www/sdk/bootstrap.js
 * Thin-Client Login -> PoW Attestation -> ECDH P-256 Key Exchange -> Encrypted Bootstrap -> Full Poke'Catch!
 * Pre-login: ZERO game assets, ZERO game scripts exist on client.
 */
(function (global) {
  'use strict';

  const guard = global.__PC_ANTI_HOOK__;
  const vc = global.__PC_VAULT_CRYPTO__;
  const bridge = global.__PC_ASSET_BRIDGE__;

  const $ = (s) => document.querySelector(s);

  // Internal server endpoint (hidden from Login UI; overrideable at build/runtime via window.__PC_DESKTOP__.defaultServer or PC_SERVER_URL)
  const DEFAULT_APP_SERVER = 'http://127.0.0.1:8095';

  function defaultServerBase() {
    if (global.__PC_DESKTOP__ && global.__PC_DESKTOP__.defaultServer) {
      return String(global.__PC_DESKTOP__.defaultServer).replace(/\/+$/, '');
    }
    const proto = global.location ? global.location.protocol : '';
    if (proto === 'http:' || proto === 'https:') {
      return global.location.origin;
    }
    return DEFAULT_APP_SERVER;
  }

  function setStatus(text, pct, isErr) {
    const wrap = $('#login-prog-wrap');
    const st = $('#login-status');
    const bar = $('#login-prog-fill');
    if (wrap) wrap.hidden = false;
    if (st) {
      st.textContent = text;
      st.className = 'status-msg' + (isErr ? ' err' : '');
    }
    if (bar && typeof pct === 'number') {
      bar.style.width = Math.max(0, Math.min(100, pct)) + '%';
    }
  }

  async function postJsonRaw(url, obj) {
    const resp = await guard.nativeFetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(obj)
    });
    const data = await resp.json().catch(() => ({ ok: false, error: 'invalid_json' }));
    if (!resp.ok || !data.ok) {
      throw new Error(data.msg || data.error || ('HTTP ' + resp.status));
    }
    return data;
  }

  async function authenticateAndBoot(mode) {
    const username = String($('#inp-user').value || '').trim();
    const password = String($('#inp-pass').value || '').trim();
    const serverBase = defaultServerBase();

    if (!username || !password) {
      return setStatus('Vui lòng nhập đầy đủ tên đăng nhập và mật khẩu!', 0, true);
    }

    $('#btn-login').disabled = true;
    $('#btn-register').disabled = true;

    try {
      // 1. Pre-flight Runtime Anti-Hook Audit
      setStatus('Đang kết nối máy chủ…', 14, false);
      const audit = guard.runAudit();
      if (!audit.ok) {
        guard.trip(audit.reason);
        throw new Error('Phiên không hợp lệ.');
      }

      const platform = vc.detectPlatform();
      const deviceFp = await vc.computeDeviceFingerprint();

      // 2. Attestation Challenge-Response (PoW + SDK SHA-256 integrity hash)
      setStatus('Đang xác thực kết nối…', 30, false);
      const ch = await postJsonRaw(serverBase + '/api/v1/attest/challenge', { deviceFp, platform });
      const [solution, sdkHash] = await Promise.all([
        vc.solvePow(ch.nonceHex, deviceFp, ch.powBits),
        vc.computeLocalSdkHash(ch.sdkFiles)
      ]);
      const nativeAttest = (global.__PC_DESKTOP__ && global.__PC_DESKTOP__.nativeAttest) || null;
      const att = await postJsonRaw(serverBase + '/api/v1/attest/verify', {
        challengeId: ch.challengeId,
        deviceFp,
        platform,
        sdkHash,
        solution,
        nativeAttest
      });

      // 3. Login / Register + Ephemeral ECDH P-256 Key Exchange
      setStatus('Đang đăng nhập tài khoản…', 48, false);
      const kp = await vc.generateEcdhKeyPair();
      const authEndpoint = mode === 'register' ? '/api/v1/auth/register' : '/api/v1/auth/login';
      const auth = await postJsonRaw(serverBase + authEndpoint, {
        username,
        password,
        deviceFp,
        deviceProof: att.deviceProof,
        clientPubKey: kp.publicKeyRawB64Url
      });

      const keys = await vc.deriveVaultKeys(
        kp.privateKey,
        auth.vault.serverPubRawB64Url,
        auth.vault.sessionId,
        auth.vault.epoch
      );

      // Seed PokeCath auth keys in localStorage BEFORE game scripts boot
      localStorage.setItem('pokecatch.auth_token', auth.token);
      localStorage.setItem('pokecatch.auth_user', JSON.stringify(auth.user));
      localStorage.setItem('pokecatch.server_mode', 'private');

      // Activate Transparent RAM Asset Bridge (anti-hook watchdog starts right after trusted bootstrap completes)
      bridge.init({
        serverBase,
        authToken: auth.token,
        deviceFp,
        sessionId: auth.vault.sessionId,
        epoch: auth.vault.epoch,
        aesKey: keys.aesKey,
        hmacKey: keys.hmacKey,
        keyTtlMs: auth.vault.keyTtlMs
      });

      // 4. Fetch Encrypted Salted Manifest + Encrypted Game Bootstrap Pack (in parallel!)
      setStatus('Đang tải dữ liệu trò chơi…', 70, false);
      const canGzip = typeof global.DecompressionStream === 'function';
      const [manResp, bootResp] = await Promise.all([
        bridge.signedVaultPost('/api/v1/vault/manifest', {}),
        bridge.signedVaultPost('/api/v1/vault/bootstrap', { acceptGzip: canGzip })
      ]);

      const manEnv = new Uint8Array(await manResp.arrayBuffer());
      const { plaintext: manPlain } = await vc.openEnvelope(manEnv, keys.aesKey, {
        sessionId: auth.vault.sessionId,
        purpose: 'manifest'
      });
      const manifest = JSON.parse(vc.dec.decode(manPlain));
      bridge.setManifest(manifest.pathToId);

      const bootEnv = new Uint8Array(await bootResp.arrayBuffer());
      const { plaintext: bootPlain } = await vc.openEnvelope(bootEnv, keys.aesKey, {
        sessionId: auth.vault.sessionId,
        purpose: 'bootstrap'
      });
      const bootJsonBytes = bootResp.headers.get('x-pc-encoding') === 'gzip'
        ? await vc.gunzipBytes(bootPlain)
        : bootPlain;
      const bootPack = JSON.parse(vc.dec.decode(bootJsonBytes));

      // 5. Hydrate CSS url(...) through encrypted Vault -> mount real PokeCath DOM -> execute scripts in RAM!
      setStatus('Đang vào thế giới Pokémon…', 90, false);
      const rewrittenCss = await bridge.rewriteCssUrls(bootPack.cssText);

      // Remove login stylesheet & shell cleanly, mount full PokeCath DOM
      const loginCss = document.getElementById('thin-login-css');
      if (loginCss) loginCss.remove();

      const styleEl = document.createElement('style');
      styleEl.id = 'pc-vault-game-css';
      styleEl.textContent = rewrittenCss;
      document.head.appendChild(styleEl);

      document.documentElement.classList.add('px');
      document.body.innerHTML = bootPack.htmlBody;
      bridge.hydrateDomTree(document.body);

      // Execute decrypted scripts strictly in boot order inside volatile RAM via ephemeral blob URLs
      // (satisfies Webpack 5 document.currentScript.src in vendor/supabase.js, then revokes immediately!)
      for (let i = 0; i < bootPack.scripts.length; i++) {
        const sc = bootPack.scripts[i];
        const blob = new Blob([sc.code + '\n//# sourceURL=pc-vault://' + sc.name], { type: 'application/javascript' });
        const scriptUrl = guard.nativeCreateObjectURL(blob);
        await new Promise((resolve, reject) => {
          const el = document.createElement('script');
          el.src = scriptUrl;
          el.async = false;
          el.onload = () => {
            try { guard.nativeRevokeObjectURL(scriptUrl); } catch {}
            el.remove();
            resolve();
          };
          el.onerror = (e) => {
            try { guard.nativeRevokeObjectURL(scriptUrl); } catch {}
            el.remove();
            reject(new Error('vault_script_exec_failed:' + sc.name));
          };
          document.body.appendChild(el);
        });
        // Seal any official in-game fetch wrapper (e.g. wallet_sync in 84-arcade-suite.js) during trusted boot
        guard.adoptTrustedBootstrapFetch();
      }

      // Lock down fetch & start continuous Anti-Hook watchdog now that trusted game boot is complete!
      guard.sealBootstrapComplete();
      guard.startWatchdog(3500);

      // Trigger DOMContentLoaded for any listener registered by decrypted game modules
      document.dispatchEvent(new Event('DOMContentLoaded'));
      global.__PC_VAULT_BOOTED__ = true;
    } catch (err) {
      setStatus('Lỗi: ' + (err && err.message ? err.message : String(err)), 0, true);
      if ($('#btn-login')) $('#btn-login').disabled = false;
      if ($('#btn-register')) $('#btn-register').disabled = false;
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    $('#btn-login')?.addEventListener('click', () => authenticateAndBoot('login'));
    $('#btn-register')?.addEventListener('click', () => authenticateAndBoot('register'));
    $('#login-form')?.addEventListener('submit', (e) => {
      e.preventDefault();
      authenticateAndBoot('login');
    });
  });
})(typeof window !== 'undefined' ? window : globalThis);
