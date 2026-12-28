(function () {
  'use strict';

  var DB_NAME = 'sanad_owner_vault_v1';
  var DB_VERSION = 1;
  var STORE_KEYS = 'keys';
  var STORE_RECORDS = 'records';
  var KEK_ID = 'master_kek';
  var KEK_GEN_KEY = 'meta_kek_gen';
  var EPOCH_KEY = 'meta_epoch';
  var TOKEN_HASH_META_KEY = 'meta_token_sha256';
  var WEBAUTHN_UID_KEY = 'meta_webauthn_uid';
  var AAD_PREFIX = 'sanad_pwa_v1:';
  var SYNC_CHANNEL_NAME = 'sanad_owner_vault_sync_v1';
  var WEB_LOCK_NAME = 'sanad_owner_vault_lock_v1';

  var LEGACY_LOCAL_STORAGE_KEYS = [
    'flutter.sanad_app_token_v3',
    'flutter.sanad_asker_digits_v3',
    'flutter.sanad_snapshot_cache_v3',
    'flutter.sanad_snapshot_cached_at_ms_v3',
    'flutter.sanad_owner_flutter_prefs_v1',
    'flutter.sanad_exec_override_token_v2',
    'flutter.sanad_exec_cloud_snapshot_v2',
    'sanad_app_token_v3',
    'sanad_asker_digits_v3',
    'sanad_snapshot_cache_v3',
    'sanad_snapshot_cached_at_ms_v3',
    'sanad_owner_flutter_prefs_v1'
  ];

  var enc = new TextEncoder();
  var dec = new TextDecoder('utf-8', { fatal: false });
  var TAB_ID =
    typeof window.crypto?.randomUUID === 'function'
      ? window.crypto.randomUUID()
      : String(Math.random()).slice(2) + '_' + Date.now();

  var _dbPromise = null;
  var _kekBundlePromise = null; // Resolves to { key: CryptoKey, gen: string, persistent: boolean }
  var _vaultQueue = Promise.resolve();
  var _memoryOnly = false;
  var _memRecords = new Map();
  var _memKekBundle = null;
  var _memEpoch = 1;

  var _cachedCredIdBytes = null;
  var _corruptedLockFlag = false;
  var _credMissingWhileLocked = false;
  var _authBusy = false;

  var _shieldEnabled = false;
  var _lockActive = false;
  var _firstHiddenMonoMs = null;
  var _firstHiddenWallMs = null;
  var _activeControllers = new Set();

  var _bc = null;
  try {
    if (typeof window.BroadcastChannel === 'function') {
      _bc = new window.BroadcastChannel(SYNC_CHANNEL_NAME);
      _bc.onmessage = function (ev) {
        var msg = ev && ev.data;
        if (!msg || typeof msg !== 'object' || msg.sender === TAB_ID) return;
        if (msg.type === 'wipe' || msg.type === 'token_change') {
          // Keep veil UP in peer tab so zero unshielded financial frames show before reload purges Dart memory!
          setVeilVisible(true);
          destroyPrintPreview();
          abortAllInFlightRequests();
          _kekBundlePromise = null;
          _memKekBundle = null;
          _cachedCredIdBytes = null;
          _memRecords.clear();
          if (typeof msg.epoch === 'number' && msg.epoch > _memEpoch) {
            _memEpoch = msg.epoch;
          }
          window.location.reload();
        }
      };
    }
  } catch (_) {}

  function broadcastVaultEvent(type, epoch) {
    try {
      if (_bc) _bc.postMessage({ type: type, epoch: epoch, sender: TAB_ID });
    } catch (_) {}
  }

  // Cross-tab exclusive Web Lock + in-tab queue fallback
  function enqueueVaultOp(fn) {
    var runInTabQueue = function () {
      var next = _vaultQueue.then(fn, fn);
      _vaultQueue = next.then(
        function () {},
        function () {}
      );
      return next;
    };
    if (window.navigator.locks && typeof window.navigator.locks.request === 'function') {
      return window.navigator.locks.request(WEB_LOCK_NAME, { mode: 'exclusive' }, runInTabQueue);
    }
    return runInTabQueue();
  }

  function purgeLegacyLocalStorage() {
    try {
      if (!window.localStorage) return;
      for (var i = 0; i < LEGACY_LOCAL_STORAGE_KEYS.length; i++) {
        window.localStorage.removeItem(LEGACY_LOCAL_STORAGE_KEYS[i]);
      }
    } catch (_) {}
  }

  purgeLegacyLocalStorage();
  try {
    if (window.navigator.storage && typeof window.navigator.storage.persist === 'function') {
      window.navigator.storage.persist().catch(function () {});
    }
  } catch (_) {}

  function nowMonotonicMs() {
    if (window.performance && typeof window.performance.now === 'function') {
      return window.performance.now();
    }
    return Date.now();
  }

  function setVeilVisible(show) {
    var veil = document.getElementById('sanad-privacy-veil');
    if (!veil) return;
    veil.style.display = show ? 'flex' : 'none';
  }

  function destroyPrintPreview() {
    var el = document.getElementById('sanad-print-overlay');
    if (el && el.parentNode) {
      while (el.firstChild) el.removeChild(el.firstChild);
      el.parentNode.removeChild(el);
    }
  }

  function onHiddenEvent() {
    if (_firstHiddenMonoMs === null) _firstHiddenMonoMs = nowMonotonicMs();
    if (_firstHiddenWallMs === null) _firstHiddenWallMs = Date.now();
    if (_shieldEnabled || _lockActive) {
      destroyPrintPreview();
      setVeilVisible(true);
    }
  }

  document.addEventListener('visibilitychange', function () {
    if (document.visibilityState === 'hidden') {
      onHiddenEvent();
    } else if (document.visibilityState === 'visible') {
      if (!_shieldEnabled && !_lockActive) {
        setVeilVisible(false);
      }
    }
  });

  window.addEventListener('pagehide', onHiddenEvent);

  function abortAllInFlightRequests() {
    _activeControllers.forEach(function (ctrl) {
      try {
        ctrl.abort();
      } catch (_) {}
    });
    _activeControllers.clear();
  }

  function reqToPromise(req) {
    return new Promise(function (resolve, reject) {
      req.onsuccess = function () {
        resolve(req.result);
      };
      req.onerror = function () {
        reject(req.error || new Error('idb_req_failed'));
      };
    });
  }

  function txDone(tx) {
    return new Promise(function (resolve, reject) {
      tx.oncomplete = function () {
        resolve(true);
      };
      tx.onabort = function () {
        reject(tx.error || new Error('idb_tx_aborted'));
      };
      tx.onerror = function () {
        reject(tx.error || new Error('idb_tx_error'));
      };
    });
  }

  function hasPersistentIdbSupport() {
    return Boolean(window.indexedDB && window.crypto && window.crypto.subtle);
  }

  function randomHex16() {
    var b = window.crypto.getRandomValues(new Uint8Array(16));
    var s = '';
    for (var i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, '0');
    return s;
  }

  function openDbRaw() {
    return new Promise(function (resolve, reject) {
      if (!hasPersistentIdbSupport()) {
        reject(new Error('idb_or_webcrypto_unavailable'));
        return;
      }
      var req = window.indexedDB.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = function () {
        var db = req.result;
        if (!db.objectStoreNames.contains(STORE_KEYS)) {
          db.createObjectStore(STORE_KEYS);
        }
        if (!db.objectStoreNames.contains(STORE_RECORDS)) {
          db.createObjectStore(STORE_RECORDS);
        }
      };
      req.onsuccess = function () {
        var db = req.result;
        db.onclose = function () {
          _dbPromise = null;
          _kekBundlePromise = null;
        };
        db.onversionchange = function () {
          try {
            db.close();
          } catch (_) {}
          _dbPromise = null;
          _kekBundlePromise = null;
        };
        resolve(db);
      };
      req.onerror = function () {
        reject(req.error || new Error('idb_open_failed'));
      };
    });
  }

  // Do NOT permanently latch _memoryOnly on transient failures; retry openDbRaw cleanly!
  async function getDbWithRetry() {
    if (!hasPersistentIdbSupport()) {
      _memoryOnly = true;
      return null;
    }
    for (var attempt = 0; attempt < 2; attempt++) {
      try {
        if (!_dbPromise) _dbPromise = openDbRaw();
        var db = await _dbPromise;
        _memoryOnly = false;
        return db;
      } catch (_) {
        _dbPromise = null;
      }
    }
    _memoryOnly = true;
    return null;
  }

  async function generateNonExtractableAesKey() {
    return window.crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function getEphemeralKekBundle() {
    if (!_memKekBundle) {
      _memKekBundle = {
        key: await generateNonExtractableAesKey(),
        gen: 'mem_' + randomHex16(),
        persistent: false
      };
    }
    return _memKekBundle;
  }

  async function getMasterKekBundle() {
    var db = await getDbWithRetry();
    if (!db) {
      return getEphemeralKekBundle();
    }
    if (_kekBundlePromise) return _kekBundlePromise;

    _kekBundlePromise = (async function () {
      try {
        var rTx = db.transaction([STORE_KEYS, STORE_RECORDS], 'readonly');
        var existingKey = await reqToPromise(rTx.objectStore(STORE_KEYS).get(KEK_ID));
        var existingGen = await reqToPromise(rTx.objectStore(STORE_RECORDS).get(KEK_GEN_KEY));
        if (existingKey && typeof existingGen === 'string' && existingGen.length > 0) {
          return { key: existingKey, gen: existingGen, persistent: true };
        }

        var candidateKey = existingKey || (await generateNonExtractableAesKey());
        var candidateGen = randomHex16();
        var wTx = db.transaction([STORE_KEYS, STORE_RECORDS], 'readwrite');
        var kStore = wTx.objectStore(STORE_KEYS);
        var recStore = wTx.objectStore(STORE_RECORDS);
        var liveKey = await reqToPromise(kStore.get(KEK_ID));
        var liveGen = await reqToPromise(recStore.get(KEK_GEN_KEY));
        if (!liveKey) {
          kStore.put(candidateKey, KEK_ID);
          liveKey = candidateKey;
        }
        if (typeof liveGen !== 'string' || !liveGen) {
          recStore.put(candidateGen, KEK_GEN_KEY);
          liveGen = candidateGen;
        }
        await txDone(wTx);
        return { key: liveKey, gen: liveGen, persistent: true };
      } catch (_) {
        _dbPromise = null;
        _kekBundlePromise = null;
        return getEphemeralKekBundle();
      }
    })();
    var resolved = await _kekBundlePromise;
    if (!resolved.persistent) {
      _kekBundlePromise = null;
    }
    return resolved;
  }

  async function sha256Hex(str) {
    var digest = await window.crypto.subtle.digest('SHA-256', enc.encode(str));
    var arr = new Uint8Array(digest);
    var out = '';
    for (var i = 0; i < arr.length; i++) out += arr[i].toString(16).padStart(2, '0');
    return out;
  }

  async function encryptBytes(kek, recordKey, plainBytes) {
    var iv = window.crypto.getRandomValues(new Uint8Array(12));
    var aad = enc.encode(AAD_PREFIX + recordKey);
    var ct = await window.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv, additionalData: aad },
      kek,
      plainBytes
    );
    return { iv: iv, ct: new Uint8Array(ct) };
  }

  async function encryptString(kek, recordKey, text) {
    return encryptBytes(kek, recordKey, enc.encode(text));
  }

  async function decryptBytes(kek, recordKey, env) {
    if (!env || !env.iv || !env.ct) return null;
    var aad = enc.encode(AAD_PREFIX + recordKey);
    var pt = await window.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: iv_or_buf(env.iv), additionalData: aad },
      kek,
      env.ct
    );
    return new Uint8Array(pt);
  }

  function iv_or_buf(iv) {
    return iv instanceof Uint8Array ? iv : new Uint8Array(iv);
  }

  async function decryptString(kek, recordKey, env) {
    var bytes = await decryptBytes(kek, recordKey, env);
    return bytes ? dec.decode(bytes) : null;
  }

  async function readCurrentEpoch(db) {
    if (!db) return _memEpoch;
    try {
      var tx = db.transaction(STORE_RECORDS, 'readonly');
      var val = await reqToPromise(tx.objectStore(STORE_RECORDS).get(EPOCH_KEY));
      var cur = typeof val === 'number' ? val : 1;
      _memEpoch = cur;
      return cur;
    } catch (_) {
      _dbPromise = null;
      return _memEpoch;
    }
  }

  // Verifies BOTH meta_epoch AND meta_kek_gen + live KEK existence inside a single transaction
  // spanning STORE_KEYS and STORE_RECORDS so ciphertext can NEVER commit under a deleted KEK!
  async function commitGuardedRecords(
    db,
    expectedEpoch,
    expectedKekGen,
    requirePersistent,
    mutatorFn,
    requiredTokenHash
  ) {
    if (!db) {
      if (requirePersistent || hasPersistentIdbSupport()) return false;
      if (_memEpoch !== expectedEpoch) return false;
      if (!_memKekBundle || _memKekBundle.gen !== expectedKekGen) return false;
      if (
        requiredTokenHash &&
        (_memRecords.get(TOKEN_HASH_META_KEY) || '') !== requiredTokenHash
      ) {
        return false;
      }
      mutatorFn({
        put: function (val, key) {
          _memRecords.set(key, val);
        },
        delete: function (key) {
          _memRecords.delete(key);
        }
      });
      return true;
    }

    var tx = db.transaction([STORE_KEYS, STORE_RECORDS], 'readwrite');
    var kStore = tx.objectStore(STORE_KEYS);
    var store = tx.objectStore(STORE_RECORDS);
    var liveKek = await reqToPromise(kStore.get(KEK_ID));
    var liveGen = await reqToPromise(store.get(KEK_GEN_KEY));
    var liveEpoch = await reqToPromise(store.get(EPOCH_KEY));
    var curEpoch = typeof liveEpoch === 'number' ? liveEpoch : 1;
    if (curEpoch > _memEpoch) _memEpoch = curEpoch;

    if (!liveKek || liveGen !== expectedKekGen || curEpoch !== expectedEpoch) {
      _kekBundlePromise = null;
      tx.abort();
      return false;
    }
    if (requiredTokenHash) {
      var liveTokHash = (await reqToPromise(store.get(TOKEN_HASH_META_KEY))) || '';
      if (liveTokHash !== requiredTokenHash) {
        tx.abort();
        return false;
      }
    }
    mutatorFn(store);
    await txDone(tx);
    return true;
  }

  function loadBootstrapJson() {
    return enqueueVaultOp(async function () {
      purgeLegacyLocalStorage();
      var db = await getDbWithRetry();
      var kekBundle = await getMasterKekBundle();
      var kek = kekBundle.key;

      var rawMap = {};
      var keysToRead = [
        EPOCH_KEY,
        TOKEN_HASH_META_KEY,
        'app_token',
        'token_hash',
        'asker_digits',
        'biometric_lock',
        'privacy_mode',
        'ui_prefs_json',
        'snapshot_bundle',
        'webauthn_cred'
      ];

      if (!db || !kekBundle.persistent) {
        for (var i = 0; i < keysToRead.length; i++) {
          rawMap[keysToRead[i]] = _memRecords.get(keysToRead[i]) ?? null;
        }
      } else {
        try {
          var tx = db.transaction(STORE_RECORDS, 'readonly');
          var st = tx.objectStore(STORE_RECORDS);
          var vals = await Promise.all(
            keysToRead.map(function (k) {
              return reqToPromise(st.get(k));
            })
          );
          for (var j = 0; j < keysToRead.length; j++) {
            rawMap[keysToRead[j]] = vals[j] ?? null;
          }
        } catch (_) {}
      }

      if (typeof rawMap[EPOCH_KEY] === 'number' && rawMap[EPOCH_KEY] > _memEpoch) {
        _memEpoch = rawMap[EPOCH_KEY];
      }

      var token = '';
      if (rawMap.app_token) {
        try {
          token = (await decryptString(kek, 'app_token', rawMap.app_token)) || '';
        } catch (_) {
          token = '';
        }
      }

      var storedTokenHash = '';
      if (rawMap.token_hash) {
        try {
          storedTokenHash = (await decryptString(kek, 'token_hash', rawMap.token_hash)) || '';
        } catch (_) {}
      }
      var liveTokenHash = token ? await sha256Hex(token) : '';

      // Backfill meta_token_sha256 if missing on an upgraded vault
      if (db && kekBundle.persistent && liveTokenHash && !rawMap[TOKEN_HASH_META_KEY]) {
        try {
          var bfTx = db.transaction(STORE_RECORDS, 'readwrite');
          bfTx.objectStore(STORE_RECORDS).put(liveTokenHash, TOKEN_HASH_META_KEY);
          await txDone(bfTx);
          rawMap[TOKEN_HASH_META_KEY] = liveTokenHash;
        } catch (_) {}
      }

      var askerDigits = '';
      if (rawMap.asker_digits) {
        try {
          askerDigits = (await decryptString(kek, 'asker_digits', rawMap.asker_digits)) || '';
        } catch (_) {}
      }

      var privacy = false;
      if (rawMap.privacy_mode) {
        try {
          privacy = (await decryptString(kek, 'privacy_mode', rawMap.privacy_mode)) === 'true';
        } catch (_) {}
      }

      var uiPrefsJson = '';
      if (rawMap.ui_prefs_json) {
        try {
          uiPrefsJson = (await decryptString(kek, 'ui_prefs_json', rawMap.ui_prefs_json)) || '';
        } catch (_) {}
      }

      _cachedCredIdBytes = null;
      if (rawMap.webauthn_cred) {
        try {
          _cachedCredIdBytes = await decryptBytes(kek, 'webauthn_cred', rawMap.webauthn_cred);
        } catch (_) {
          _cachedCredIdBytes = null;
        }
      }

      _corruptedLockFlag = false;
      var biometricLockEnabled = false;
      if (rawMap.biometric_lock) {
        try {
          var lockStr = await decryptString(kek, 'biometric_lock', rawMap.biometric_lock);
          biometricLockEnabled = lockStr === 'true';
        } catch (_) {
          _corruptedLockFlag = true;
          biometricLockEnabled = true;
        }
      } else if (rawMap.webauthn_cred && token) {
        _corruptedLockFlag = true;
        biometricLockEnabled = true;
      }

      _credMissingWhileLocked = Boolean(biometricLockEnabled && !_cachedCredIdBytes);

      var snapshotJson = '';
      var cachedAtMs = 0;
      if (token && rawMap.snapshot_bundle) {
        try {
          var bundleRaw = await decryptString(kek, 'snapshot_bundle', rawMap.snapshot_bundle);
          if (bundleRaw) {
            var bundle = JSON.parse(bundleRaw);
            if (
              bundle &&
              bundle.tokenHash &&
              bundle.tokenHash === liveTokenHash &&
              (!storedTokenHash || storedTokenHash === liveTokenHash) &&
              (!rawMap[TOKEN_HASH_META_KEY] || rawMap[TOKEN_HASH_META_KEY] === liveTokenHash) &&
              typeof bundle.json === 'string'
            ) {
              snapshotJson = bundle.json;
              cachedAtMs = typeof bundle.cachedAtMs === 'number' ? bundle.cachedAtMs : 0;
            }
          }
        } catch (_) {}
      }

      if (token && biometricLockEnabled) {
        _lockActive = true;
        _shieldEnabled = true;
        setVeilVisible(true);
      }

      return JSON.stringify({
        token: token,
        askerDigits: askerDigits,
        biometricLockEnabled: biometricLockEnabled,
        privacy: privacy,
        uiPrefsJson: uiPrefsJson,
        snapshotJson: snapshotJson,
        cachedAtMs: cachedAtMs
      });
    });
  }

  function writePref(key, value) {
    return enqueueVaultOp(async function () {
      try {
        var db = await getDbWithRetry();
        var epoch = await readCurrentEpoch(db);
        var kekBundle = await getMasterKekBundle();
        var kek = kekBundle.key;

        if (key === 'biometric_lock' && value !== 'true') {
          var encFalse = await encryptString(kek, 'biometric_lock', 'false');
          var okOff = await commitGuardedRecords(
            db,
            epoch,
            kekBundle.gen,
            false,
            function (store) {
              store.put(encFalse, 'biometric_lock');
              store.delete('webauthn_cred');
            }
          );
          if (okOff) {
            _cachedCredIdBytes = null;
            _corruptedLockFlag = false;
            _credMissingWhileLocked = false;
            _lockActive = false;
          }
          return okOff;
        }

        // Refuse setting biometric_lock='true' if persistent storage is unavailable!
        var mustPersist = key === 'biometric_lock' && value === 'true';
        if (mustPersist && (!db || !kekBundle.persistent)) {
          return false;
        }

        var encVal = await encryptString(kek, key, String(value || ''));
        var okOn = await commitGuardedRecords(
          db,
          epoch,
          kekBundle.gen,
          mustPersist,
          function (store) {
            store.put(encVal, key);
          }
        );
        if (okOn && mustPersist && !_cachedCredIdBytes) {
          _credMissingWhileLocked = true;
        }
        return okOn;
      } catch (_) {
        return false;
      }
    });
  }

  function writeCredentialsBatch(token, digits) {
    return enqueueVaultOp(async function () {
      try {
        destroyPrintPreview();
        abortAllInFlightRequests();
        var cleanTok = String(token || '').trim();
        var cleanDig = String(digits || '').trim();
        var db = await getDbWithRetry();
        var expectedEpoch = await readCurrentEpoch(db);
        var kekBundle = await getMasterKekBundle();
        var kek = kekBundle.key;

        var nextHash = cleanTok ? await sha256Hex(cleanTok) : '';
        var encTok = await encryptString(kek, 'app_token', cleanTok);
        var encHash = await encryptString(kek, 'token_hash', nextHash);
        var encDig = cleanDig ? await encryptString(kek, 'asker_digits', cleanDig) : null;

        if (!db || !kekBundle.persistent) {
          if (hasPersistentIdbSupport()) {
            // Persistent IDB exists on platform but failed mid-session: do NOT silently fake persistence!
            return false;
          }
          var prevMemHash = _memRecords.get(TOKEN_HASH_META_KEY) || '';
          _memEpoch += 1;
          _memRecords.set(EPOCH_KEY, _memEpoch);
          _memRecords.set(TOKEN_HASH_META_KEY, nextHash);
          _memRecords.set('app_token', encTok);
          _memRecords.set('token_hash', encHash);
          if (encDig) _memRecords.set('asker_digits', encDig);
          else _memRecords.delete('asker_digits');
          if (prevMemHash !== nextHash) _memRecords.delete('snapshot_bundle');
          return true;
        }

        var tx = db.transaction([STORE_KEYS, STORE_RECORDS], 'readwrite');
        var kStore = tx.objectStore(STORE_KEYS);
        var store = tx.objectStore(STORE_RECORDS);
        var liveKek = await reqToPromise(kStore.get(KEK_ID));
        var liveGen = await reqToPromise(store.get(KEK_GEN_KEY));
        var liveEpoch = await reqToPromise(store.get(EPOCH_KEY));
        var curEpoch = typeof liveEpoch === 'number' ? liveEpoch : 1;
        if (!liveKek || liveGen !== kekBundle.gen || curEpoch !== expectedEpoch) {
          _kekBundlePromise = null;
          tx.abort();
          return false;
        }

        var prevDbHash = (await reqToPromise(store.get(TOKEN_HASH_META_KEY))) || '';
        var nextEpoch = Math.max(curEpoch, _memEpoch) + 1;
        store.put(nextEpoch, EPOCH_KEY);
        store.put(nextHash, TOKEN_HASH_META_KEY);
        store.put(encTok, 'app_token');
        store.put(encHash, 'token_hash');
        if (encDig) store.put(encDig, 'asker_digits');
        else store.delete('asker_digits');
        if (prevDbHash !== nextHash) {
          store.delete('snapshot_bundle');
        }
        await txDone(tx);
        _memEpoch = nextEpoch;
        broadcastVaultEvent('token_change', nextEpoch);
        return true;
      } catch (_) {
        _dbPromise = null;
        return false;
      }
    });
  }

  function saveSnapshot(jsonText, originatingToken) {
    return enqueueVaultOp(async function () {
      try {
        var cleanOriginTok = String(originatingToken || '').trim();
        if (!cleanOriginTok) return false;
        var expectedTokenHash = await sha256Hex(cleanOriginTok);

        var db = await getDbWithRetry();
        var epoch = await readCurrentEpoch(db);
        var kekBundle = await getMasterKekBundle();
        if (hasPersistentIdbSupport() && (!db || !kekBundle.persistent)) return false;

        var payload = JSON.stringify({
          v: 1,
          tokenHash: expectedTokenHash,
          cachedAtMs: Date.now(),
          json: String(jsonText || '')
        });
        var encBundle = await encryptString(kekBundle.key, 'snapshot_bundle', payload);
        return await commitGuardedRecords(
          db,
          epoch,
          kekBundle.gen,
          hasPersistentIdbSupport(),
          function (store) {
            store.put(encBundle, 'snapshot_bundle');
          },
          expectedTokenHash
        );
      } catch (_) {
        return false;
      }
    });
  }

  function clearSnapshot() {
    return enqueueVaultOp(async function () {
      try {
        var db = await getDbWithRetry();
        var epoch = await readCurrentEpoch(db);
        var kekBundle = await getMasterKekBundle();
        return await commitGuardedRecords(
          db,
          epoch,
          kekBundle.gen,
          false,
          function (store) {
            store.delete('snapshot_bundle');
          }
        );
      } catch (_) {
        return false;
      }
    });
  }

  function wipeVault() {
    return enqueueVaultOp(async function () {
      destroyPrintPreview();
      abortAllInFlightRequests();
      purgeLegacyLocalStorage();
      _memRecords.clear();

      if (!hasPersistentIdbSupport()) {
        _memEpoch += 1;
        _memKekBundle = null;
        _kekBundlePromise = null;
        _cachedCredIdBytes = null;
        _corruptedLockFlag = false;
        _credMissingWhileLocked = false;
        _lockActive = false;
        _shieldEnabled = false;
        setVeilVisible(false);
        broadcastVaultEvent('wipe', _memEpoch);
        return true;
      }

      var db = await getDbWithRetry();
      if (!db) {
        // Keep shield/lock protections UP if persistent DB open failed during wipe!
        _kekBundlePromise = null;
        return false;
      }

      try {
        var tx = db.transaction([STORE_RECORDS, STORE_KEYS], 'readwrite');
        var recStore = tx.objectStore(STORE_RECORDS);
        var liveEpoch = await reqToPromise(recStore.get(EPOCH_KEY));
        var nextEpoch = Math.max(typeof liveEpoch === 'number' ? liveEpoch : 1, _memEpoch) + 1;
        recStore.clear();
        recStore.put(nextEpoch, EPOCH_KEY);
        tx.objectStore(STORE_KEYS).clear();
        await txDone(tx);

        // Reset cached handles & drop shield ONLY AFTER persistent wipe committed!
        _memEpoch = nextEpoch;
        _memKekBundle = null;
        _kekBundlePromise = null;
        _memoryOnly = false;
        _cachedCredIdBytes = null;
        _corruptedLockFlag = false;
        _credMissingWhileLocked = false;
        _lockActive = false;
        _shieldEnabled = false;
        setVeilVisible(false);
        broadcastVaultEvent('wipe', nextEpoch);
        return true;
      } catch (_) {
        _kekBundlePromise = null;
        return false;
      }
    });
  }

  // ==================== WEBAUTHN FACE ID (FAIL-CLOSED) ====================

  function hasUvAndUpFlags(authDataBuffer) {
    if (!authDataBuffer || authDataBuffer.byteLength < 33) return false;
    var flags = new Uint8Array(authDataBuffer)[32];
    return (flags & 0x01) !== 0 && (flags & 0x04) !== 0;
  }

  function base64UrlEncode(bytes) {
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return window.btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function verifyClientChallenge(clientDataBuffer, expectedChallengeBytes) {
    try {
      var jsonStr = dec.decode(new Uint8Array(clientDataBuffer));
      var parsed = JSON.parse(jsonStr);
      return parsed && parsed.challenge === base64UrlEncode(expectedChallengeBytes);
    } catch (_) {
      return false;
    }
  }

  async function canAuthenticate() {
    try {
      if (!window.isSecureContext || !window.PublicKeyCredential || !hasPersistentIdbSupport()) {
        return false;
      }
      var db = await getDbWithRetry();
      if (!db) return false;
      if (
        typeof window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable !==
        'function'
      ) {
        return false;
      }
      return Boolean(
        await window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
      );
    } catch (_) {
      return false;
    }
  }

  async function enrollFaceId() {
    if (_authBusy) return 'busy';
    _authBusy = true;
    try {
      if (!window.isSecureContext || !window.PublicKeyCredential || !hasPersistentIdbSupport()) {
        return 'no_credentials';
      }
      var preDb = await getDbWithRetry();
      if (!preDb) return 'error';
      var installUserId = await enqueueVaultOp(async function () {
        var rTx = preDb.transaction(STORE_RECORDS, 'readonly');
        var existingUid = await reqToPromise(rTx.objectStore(STORE_RECORDS).get(WEBAUTHN_UID_KEY));
        if (typeof existingUid === 'string' && existingUid.length >= 16) return existingUid;
        var freshUid = 'sanad-dev-' + randomHex16();
        var wTx = preDb.transaction(STORE_RECORDS, 'readwrite');
        var st = wTx.objectStore(STORE_RECORDS);
        var curUid = await reqToPromise(st.get(WEBAUTHN_UID_KEY));
        if (typeof curUid === 'string' && curUid.length >= 16) return curUid;
        st.put(freshUid, WEBAUTHN_UID_KEY);
        await txDone(wTx);
        return freshUid;
      });

      var challenge = window.crypto.getRandomValues(new Uint8Array(32));
      var cred = await window.navigator.credentials.create({
        publicKey: {
          challenge: challenge,
          rp: { name: 'سَنَد — لوحة المالك' },
          user: {
            id: enc.encode(installUserId),
            name: 'owner-' + installUserId.slice(-6) + '@sanad.local',
            displayName: 'سَنَد — لوحة المالك'
          },
          pubKeyCredParams: [
            { type: 'public-key', alg: -7 },
            { type: 'public-key', alg: -257 }
          ],
          authenticatorSelection: {
            authenticatorAttachment: 'platform',
            userVerification: 'required',
            residentKey: 'preferred'
          },
          timeout: 60000,
          attestation: 'none'
        }
      });

      if (!cred || !cred.rawId || !cred.response) return 'error';
      if (!verifyClientChallenge(cred.response.clientDataJSON, challenge)) return 'error';
      if (
        typeof cred.response.getAuthenticatorData === 'function' &&
        !hasUvAndUpFlags(cred.response.getAuthenticatorData())
      ) {
        return 'error';
      }

      var rawIdBytes = new Uint8Array(cred.rawId);
      return await enqueueVaultOp(async function () {
        var db = await getDbWithRetry();
        if (!db) return 'error';
        var epoch = await readCurrentEpoch(db);
        var kekBundle = await getMasterKekBundle();
        if (!kekBundle.persistent) return 'error';

        var encCred = await encryptBytes(kekBundle.key, 'webauthn_cred', rawIdBytes);
        var encLock = await encryptString(kekBundle.key, 'biometric_lock', 'true');

        var committed = await commitGuardedRecords(
          db,
          epoch,
          kekBundle.gen,
          true,
          function (store) {
            store.put(encCred, 'webauthn_cred');
            store.put(encLock, 'biometric_lock');
          }
        );
        if (!committed) return 'error';

        _cachedCredIdBytes = rawIdBytes;
        _corruptedLockFlag = false;
        _credMissingWhileLocked = false;
        return 'ok';
      });
    } catch (err) {
      var name = (err && err.name) || '';
      if (name === 'NotAllowedError' || name === 'AbortError') return 'cancelled';
      if (name === 'NotSupportedError') return 'no_credentials';
      return 'error';
    } finally {
      _authBusy = false;
    }
  }

  async function verifyFaceId() {
    if (_authBusy) return 'busy';
    if (_corruptedLockFlag || _credMissingWhileLocked || !_cachedCredIdBytes) {
      return 'error';
    }
    if (!window.isSecureContext || !window.PublicKeyCredential) {
      return 'error';
    }
    _authBusy = true;
    try {
      var challenge = window.crypto.getRandomValues(new Uint8Array(32));
      var getPromise = window.navigator.credentials.get({
        publicKey: {
          challenge: challenge,
          allowCredentials: [
            {
              type: 'public-key',
              id: _cachedCredIdBytes,
              transports: ['internal']
            }
          ],
          userVerification: 'required',
          timeout: 60000
        }
      });

      var assertion = await getPromise;
      if (!assertion || !assertion.response) return 'error';
      if (!verifyClientChallenge(assertion.response.clientDataJSON, challenge)) return 'error';
      if (!hasUvAndUpFlags(assertion.response.authenticatorData)) return 'error';
      return 'ok';
    } catch (err) {
      var name = (err && err.name) || '';
      if (name === 'NotAllowedError' || name === 'AbortError') return 'cancelled';
      return 'error';
    } finally {
      _authBusy = false;
    }
  }

  // ==================== BOUNDED STREAMING FETCH ====================

  async function postCfoJson(url, allowedHostsCsv, jsonPayload, timeoutMs, maxBytes) {
    var ctrl = new AbortController();
    _activeControllers.add(ctrl);
    var timedOut = false;
    var timer = window.setTimeout(function () {
      timedOut = true;
      try {
        ctrl.abort();
      } catch (_) {}
    }, Math.max(1000, Number(timeoutMs) || 30000));

    try {
      var allowed = new Set(
        String(allowedHostsCsv || '')
          .split(',')
          .map(function (h) {
            return h.trim().toLowerCase();
          })
          .filter(Boolean)
      );

      var resp = await window.fetch(String(url), {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain;charset=utf-8' },
        body: String(jsonPayload),
        redirect: 'follow',
        credentials: 'omit',
        cache: 'no-store',
        referrerPolicy: 'no-referrer',
        signal: ctrl.signal
      });

      if (resp.url) {
        var finalUrl = new URL(resp.url);
        if (finalUrl.protocol !== 'https:' || !allowed.has(finalUrl.hostname.toLowerCase())) {
          return JSON.stringify({ status: 'server' });
        }
      }

      if (resp.status !== 200) {
        return JSON.stringify({ status: 'server' });
      }

      var cap = Number(maxBytes) || 4194304;
      if (resp.body && typeof resp.body.getReader === 'function') {
        var reader = resp.body.getReader();
        var chunks = [];
        var total = 0;
        while (true) {
          var step = await reader.read();
          if (step.done) break;
          var chunk = step.value;
          if (chunk) {
            total += chunk.byteLength;
            if (total > cap) {
              try {
                await reader.cancel();
              } catch (_) {}
              return JSON.stringify({ status: 'server' });
            }
            chunks.push(chunk);
          }
        }
        var merged = new Uint8Array(total);
        var offset = 0;
        for (var i = 0; i < chunks.length; i++) {
          merged.set(chunks[i], offset);
          offset += chunks[i].byteLength;
        }
        return JSON.stringify({ status: 'ok', body: dec.decode(merged) });
      }

      var txt = await resp.text();
      if (enc.encode(txt).byteLength > cap) {
        return JSON.stringify({ status: 'server' });
      }
      return JSON.stringify({ status: 'ok', body: txt });
    } catch (_) {
      return JSON.stringify({ status: timedOut ? 'timeout' : 'network' });
    } finally {
      window.clearTimeout(timer);
      _activeControllers.delete(ctrl);
    }
  }

  // ==================== DOM-SAFE ARABIC VECTOR PRINT / PDF ====================

  function makeEl(tag, className, text) {
    var el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) {
      el.textContent = String(text);
    }
    return el;
  }

  async function openPrintPreviewJson(payloadJson) {
    try {
      if (_lockActive) {
        return JSON.stringify({ ok: false, error: 'افتح قفل التطبيق أول.' });
      }
      var data = JSON.parse(String(payloadJson || '{}'));
      destroyPrintPreview();

      var overlay = makeEl('div');
      overlay.id = 'sanad-print-overlay';
      overlay.setAttribute('role', 'dialog');
      overlay.setAttribute('aria-modal', 'true');

      var toolbar = makeEl('div', 'sanad-print-toolbar');
      var tbTitle = makeEl(
        'div',
        'sanad-print-toolbar-title',
        data.title || 'معاينة التقرير للطباعة وحفظ PDF'
      );
      var tbActions = makeEl('div', 'sanad-print-toolbar-actions');

      var printBtn = makeEl('button', 'sanad-print-btn sanad-print-btn-primary', 'جاري تجهيز الخط…');
      printBtn.type = 'button';
      printBtn.disabled = true;
      printBtn.addEventListener('click', function () {
        window.print();
      });

      var closeBtn = makeEl('button', 'sanad-print-btn sanad-print-btn-close', 'إغلاق');
      closeBtn.type = 'button';
      closeBtn.addEventListener('click', function () {
        destroyPrintPreview();
      });

      tbActions.appendChild(printBtn);
      tbActions.appendChild(closeBtn);
      toolbar.appendChild(tbTitle);
      toolbar.appendChild(tbActions);
      overlay.appendChild(toolbar);

      var sheet = makeEl('div', 'sanad-print-sheet');
      var head = makeEl('div', 'sanad-print-head');
      head.appendChild(makeEl('h1', 'sanad-print-h1', data.title || 'تقرير سَنَد التنفيذي'));
      if (data.subtitle) {
        head.appendChild(makeEl('p', 'sanad-print-sub', data.subtitle));
      }
      var meta = makeEl('div', 'sanad-print-meta');
      if (data.docId) meta.appendChild(makeEl('span', '', 'رقم المستند: ' + data.docId));
      if (data.syncedAt) meta.appendChild(makeEl('span', '', 'مرجع المزامنة: ' + data.syncedAt));
      head.appendChild(meta);
      sheet.appendChild(head);

      var sections = Array.isArray(data.sections) ? data.sections : [];
      for (var s = 0; s < sections.length; s++) {
        var sec = sections[s] || {};
        var secBox = makeEl('section', 'sanad-print-sec');
        if (sec.heading) {
          secBox.appendChild(makeEl('h2', 'sanad-print-sec-title', sec.heading));
        }
        var rows = Array.isArray(sec.rows) ? sec.rows : [];
        for (var r = 0; r < rows.length; r++) {
          var row = rows[r] || {};
          var rowEl = makeEl('div', 'sanad-print-row');
          var rightCol = makeEl('div', '');
          rightCol.appendChild(makeEl('div', 'sanad-print-row-lbl', row.label || ''));
          if (row.note) {
            rightCol.appendChild(makeEl('div', 'sanad-print-row-note', row.note));
          }
          var toneCls = 'sanad-print-row-val';
          if (row.tone === 'positive') toneCls += ' sanad-tone-positive';
          else if (row.tone === 'warning') toneCls += ' sanad-tone-warning';
          else if (row.tone === 'danger') toneCls += ' sanad-tone-danger';

          var valEl = makeEl('div', toneCls, row.value || '');
          valEl.dir = row.valueRtl === false ? 'ltr' : 'rtl';
          rowEl.appendChild(rightCol);
          rowEl.appendChild(valEl);
          secBox.appendChild(rowEl);
        }
        sheet.appendChild(secBox);
      }

      if (data.footerNote) {
        sheet.appendChild(makeEl('div', 'sanad-print-foot', data.footerNote));
      }

      overlay.appendChild(sheet);
      document.body.appendChild(overlay);

      try {
        if (document.fonts && document.fonts.ready) {
          await document.fonts.ready;
        }
      } catch (_) {}

      if (document.getElementById('sanad-print-overlay') === overlay) {
        printBtn.disabled = false;
        printBtn.textContent = 'طباعة / حفظ ومشاركة PDF';
      }
      return JSON.stringify({ ok: true });
    } catch (_) {
      return JSON.stringify({ ok: false, error: 'تعذّر إنشاء معاينة التقرير.' });
    }
  }

  // ==================== EXPORTED BRIDGE ====================

  var boot = window.__sanadBoot;

  window.__sanadPwa = {
    isMemoryOnly: function () {
      return Boolean(_memoryOnly);
    },
    isIosSafariNotStandalone: function () {
      return boot ? boot.isIosSafariNotStandalone() : false;
    },
    getHeldInstallTokenText: function () {
      return boot ? boot.getHeldInstallLink() : null;
    },
    loadBootstrapJson: loadBootstrapJson,
    writePref: writePref,
    writeCredentialsBatch: writeCredentialsBatch,
    saveSnapshot: saveSnapshot,
    clearSnapshot: clearSnapshot,
    wipeVault: wipeVault,
    canAuthenticate: canAuthenticate,
    enrollFaceId: enrollFaceId,
    verifyFaceId: verifyFaceId,
    setPrivacyShield: function (enabled) {
      _shieldEnabled = Boolean(enabled);
      if (_shieldEnabled && document.visibilityState === 'hidden') {
        destroyPrintPreview();
        setVeilVisible(true);
      }
    },
    consumeBackgroundDurationMs: function () {
      if (_firstHiddenMonoMs === null && _firstHiddenWallMs === null) return 0;
      var monoDelta =
        _firstHiddenMonoMs === null ? 0 : nowMonotonicMs() - _firstHiddenMonoMs;
      var wallDelta =
        _firstHiddenWallMs === null ? 0 : Date.now() - _firstHiddenWallMs;
      _firstHiddenMonoMs = null;
      _firstHiddenWallMs = null;
      if (
        !Number.isFinite(monoDelta) ||
        !Number.isFinite(wallDelta) ||
        monoDelta < 0 ||
        wallDelta < -2000
      ) {
        return null;
      }
      return Math.round(Math.max(monoDelta, Math.max(0, wallDelta)));
    },
    notifyLockDecisionSettled: function (locked) {
      _lockActive = Boolean(locked);
      if (_lockActive) {
        destroyPrintPreview();
      }
      if (document.visibilityState === 'visible') {
        setVeilVisible(false);
      }
    },
    openPrintPreviewJson: openPrintPreviewJson,
    destroyPrintPreview: destroyPrintPreview,
    consumeInitialLink: function () {
      return boot ? boot.consumeInitialLink() : null;
    },
    setLinkCallback: function (cb) {
      if (boot) boot.setLinkCallback(cb);
    },
    postCfoJson: postCfoJson
  };
})();
