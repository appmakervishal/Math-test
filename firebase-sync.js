/*
 * Classroom sync: WebRTC between devices, Firestore used only to connect them.
 * The teacher device hosts a room; boards join with a 16-character room key.
 * WebRTC offers/answers are encrypted with that key before reaching Firestore.
 */
(() => {
  'use strict';

  const SDK = 'https://www.gstatic.com/firebasejs/13.4.0';
  const KEY_ALPHABET = 'ABCDEFGHJKMNPQRSTVWXYZ23456789'; // no 0/O, 1/I/L, U
  const KEY_LENGTH = 16;
  const ICE_SERVERS = [{ urls: 'stun:stun.l.google.com:19302' }]; // add TURN here if needed
  const ROOM_TTL_MS = 12 * 60 * 60 * 1000;
  const HEARTBEAT_MS = 5000;
  const SESSION_KEY = 'math_room_v1';

  const OperationType = {
    CREATE: 'create',
    UPDATE: 'update',
    DELETE: 'delete',
    LIST: 'list',
    GET: 'get',
    WRITE: 'write',
  };

  const myDeviceId = getOrCreateDeviceId();
  let callbacks = null;
  let role = null; // 'host' | 'guest' | null
  let roomKey = '';
  let ready = false;
  let statusText = 'Not in a room';
  let generation = 0; // bumps on every stop, so late async work is ignored
  let cleanups = [];
  const peers = new Map(); // host: uid -> peer
  let hostChannel = null; // guest only
  let firebasePromise = null;
  let authInstance = null;

  function handleFirestoreError(error, operationType, path) {
    const user = authInstance?.currentUser;
    const errInfo = {
      error: error instanceof Error ? error.message : String(error),
      authInfo: {
        userId: user?.uid || null,
        email: user?.email || null,
        emailVerified: user?.emailVerified ?? null,
        isAnonymous: user?.isAnonymous ?? null,
        tenantId: user?.tenantId || null,
        providerInfo:
          user?.providerData?.map((provider) => ({
            providerId: provider.providerId || null,
            email: provider.email || null,
          })) || [],
      },
      operationType,
      path: path || null,
    };
    console.error('Firestore Error: ', JSON.stringify(errInfo));
    throw new Error(JSON.stringify(errInfo));
  }

  async function testConnection(fs, db) {
    try {
      await fs.getDocFromServer(fs.doc(db, 'test', 'connection'));
    } catch (error) {
      if (error instanceof Error && error.message.includes('the client is offline')) {
        console.error('Please check your Firebase configuration.');
      }
    }
  }

  function getOrCreateDeviceId() {
    const k = 'bio_tab_device_id_v1';
    let id = sessionStorage.getItem(k);
    if (!id || !/^[\w-]{1,64}$/.test(id)) {
      id = `dev_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
      sessionStorage.setItem(k, id);
    }
    return id;
  }

  const clamp = (v, lo, hi, dflt) => {
    const n = Number(v);
    return Number.isFinite(n) ? Math.max(lo, Math.min(hi, n)) : dflt;
  };
  const clampInt = (v, lo, hi, dflt) => Math.round(clamp(v, lo, hi, dflt));
  const cleanTime = (v, dflt) => (/^\d{1,2}:\d{2}$/.test(v) ? v : dflt);

  function getDeviceNumber() {
    return clampInt(sessionStorage.getItem('bio_tab_device_num_v1') || 1, 1, 999, 1);
  }
  function setDeviceNumber(num) {
    const n = clampInt(num, 1, 999, 1);
    sessionStorage.setItem('bio_tab_device_num_v1', String(n));
    return n;
  }

  function cleanSettings(s) {
    const theme = ['light', 'dark', 'high-contrast'].includes(s?.theme) ? s.theme : 'light';
    return {
      autoForward: Boolean(s?.autoForward ?? true),
      timerMode: s?.timerMode === 'standard' ? 'standard' : 'answers',
      standardDurationMin: clamp(s?.standardDurationMin, 0.5, 30, 3),
      answersOffsetMin: clamp(s?.answersOffsetMin, -5, 15, 0),
      startTime: cleanTime(s?.startTime, '09:00'),
      endTime: cleanTime(s?.endTime, '11:00'),
      endLockEnabled: Boolean(s?.endLockEnabled ?? true),
      presenterLock: Boolean(s?.presenterLock),
      theme,
      answersUnlocked: Boolean(s?.answersUnlocked),
      timerRunning: Boolean(s?.timerRunning ?? true),
    };
  }

  // Everything received from another device is rebuilt field by field.
  function cleanDevice(d) {
    if (!d || !/^[\w-]{1,64}$/.test(d.deviceId)) return null;
    const num = clampInt(d.deviceNumber, 1, 999, 1);
    const theme = ['light', 'dark', 'high-contrast'].includes(d.theme) ? d.theme : 'light';
    return {
      deviceId: d.deviceId,
      deviceNumber: num,
      deviceName: `Device ${num}`,
      status: d.status === 'offline' ? 'offline' : 'online',
      currentQuestionIndex: clampInt(d.currentQuestionIndex, 0, 100, 0),
      currentQuestionNumber: clampInt(d.currentQuestionNumber, 1, 101, 1),
      currentView: ['question', 'gate', 'answers'].includes(d.currentView) ? d.currentView : 'question',
      questionSection: String(d.questionSection || 'Math Test').replace(/[<>"'`]/g, '').slice(0, 120),
      timerRemainingSec: clampInt(d.timerRemainingSec, 0, 3600, 0),
      timerRunning: Boolean(d.timerRunning),
      boardLocked: Boolean(d.boardLocked),
      answersUnlocked: Boolean(d.answersUnlocked),
      theme,
      zoom: clamp(d.zoom, 0.5, 3, 1),
      settingsSnapshot: cleanSettings(d.settingsSnapshot),
      localUpdatedAtMs: Date.now(),
    };
  }

  /* ---------- Room key and encryption ---------- */

  function generateKey() {
    let out = '';
    const limit = 256 - (256 % KEY_ALPHABET.length);
    while (out.length < KEY_LENGTH) {
      for (const b of crypto.getRandomValues(new Uint8Array(32))) {
        if (b < limit && out.length < KEY_LENGTH) out += KEY_ALPHABET[b % KEY_ALPHABET.length];
      }
    }
    return out;
  }
  const normalizeKey = (s) => String(s || '').toUpperCase().replace(/[\s-]/g, '');
  const isValidKey = (k) => k.length === KEY_LENGTH && [...k].every((c) => KEY_ALPHABET.includes(c));
  const formatKey = (k) => k.replace(/(.{4})(?=.)/g, '$1-');

  const utf8 = (s) => new TextEncoder().encode(s);
  const toB64 = (bytes) => btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join(''));
  const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

  async function deriveRoom(key) {
    const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(`math-room-id|${key}`)));
    const id = Array.from(hash.slice(0, 16), (b) => b.toString(16).padStart(2, '0')).join('');
    const base = await crypto.subtle.importKey('raw', utf8(key), 'PBKDF2', false, ['deriveKey']);
    const secret = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: utf8('math-room-v1'), iterations: 100000, hash: 'SHA-256' },
      base,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
    return { id, secret };
  }

  async function seal(secret, label, text) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8(label) }, secret, utf8(text));
    return `${toB64(iv)}.${toB64(new Uint8Array(data))}`;
  }
  async function unseal(secret, label, sealed) {
    const [iv, data] = String(sealed).split('.');
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromB64(iv), additionalData: utf8(label) },
      secret,
      fromB64(data)
    );
    return new TextDecoder().decode(plain);
  }

  /* ---------- Firebase (loaded only when a room is used) ---------- */

  function loadFirebase() {
    firebasePromise ||= (async () => {
      const [appMod, authMod, fs, config] = await Promise.all([
        import(`${SDK}/firebase-app.js`),
        import(`${SDK}/firebase-auth.js`),
        import(`${SDK}/firebase-firestore.js`),
        fetch('./firebase-applet-config.json').then((r) => r.json()),
      ]);
      const app = appMod.initializeApp(config);
      // Per-tab sign-in, so two tabs in one browser count as two devices.
      const auth = authMod.initializeAuth(app, { persistence: authMod.browserSessionPersistence });
      authInstance = auth;
      await auth.authStateReady();
      if (!auth.currentUser) await authMod.signInAnonymously(auth);
      const db = fs.getFirestore(app, config.firestoreDatabaseId);
      await testConnection(fs, db);
      return { fs, db, uid: auth.currentUser.uid };
    })().catch((err) => {
      firebasePromise = null;
      throw err;
    });
    return firebasePromise;
  }

  /* ---------- WebRTC helpers ---------- */

  function gathered(pc) {
    return new Promise((resolve) => {
      const done = () => {
        clearTimeout(timer);
        resolve();
      };
      const timer = setTimeout(done, 4000);
      pc.addEventListener('icegatheringstatechange', () => pc.iceGatheringState === 'complete' && done());
      if (pc.iceGatheringState === 'complete') done();
    });
  }

  function send(channel, msg) {
    if (channel?.readyState !== 'open') return false;
    channel.send(JSON.stringify(msg));
    return true;
  }

  function parse(data) {
    if (typeof data !== 'string' || data.length > 8000) return null;
    try {
      return JSON.parse(data);
    } catch {
      return null;
    }
  }

  /* ---------- Status and UI ---------- */

  function setStatus(status, text) {
    ready = status === 'synced';
    statusText = text;
    callbacks?.onSyncStatus?.(status);
    renderRoomUi();
  }

  const deviceList = () =>
    Array.from(peers.values(), (p) => p.device)
      .filter(Boolean)
      .sort((a, b) => a.deviceNumber - b.deviceNumber);

  function emitDevices() {
    callbacks?.onDevicesList?.(deviceList());
    renderRoomUi();
  }

  const $ = (id) => document.getElementById(id);

  function renderRoomUi() {
    const info = $('room-status');
    if (!info) return;
    const count = role === 'host' ? ` · ${deviceList().length} board(s)` : '';
    info.textContent = `${statusText}${count}`;
    $('room-key-row').hidden = role !== 'host';
    $('room-key-text').textContent = role === 'host' ? formatKey(roomKey) : '';
    $('room-setup').hidden = Boolean(role);
    $('btn-room-leave').hidden = !role;
    $('btn-room-leave').textContent = role === 'host' ? 'Close room' : 'Leave room';
  }

  function bindRoomUi() {
    if (!$('room-status')) return;
    $('btn-room-create').addEventListener('click', () => enterRoom('host', generateKey()));
    $('room-join-form').addEventListener('submit', (e) => {
      e.preventDefault();
      const key = normalizeKey($('room-key-input').value);
      if (!isValidKey(key)) {
        $('room-status').textContent = `Enter the ${KEY_LENGTH}-character room key`;
        return;
      }
      $('room-key-input').value = '';
      enterRoom('guest', key);
    });
    $('btn-room-leave').addEventListener('click', leaveRoom);
    $('btn-room-copy').addEventListener('click', () => {
      navigator.clipboard?.writeText(formatKey(roomKey)).then(
        () => ($('room-status').textContent = 'Room key copied'),
        () => ($('room-status').textContent = 'Copy failed: type the key instead')
      );
    });
    renderRoomUi();
  }

  /* ---------- Session ---------- */

  function stop() {
    generation += 1;
    cleanups.splice(0).forEach((fn) => fn());
    for (const peer of peers.values()) peer.pc.close();
    peers.clear();
    hostChannel = null;
    ready = false;
  }

  function enterRoom(nextRole, key) {
    sessionStorage.setItem(SESSION_KEY, JSON.stringify({ role: nextRole, key }));
    return BioFirebaseSync.startSync();
  }

  function leaveRoom(message) {
    for (const peer of peers.values()) send(peer.channel, { t: 'bye' });
    if (role === 'host') {
      const key = roomKey;
      Promise.all([loadFirebase(), deriveRoom(key)])
        .then(([f, room]) =>
          f.fs.deleteDoc(f.fs.doc(f.db, 'rooms', room.id)).catch((err) => {
            handleFirestoreError(err, OperationType.DELETE, `rooms/${room.id}`);
          })
        )
        .catch(() => {});
    }
    sessionStorage.removeItem(SESSION_KEY);
    // Let the goodbye message leave before closing connections.
    const closing = generation;
    setTimeout(() => {
      if (closing !== generation) return;
      stop();
      role = null;
      roomKey = '';
      setStatus('offline', typeof message === 'string' ? message : 'Not in a room');
      emitDevices();
    }, 150);
  }

  /* ---------- Host (teacher device) ---------- */

  async function runHost(gen) {
    const [f, room] = await Promise.all([loadFirebase(), deriveRoom(roomKey)]);
    if (gen !== generation) return;
    const { fs, db, uid } = f;
    const roomPathStr = `rooms/${room.id}`;
    const roomRef = fs.doc(db, 'rooms', room.id);
    try {
      await fs.setDoc(roomRef, { hostUid: uid, expiresAt: fs.Timestamp.fromMillis(Date.now() + ROOM_TTL_MS) });
    } catch (err) {
      handleFirestoreError(err, OperationType.WRITE, roomPathStr);
    }
    if (gen !== generation) return;

    const seen = new Set();
    const joinsPathStr = `rooms/${room.id}/joins`;
    cleanups.push(
      fs.onSnapshot(
        fs.collection(roomRef, 'joins'),
        (snap) => {
          snap.forEach((d) => {
            const { offer, answer } = d.data();
            if (!offer || answer || seen.has(offer)) return;
            seen.add(offer);
            acceptGuest(gen, f, room, d.ref, d.id, offer).catch((e) => console.warn('Join failed', e));
          });
        },
        (err) => {
          console.warn(err);
          if (gen === generation) setStatus('offline', 'Room error: press Reconnect');
          try {
            handleFirestoreError(err, OperationType.LIST, joinsPathStr);
          } catch {
            // logged above
          }
        }
      )
    );
    setStatus('synced', 'Room open');
    emitDevices();
  }

  async function acceptGuest(gen, f, room, ref, guestUid, sealedOffer) {
    const sdp = await unseal(room.secret, `offer|${guestUid}`, sealedOffer); // throws on a wrong key
    if (gen !== generation) return;
    peers.get(guestUid)?.pc.close();
    const pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });
    const peer = { pc, channel: null, device: null };
    peers.set(guestUid, peer);

    const drop = () => {
      if (peers.get(guestUid) !== peer) return;
      peers.delete(guestUid);
      pc.close();
      emitDevices();
    };
    pc.addEventListener('connectionstatechange', () => ['failed', 'closed'].includes(pc.connectionState) && drop());
    pc.addEventListener('datachannel', ({ channel }) => {
      peer.channel = channel;
      channel.addEventListener('close', drop);
      channel.addEventListener('message', ({ data }) => {
        const msg = parse(data);
        if (msg?.t === 'gone') return drop();
        if (msg?.t !== 'state' || gen !== generation) return;
        const device = cleanDevice(msg.state);
        if (!device || device.deviceId === myDeviceId) return;
        if (!peer.device) {
          // First report: give the board a number nobody else is using.
          const used = new Set([getDeviceNumber(), ...deviceList().map((d) => d.deviceNumber)]);
          let n = device.deviceNumber;
          if (used.has(n)) for (n = 1; used.has(n) && n < 999; ) n += 1;
          peer.number = n;
          send(channel, { t: 'number', n });
        }
        device.deviceNumber = peer.number;
        device.deviceName = `Device ${peer.number}`;
        peer.device = device;
        emitDevices();
      });
    });

    await pc.setRemoteDescription({ type: 'offer', sdp });
    await pc.setLocalDescription(await pc.createAnswer());
    await gathered(pc);
    if (gen !== generation) return;
    try {
      await f.fs.updateDoc(ref, { answer: await seal(room.secret, `answer|${guestUid}`, pc.localDescription.sdp) });
    } catch (err) {
      handleFirestoreError(err, OperationType.UPDATE, `rooms/${room.id}/joins/${guestUid}`);
    }
  }

  /* ---------- Guest (classroom board) ---------- */

  async function runGuest(gen, attempt = 0) {
    let pc = null;
    let unsub = null;
    let timer = null;
    let heartbeat = null;
    let ref = null;
    let joinPathStr = '';
    let f = null;
    let finished = false;

    const end = () => {
      finished = true;
      clearTimeout(timer);
      clearInterval(heartbeat);
      unsub?.();
      pc?.close();
      ref &&
        f.fs.deleteDoc(ref).catch((err) => {
          try {
            handleFirestoreError(err, OperationType.DELETE, joinPathStr);
          } catch {
            // ignore cleanup errors
          }
        });
    };
    const retry = (why, next) => {
      if (finished || gen !== generation) return;
      end();
      hostChannel = null;
      setStatus('connecting', `${why}. Retrying...`);
      const wait = setTimeout(() => runGuest(gen, next), Math.min(30000, 3000 * (next + 1)));
      cleanups.push(() => clearTimeout(wait));
    };
    cleanups.push(() => {
      send(hostChannel, { t: 'gone' });
      end();
    });

    try {
      let room;
      [f, room] = await Promise.all([loadFirebase(), deriveRoom(roomKey)]);
      if (gen !== generation) return;
      const { fs, db, uid } = f;
      const roomPathStr = `rooms/${room.id}`;
      let roomSnap;
      try {
        roomSnap = await fs.getDoc(fs.doc(db, 'rooms', room.id));
      } catch (err) {
        handleFirestoreError(err, OperationType.GET, roomPathStr);
      }
      if (gen !== generation) return;
      if (!roomSnap.exists()) return retry('Room not found (check the key)', attempt + 1);

      pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });
      const channel = pc.createDataChannel('sync');
      timer = setTimeout(() => retry('No reply from teacher device', attempt + 1), 25000);

      channel.addEventListener('open', () => {
        if (finished || gen !== generation) return;
        clearTimeout(timer);
        unsub?.();
        fs.deleteDoc(ref).catch(() => {}); // connection record no longer needed
        hostChannel = channel;
        setStatus('synced', 'Connected to teacher device');
        const report = () => BioFirebaseSync.publishState(callbacks?.getSnapshot?.());
        report();
        heartbeat = setInterval(report, HEARTBEAT_MS);
      });
      channel.addEventListener('close', () => retry('Connection lost', 0));
      channel.addEventListener('message', ({ data }) => {
        const msg = parse(data);
        if (finished || gen !== generation || !msg) return;
        if (msg.t === 'bye') return leaveRoom('The teacher closed the connection');
        if (msg.t === 'number') {
          setDeviceNumber(msg.n);
          callbacks?.onSelfNumberChanged?.(getDeviceNumber());
        }
        if (msg.t === 'cmd') applyCommand(msg.command);
      });
      pc.addEventListener('connectionstatechange', () => {
        if (pc.connectionState === 'failed') retry('Network blocked the connection', attempt + 1);
      });

      await pc.setLocalDescription(await pc.createOffer());
      await gathered(pc);
      if (finished || gen !== generation) return;
      joinPathStr = `rooms/${room.id}/joins/${uid}`;
      ref = fs.doc(db, 'rooms', room.id, 'joins', uid);
      try {
        await fs.deleteDoc(ref);
      } catch (err) {
        handleFirestoreError(err, OperationType.DELETE, joinPathStr);
      }
      try {
        await fs.setDoc(ref, {
          offer: await seal(room.secret, `offer|${uid}`, pc.localDescription.sdp),
          createdAt: fs.serverTimestamp(),
        });
      } catch (err) {
        handleFirestoreError(err, OperationType.CREATE, joinPathStr);
      }
      if (finished || gen !== generation) return;
      unsub = fs.onSnapshot(
        ref,
        async (snap) => {
          const answer = snap.data()?.answer;
          if (!answer || pc.signalingState !== 'have-local-offer') return;
          try {
            const sdp = await unseal(room.secret, `answer|${uid}`, answer);
            await pc.setRemoteDescription({ type: 'answer', sdp });
          } catch {
            retry('Could not read the reply', attempt + 1);
          }
        },
        (err) => {
          try {
            handleFirestoreError(err, OperationType.GET, joinPathStr);
          } catch {
            // logged above
          }
          retry('Cloud error', attempt + 1);
        }
      );
    } catch (err) {
      console.warn(err);
      retry('Could not connect (check internet and Firebase setup)', attempt + 1);
    }
  }

  function applyCommand(c) {
    const commandId = String(c?.commandId || '').slice(0, 64);
    const run = (cmd) => callbacks?.onRemoteCommand?.({ ...cmd, commandId });
    if (c?.type === 'setQuestion') run({ type: c.type, questionIndex: clampInt(c.questionIndex, 0, 100, 0) });
    if (c?.type === 'setLock') run({ type: c.type, locked: Boolean(c.locked) });
    if (c?.type === 'speak') run({ type: c.type, text: String(c.text || '').slice(0, 300) });
    if (c?.type === 'setSettings') run({ type: c.type, settings: cleanSettings(c.settings) });
  }

  // Only the teacher (host) device can control other devices.
  function command(targetDeviceId, cmd) {
    if (role !== 'host') return;
    for (const p of peers.values()) {
      if (p.device?.deviceId === targetDeviceId) {
        send(p.channel, { t: 'cmd', command: { ...cmd, commandId: `cmd_${Date.now().toString(36)}` } });
      }
    }
  }

  const BioFirebaseSync = {
    myDeviceId,
    isReady: () => ready,
    isConnected: () => ready,
    getRole: () => role,
    getStatusText: () => statusText,
    getDeviceNumber,
    setLocalDeviceNumber: setDeviceNumber,
    getDevicesList: deviceList,

    async startSync(nextCallbacks) {
      if (nextCallbacks) callbacks = nextCallbacks;
      stop();
      let saved = null;
      try {
        saved = JSON.parse(sessionStorage.getItem(SESSION_KEY));
      } catch {
        // ignore a damaged saved session
      }
      // A link ending in #room=KEY joins that room.
      const linked = normalizeKey(new URLSearchParams(location.hash.slice(1)).get('room'));
      if (isValidKey(linked)) {
        saved = { role: 'guest', key: linked };
        sessionStorage.setItem(SESSION_KEY, JSON.stringify(saved));
        history.replaceState(null, '', location.pathname + location.search);
      }
      if (!saved || !['host', 'guest'].includes(saved.role) || !isValidKey(saved.key)) {
        role = null;
        setStatus('offline', 'Not in a room');
        emitDevices();
        return;
      }
      role = saved.role;
      roomKey = saved.key;
      const gen = generation;
      setStatus('connecting', role === 'host' ? 'Opening room...' : 'Joining room...');
      emitDevices();
      if (role === 'guest') {
        runGuest(gen);
        return;
      }
      try {
        await runHost(gen);
      } catch (err) {
        console.warn(err);
        if (gen === generation) setStatus('offline', 'Could not open room (check internet and Firebase setup)');
      }
    },

    async publishState(snapState) {
      if (role === 'guest' && snapState) {
        send(hostChannel, { t: 'state', state: { ...snapState, deviceId: myDeviceId, deviceNumber: getDeviceNumber() } });
      }
    },

    async sendRemoteQuestion(id, questionIndex) {
      command(id, { type: 'setQuestion', questionIndex });
    },
    async sendRemoteLock(id, locked) {
      command(id, { type: 'setLock', locked });
    },
    async sendRemoteSpeech(id, text) {
      command(id, { type: 'speak', text });
    },
    async sendRemoteSettings(id, settings) {
      command(id, { type: 'setSettings', settings });
    },

    async assignDeviceNumber(id, num) {
      const n = clampInt(num, 1, 999, 1);
      if (id === myDeviceId) {
        setDeviceNumber(n);
        return;
      }
      for (const p of peers.values()) {
        if (p.device?.deviceId !== id) continue;
        p.number = n;
        p.device = { ...p.device, deviceNumber: n, deviceName: `Device ${n}` };
        send(p.channel, { t: 'number', n });
      }
      emitDevices();
    },

    // Teacher device: disconnect every board (they must enter the key again).
    async clearAllDevices() {
      if (role !== 'host') return 0;
      const all = Array.from(peers.values());
      all.forEach((p) => send(p.channel, { t: 'bye' }));
      await new Promise((r) => setTimeout(r, 150));
      all.forEach((p) => p.pc.close());
      peers.clear();
      emitDevices();
      return all.length;
    },

    // Page closing: drop only this device. The saved room lets a reload reconnect.
    clearDatabaseOnClose: stop,
    resetCloseState() {},
    stopSync: stop,
  };

  window.BioFirebaseSync = BioFirebaseSync;
  bindRoomUi();
})();
