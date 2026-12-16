// Bisim v4.1 — browser app (livekit-client). Voice only. Radio logic lives in radio-core.js (shared with the tests).
import { Room, RoomEvent, Track, ExternalE2EEKeyProvider, createLocalAudioTrack, AudioPresets } from "./livekit-client.esm.mjs";
import {
  deriveChannel, generateCode, randomId, toHex, randomBytes, OwnServerTokenSource, DevTokenSource, LocalLockout,
  FloorController, PeerPinCheck, verifierHash, FLOOR_TOPIC, AUTH_TOPIC, MsgCodec, OrderedInbox, PRIVATE_TALK_CAP_MS,
} from "./radio-core.js";
import { CONFIG } from "./config.js";

const $ = (id) => document.getElementById(id);
const LS = window.localStorage;
const S = { mode: "public", room: null, ch: null, floor: null, pin: null, mic: null, audio: null, gains: new Map(), names: new Map(), timerInt: null };
const fa = (n) => String(n).replace(/\d/g, (d) => "۰۱۲۳۴۵۶۷۸۹"[d]);
const deviceId = LS.getItem("bisim.id") || (LS.setItem("bisim.id", randomId("u")), LS.getItem("bisim.id"));
// v4.1: per-session suffix — two tabs/devices never share a LiveKit identity (LiveKit drops the older one on a duplicate identity).
const sessionIdentity = () => deviceId + "-" + toHex(randomBytes(2));
let identity = deviceId; // replaced by the identity actually used in the room (the own server adds its own suffix)

// ---------- settings ----------
const qs = new URLSearchParams(location.search);
$("tokenServer").value = qs.get("server") ?? (LS.getItem("bisim.tokenServer") || CONFIG.tokenServer || "");
$("sandboxId").value = qs.get("sandbox") ?? qs.get("devtoken") ?? (LS.getItem("bisim.sandboxId") || CONFIG.devTokenServerId || "");
$("name").value = LS.getItem("bisim.name") || "";
$("region").value = LS.getItem("bisim.region") || $("region").value;
function tokenSource() {
  const srv = $("tokenServer").value.trim(), sbx = $("sandboxId").value.trim();
  LS.setItem("bisim.tokenServer", srv); LS.setItem("bisim.sandboxId", sbx);
  if (srv) return new OwnServerTokenSource(srv);
  if (sbx) return new DevTokenSource(sbx);
  if (location.protocol.startsWith("http")) return new OwnServerTokenSource(location.origin); // app served by our server
  throw new Error("no_server");
}
const lockout = new LocalLockout(LS);

// ---------- join screen ----------
function setMode(m) {
  S.mode = m;
  $("tabOpen").classList.toggle("active", m === "public"); $("tabPrivate").classList.toggle("active", m === "private");
  $("openBox").hidden = m !== "public"; $("privateBox").hidden = m !== "private";
  if (m === "public") refreshList();
}
$("tabOpen").onclick = () => setMode("public");
$("tabPrivate").onclick = () => setMode("private");
$("gen").onclick = () => { $("code").value = generateCode(); };
$("refresh").onclick = () => refreshList();
$("region").onchange = () => refreshList();

async function refreshList() {
  const box = $("pubList");
  let ts; try { ts = tokenSource(); } catch { box.innerHTML = '<span class="muted small">اول آدرس سرور را در «تنظیمات اتصال» بزن.</span>'; return; }
  try {
    const list = await ts.listPublic($("region").value);
    if (!list.length) { box.innerHTML = '<span class="muted small">الان کانال فعالی در این منطقه نیست. یک فرکانس بزن و شروع کن.</span>'; return; }
    box.innerHTML = "";
    for (const c of list) {
      const b = document.createElement("button"); b.className = "small chip" + (c.talking ? " talking" : "");
      b.textContent = `${fa(c.freq)} · ${fa(c.listeners)} نفر${c.talking ? " · در حال صحبت" : ""}`; // talking is null in dev-token mode (not shown)
      b.onclick = () => { $("freq").value = c.freq; };
      box.appendChild(b);
    }
  } catch (e) { box.innerHTML = '<span class="muted small">سرور فهرست در دسترس نیست. (' + String((e && e.message) || e).replace(/[<>&]/g, "").slice(0, 80) + ')</span>'; console.warn("bisim list", e); }
}
setInterval(() => { if (!S.room && S.mode === "public" && !document.hidden) refreshList(); }, 6000);

const ERR = {
  region_required: "منطقه را بزن.", freq_must_be_100_999: "فرکانس باید عددی بین ۱۰۰ تا ۹۹۹ باشد.",
  private_code_must_be_12: "کد کانال باید ۱۲ حرف باشد (یا «کد تازه» بزن).", private_pin_required: "رمز (PIN) اجباری است: ۴ تا ۸ حرف یا رقم.",
  wrong_pin: "رمز اشتباه است.", no_server: "آدرس سرور یا شناسهٔ سندباکس را در «تنظیمات اتصال» بزن.",
  timeout: "کسی روی کانال جواب نداد؛ دوباره امتحان کن.", NotAllowedError: "اجازهٔ میکروفون داده نشد. از تنظیمات مرورگر اجازهٔ میکروفون را بده.",
  NotFoundError: "میکروفونی پیدا نشد.", insecure: "برای میکروفون، برنامه باید با https باز شود.",
};

$("joinBtn").onclick = async () => {
  const err = $("joinErr"); err.textContent = ""; $("joinBtn").disabled = true;
  // v4.1: create + resume the AudioContext synchronously inside the tap (iOS Safari only unlocks audio there)
  try { const a = audioCtx(); a.ctx.resume(); } catch {}
  S.wantOn = true;
  try {
    if (!window.isSecureContext) throw new Error("insecure");
    LS.setItem("bisim.name", $("name").value); LS.setItem("bisim.region", $("region").value);
    const ch = S.mode === "public"
      ? await deriveChannel({ mode: "public", region: $("region").value, freq: $("freq").value })
      : await deriveChannel({ mode: "private", region: $("region").value, code: $("code").value, pin: $("pin").value });
    if (ch.mode === "private") {
      const left = lockout.lockedFor(ch.roomId);
      if (left > 0) throw Object.assign(new Error("locked"), { retryAfter: Math.ceil(left / 1000) });
    }
    await connect(ch, tokenSource());
  } catch (e) {
    if (e.message === "locked") err.textContent = `به‌خاطر چند رمز اشتباه، ورود به این کانال ${fa(Math.ceil((e.retryAfter || 900) / 60))} دقیقه قفل است.`;
    else err.textContent = ERR[e.message] || ERR[e.name] || "وصل نشد: " + e.message;
    if (e.message === "wrong_pin" && S.ch?.roomId && !e.serverChecked) lockout.fail(S.ch.roomId);
    S.wantOn = false; await teardown(true);
  } finally { $("joinBtn").disabled = false; }
};

// ---------- audio graph: every remote voice goes through a gain (floor gating + volume) and optional radio FX ----------
function audioCtx() {
  if (!S.audio) {
    const ctx = new AudioContext({ latencyHint: "interactive" });
    const master = ctx.createGain(); master.connect(ctx.destination);
    const fxIn = ctx.createBiquadFilter(); fxIn.type = "bandpass"; fxIn.frequency.value = 1500; fxIn.Q.value = 0.8;
    const shaper = ctx.createWaveShaper(); const curve = new Float32Array(256);
    for (let i = 0; i < 256; i++) { const x = i / 128 - 1; curve[i] = Math.tanh(2.2 * x); }
    shaper.curve = curve; fxIn.connect(shaper); shaper.connect(master);
    S.audio = { ctx, master, fxIn };
  }
  return S.audio;
}
function routeRemote(track, pid) {
  const { ctx, master, fxIn } = audioCtx();
  const el = track.attach(); el.muted = true; el.style.display = "none"; document.body.appendChild(el); // Chrome needs the element for WebRTC->WebAudio
  const src = ctx.createMediaStreamSource(new MediaStream([track.mediaStreamTrack]));
  const g = ctx.createGain(); g.gain.value = 0; src.connect(g);
  g.connect($("optFx").checked ? fxIn : master);
  S.gains.set(pid, { g, el, src });
  applyGates();
}
function applyGates() {
  const vol = Number($("vol").value);
  for (const [pid, n] of S.gains) n.g.gain.setTargetAtTime(S.floor?.audible(pid) ? vol : 0, audioCtx().ctx.currentTime, 0.015);
}
$("vol").oninput = applyGates;
$("optFx").onchange = () => { const { master, fxIn } = audioCtx(); for (const n of S.gains.values()) { n.g.disconnect(); n.g.connect($("optFx").checked ? fxIn : master); } };
function beep(kind) {
  if (!$("optBeep").checked) return;
  const { ctx, master } = audioCtx(); const o = ctx.createOscillator(), g = ctx.createGain();
  const t = ctx.currentTime; o.type = "sine";
  if (kind === "roger") { o.frequency.setValueAtTime(1200, t); o.frequency.setValueAtTime(900, t + 0.09); }
  else if (kind === "busy") { o.frequency.setValueAtTime(420, t); }
  else o.frequency.setValueAtTime(1600, t);
  g.gain.setValueAtTime(0.0001, t); g.gain.exponentialRampToValueAtTime(0.25, t + 0.01); g.gain.exponentialRampToValueAtTime(0.0001, t + (kind === "busy" ? 0.35 : 0.18));
  o.connect(g); g.connect(master); o.start(t); o.stop(t + 0.4);
}

// ---------- connect ----------
async function connect(ch, ts) {
  S.ch = ch; S.ts = ts;
  audioCtx().ctx.resume().catch(() => {});
  const name = $("name").value.trim() || "بی‌نام";
  let details;
  try { details = await ts.connectionDetails(ch, sessionIdentity(), name); }
  catch (e) { if (e.message === "wrong_pin") e.serverChecked = true; throw e; }
  const codec = new MsgCodec(ch.mode === "private" ? ch.macKey : null), inbox = new OrderedInbox();
  let e2ee;
  if (ch.e2ee) {
    const keyProvider = new ExternalE2EEKeyProvider();
    await keyProvider.setKey(ch.e2eePassphrase); // string -> PBKDF2 inside LiveKit (same in every SDK)
    e2ee = { keyProvider, worker: new Worker(new URL("./livekit-client.e2ee.worker.mjs", import.meta.url), { type: "module" }) };
  }
  const room = new Room({
    adaptiveStream: false, dynacast: false, disconnectOnPageLeave: true, e2ee,
    audioCaptureDefaults: { echoCancellation: true, noiseSuppression: true, autoGainControl: true, channelCount: 1 },
    publishDefaults: { dtx: true, red: true, audioPreset: AudioPresets.speech, stopMicTrackOnMute: false },
  });
  S.room = room;
  room.on(RoomEvent.DataReceived, (payload, p, _k, topic) => {
    const from = p?.identity; if (!from || (topic !== FLOOR_TOPIC && topic !== AUTH_TOPIC)) return; // server-sent data has no sender: ignored
    inbox.push(async () => {
      const m = await codec.decode(topic, from, payload); if (!m) return; // unsigned/forged in a private channel -> dropped
      if (topic === FLOOR_TOPIC) S.floor?.onMessage(m, from); else S.pin?.onMessage(m, from);
    });
  });
  room.on(RoomEvent.TrackSubscribed, (track, _pub, p) => { if (track.kind === Track.Kind.Audio) routeRemote(track, p.identity); });
  room.on(RoomEvent.TrackUnsubscribed, (track, _pub, p) => { const n = S.gains.get(p.identity); if (n) { n.g.disconnect(); track.detach().forEach((e) => e.remove()); S.gains.delete(p.identity); } });
  room.on(RoomEvent.ParticipantConnected, (p) => { S.names.set(p.identity, p.name || p.identity); renderPeers(); });
  room.on(RoomEvent.ParticipantDisconnected, (p) => { S.floor?.onLeave(p.identity); S.names.delete(p.identity); renderPeers(); });
  room.on(RoomEvent.Reconnecting, () => setStatus("در حال وصل شدن دوباره…", "warn"));
  room.on(RoomEvent.Reconnected, () => { setStatus("وصل است", "ok"); S.floor?.sync(); });
  room.on(RoomEvent.Disconnected, (reason) => { if (S.room === room) onDropped(reason); });
  room.on(RoomEvent.EncryptionError, () => setStatus("صدای یک نفر باز نمی‌شود: احتمالاً رمز او با رمز تو یکی نیست.", "bad"));
  room.on(RoomEvent.ConnectionQualityChanged, (q, p) => { if (p.isLocal) $("sig").className = "sig q-" + q; });

  await room.connect(details.serverUrl, details.token, { autoSubscribe: true });
  identity = room.localParticipant.identity; // the identity really used in the room
  if (ch.e2ee) await room.setE2EEEnabled(true);
  await room.startAudio().catch(() => {});
  for (const p of room.remoteParticipants.values()) S.names.set(p.identity, p.name || p.identity);

  const send = (topic) => (m) => { codec.encode(topic, identity, m).then((u8) => room.localParticipant.publishData(u8, { reliable: true, topic })).catch(() => {}); };
  if (ch.mode === "private" && !ts.serverChecksPin) { // sandbox mode: peer PIN check
    S.pin = new PeerPinCheck({ identity, vh: await verifierHash(ch.authTag), send: send(AUTH_TOPIC), othersCount: () => room.remoteParticipants.size, timeoutMs: 3500 });
    const r = await S.pin.start();
    if (r !== "ok") throw new Error(r);
    lockout.success(ch.roomId);
  }

  // mic: published once, muted; PTT = unmute (server sees mute state => honest "talking" flag in the public list)
  S.mic = await createLocalAudioTrack({ echoCancellation: true, noiseSuppression: true, autoGainControl: true, channelCount: 1 });
  await room.localParticipant.publishTrack(S.mic, { source: Track.Source.Microphone, dtx: true, red: true, audioPreset: AudioPresets.speech });
  await S.mic.mute();

  let prevHolder = null;
  S.floor = new FloorController({
    identity, send: send(FLOOR_TOPIC), talkCapMs: ch.mode === "private" ? PRIVATE_TALK_CAP_MS : null,
    setMic: async (on) => { if (on) await S.mic.unmute(); else await S.mic.mute(); },
    onChange: (st) => {
      if (prevHolder && !st.holder && prevHolder !== identity) beep("roger");
      prevHolder = st.holder; applyGates(); renderState(st); renderPeers();
    },
  });
  S.floor.sync();
  S.retry = 0;
  showRoom();
}

// ---------- v4.1: keep the radio on — rejoin by itself after LiveKit's own reconnect gives up ----------
async function onDropped(reason) {
  const ch = S.ch, ts = S.ts;
  await teardown(true);
  // 1 = CLIENT_INITIATED (user pressed «خاموش»), 2 = DUPLICATE_IDENTITY: don't fight another tab of ours
  if (!S.wantOn || !ch || reason === 1 || reason === 2) { if (reason === 2) setJoinErr("همین بی‌سیم در صفحهٔ دیگری روشن شد."); return leave(); }
  const wait = Math.min(15_000, 1000 * 2 ** Math.min(S.retry = (S.retry || 0) + 1, 4));
  setStatus(`اتصال قطع شد؛ تلاش دوباره تا ${fa(Math.round(wait / 1000))} ثانیهٔ دیگر…`, "warn");
  clearTimeout(S.retryT);
  S.retryT = setTimeout(async () => {
    if (!S.wantOn) return;
    try { await connect(ch, ts); } catch (e) { if (e.message === "wrong_pin" || e.status === 429) { S.wantOn = false; leave(); setJoinErr(ERR[e.message] || "ورود رد شد."); } else onDropped(0); }
  }, navigator.onLine === false ? 15_000 : wait);
}
window.addEventListener("online", () => { if (S.wantOn && !S.room && S.ch) { clearTimeout(S.retryT); S.retry = 0; onDropped(0); } });
function setJoinErr(t) { $("joinErr").textContent = t; }

// ---------- room UI ----------
function showRoom() {
  $("join").classList.add("hidden"); $("room").classList.remove("hidden");
  const c = S.ch;
  $("chName").textContent = c.mode === "public" ? `عمومی · ${c.region} · ${fa(c.freq)}` : `خصوصی · ${c.region} · رمزنگاری سرتاسری`;
  setStatus("وصل است", "ok"); renderState(S.floor.state()); renderPeers();
}
function setStatus(t, cls) { $("status").textContent = t; $("status").className = "small " + (cls || "muted"); }
function renderPeers() {
  const box = $("peers"); if (!box) return; box.innerHTML = "";
  const h = S.floor?.state().holder;
  const me = document.createElement("span"); me.className = "p" + (h === identity ? " talk" : ""); me.textContent = ($("name").value || "من") + " (من)"; box.appendChild(me);
  for (const [id, n] of S.names) { const s = document.createElement("span"); s.className = "p" + (h === id ? " talk" : ""); s.textContent = n; box.appendChild(s); }
}
function renderState(st) {
  const ptt = $("ptt"); ptt.classList.toggle("on", st.me === "talking"); ptt.classList.toggle("busy", st.busy);
  clearInterval(S.timerInt); $("timer").textContent = "";
  if (st.me === "talking") {
    $("lcdState").textContent = "در حال ارسال…"; $("pttLabel").textContent = "رها کن تا تمام شود";
    const t0 = Date.now(), cap = S.ch.mode === "private" ? PRIVATE_TALK_CAP_MS : null;
    S.timerInt = setInterval(() => { const s = Math.floor((Date.now() - t0) / 1000); $("timer").textContent = cap ? `${fa(s)} / ${fa(cap / 1000)} ثانیه` : `${fa(s)} ثانیه`; }, 250);
  } else if (st.busy) {
    $("lcdState").textContent = `${S.names.get(st.holder) || "یک نفر"} حرف می‌زند`; $("pttLabel").textContent = "کانال اشغال است";
  } else if (st.me === "pending") {
    $("lcdState").textContent = "گرفتن نوبت…";
  } else {
    $("lcdState").textContent = "آماده"; $("pttLabel").textContent = "نگه دار و حرف بزن";
  }
}
async function pttDown(e) {
  e.preventDefault(); if (!S.floor) return;
  try { audioCtx().ctx.resume(); } catch {}
  const r = await S.floor.press();
  if (r === "granted") { beep("start"); navigator.vibrate?.(30); }
  else if (r === "busy" || r === "lost") { beep("busy"); navigator.vibrate?.([40, 60, 40]); }
  // "cancelled" = released during the 300 ms grant window: silent
}
async function pttUp(e) {
  e?.preventDefault(); if (!S.floor || S.floor.me === "idle") return;
  const wasTalking = S.floor.me === "talking";
  await S.floor.release(); if (wasTalking) beep("roger");
}
const ptt = $("ptt");
ptt.addEventListener("pointerdown", pttDown); ptt.addEventListener("pointerup", pttUp);
ptt.addEventListener("pointercancel", pttUp); ptt.addEventListener("pointerleave", pttUp);
ptt.addEventListener("contextmenu", (e) => e.preventDefault());
document.addEventListener("keydown", (e) => { if (e.code === "Space" && !e.repeat && S.room && e.target.tagName !== "INPUT") pttDown(e); });
document.addEventListener("keyup", (e) => { if (e.code === "Space" && S.room && e.target.tagName !== "INPUT") pttUp(e); });
document.addEventListener("visibilitychange", () => { if (document.hidden) pttUp(); });
$("leave").onclick = () => { S.wantOn = false; clearTimeout(S.retryT); leave(); };

async function teardown(keepCh) {
  clearInterval(S.timerInt); S.floor?.destroy(); S.pin?.stop();
  const r = S.room; S.room = null; S.floor = null; S.pin = null;
  try { S.mic?.stop(); } catch {} S.mic = null;
  for (const n of S.gains.values()) { try { n.g.disconnect(); n.el.remove(); } catch {} } S.gains.clear(); S.names.clear();
  if (r) { try { await r.disconnect(); } catch {} }
  if (!keepCh) S.ch = null;
}
async function leave() {
  await teardown();
  $("room").classList.add("hidden"); $("join").classList.remove("hidden"); refreshList();
}
setMode("public");
