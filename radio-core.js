// Bisim (Walkie) v4 — shared radio core for LiveKit (runs in the browser and in Node >= 20).
// Voice ONLY: no text messages, no files. Public channels (no PIN, no limits) + private channels (code + PIN, E2EE).
// This module has no LiveKit dependency: the app (livekit-client) and the tests (@livekit/rtc-node) plug in adapters.

const te = new TextEncoder();
const subtle = globalThis.crypto.subtle;

export const VERSION = "bisim-v4"; // key-derivation domain (unchanged in v4.1 so channels stay compatible)
export const APP_VERSION = "4.1.0";
export const PRIVATE_TALK_CAP_MS = 60_000; // private channels only — public channels have NO cap
export const GRANT_MS = 300;               // contention window before the mic opens
export const HOLD_BEAT_MS = 1_000;         // talker heartbeat
export const HOLD_TIMEOUT_MS = 3_000;      // talker silent this long (crash/hang) => floor freed
export const FLOOR_TOPIC = "bisim.floor";
export const AUTH_TOPIC = "bisim.auth";
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

// ---------- helpers ----------
export const toHex = (u8) => [...u8].map((b) => b.toString(16).padStart(2, "0")).join("");
export function b64(u8) { let s = ""; for (const b of u8) s += String.fromCharCode(b); return btoa(s); }
export function randomBytes(n) { const u = new Uint8Array(n); globalThis.crypto.getRandomValues(u); return u; }
export function randomId(prefix = "u") { return prefix + "-" + toHex(randomBytes(6)); }

/** Persian/Arabic digits -> ASCII, upper-case, strip separators, Crockford look-alikes (O->0, I/L->1, U->V). */
export function normalizeCode(s) {
  const fa = "۰۱۲۳۴۵۶۷۸۹", ar = "٠١٢٣٤٥٦٧٨٩"; let out = "";
  for (const ch of String(s ?? "").trim()) {
    const i = fa.indexOf(ch), j = ar.indexOf(ch);
    out += i >= 0 ? String(i) : j >= 0 ? String(j) : ch;
  }
  out = out.toUpperCase().replace(/[\s\-_.]/g, "");
  return out.replace(/O/g, "0").replace(/[IL]/g, "1").replace(/U/g, "V");
}
/** Region: Latin letters/digits or Persian letters, max 16 chars, no dots (dots separate room-name parts). */
export function normalizeRegion(s) {
  const fa = "۰۱۲۳۴۵۶۷۸۹"; let out = "";
  for (const ch of String(s ?? "").trim()) { const i = fa.indexOf(ch); out += i >= 0 ? String(i) : ch; }
  out = out.toUpperCase().replace(/[^0-9A-Z\u0600-\u06FF]/g, "");
  return out.slice(0, 16);
}
export function isValidFreq(f) { return /^[1-9]\d{2}$/.test(String(f)); }

/** 12 random Crockford-base32 chars ≈ 60 bits, shown as XXXX-XXXX-XXXX. */
export function generateCode() {
  const r = randomBytes(12); let s = "";
  for (const b of r) s += CROCKFORD[b & 31];
  return s.slice(0, 4) + "-" + s.slice(4, 8) + "-" + s.slice(8, 12);
}

async function pbkdf2(secretBytes, saltStr, iterations) {
  const k = await subtle.importKey("raw", secretBytes, "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: te.encode(saltStr), iterations }, k, 256));
}
async function hkdf(keyBytes, info) {
  const k = await subtle.importKey("raw", keyBytes, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: te.encode(VERSION), info: te.encode(info) }, k, 256));
}
export async function sha256b64(str) { return b64(new Uint8Array(await subtle.digest("SHA-256", te.encode(str)))); }

export const publicRoomName = (region, freq) => `pub.${normalizeRegion(region)}.${freq}`;
export const publicRoomPrefix = (region) => `pub.${normalizeRegion(region)}.`;

/**
 * Derive everything a channel needs, on the device.
 *  public : room "pub.<REGION>.<FREQ>", no E2EE (transport-encrypted only — honest: a public band is not secret).
 *  private: room "prv.<hash(code)>" (the server/LiveKit never see the code),
 *           e2eeKey = HKDF(PBKDF2(code)+PIN), authTag = separate HKDF output (proves the PIN without revealing the key).
 */
export async function deriveChannel({ mode, region, freq, code, pin, iterations = 150_000 }) {
  const R = normalizeRegion(region);
  if (!R) throw new Error("region_required");
  if (mode === "public") {
    const F = normalizeCode(freq);
    if (!isValidFreq(F)) throw new Error("freq_must_be_100_999");
    return { mode, region: R, freq: F, roomName: publicRoomName(R, F), e2ee: false };
  }
  if (mode !== "private") throw new Error("bad_mode");
  const C = normalizeCode(code);
  if (!/^[0-9A-Z]{12}$/.test(C)) throw new Error("private_code_must_be_12");
  const P = normalizeCode(pin);
  if (!/^[0-9A-Z]{4,8}$/.test(P)) throw new Error("private_pin_required");
  const master = await pbkdf2(te.encode(`${VERSION}|${R}|${C}`), `${VERSION}|room|${R}`, iterations);
  const roomId = toHex(await hkdf(master, "room-id")).slice(0, 40);
  const pinKey = await pbkdf2(new Uint8Array([...master, ...te.encode(P)]), `${VERSION}|pin`, Math.max(1000, Math.floor(iterations / 3)));
  const e2eeKey = await hkdf(pinKey, "e2ee-key");
  const authTag = b64(await hkdf(pinKey, "auth-tag"));
  const macKey = await hkdf(pinKey, "floor-mac"); // signs floor/auth control messages (v4.1)
  // LiveKit SDKs: a STRING shared key is stretched with PBKDF2 identically in JS, Android, iOS, Flutter and Rust/Node,
  // so we hand every SDK the same base64 string (the raw-buffer/HKDF path is not supported by all SDKs).
  const e2eePassphrase = b64(e2eeKey);
  return { mode, region: R, roomName: `prv.${roomId}`, roomId, e2ee: true, e2eeKey, e2eePassphrase, authTag, macKey };
}

// ---------- token sources (pluggable) ----------
/**
 * (b) Our own Node token server: holds the API secret in env vars, lists public channels, verifies PIN hashes.
 * v4.1: the server appends a random suffix to the identity (nobody can join as someone else and kick them),
 * so the client must use the identity the server returns.
 */
export class OwnServerTokenSource {
  constructor(baseUrl, fetchImpl = (...a) => globalThis.fetch(...a)) { this.base = baseUrl.replace(/\/$/, ""); this.fetch = fetchImpl; this.kind = "own"; }
  async connectionDetails(ch, identity, name) {
    const body = ch.mode === "public"
      ? { mode: "public", region: ch.region, freq: ch.freq, identity, name }
      : { mode: "private", roomId: ch.roomId, authTag: ch.authTag, identity, name };
    const r = await this.fetch(this.base + "/api/token", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { const e = new Error(j.error || "token_" + r.status); e.status = r.status; e.retryAfter = j.retryAfterSec; throw e; }
    return { serverUrl: j.serverUrl, token: j.token, roomName: j.roomName, identity: j.identity || identity };
  }
  async listPublic(region) {
    const r = await this.fetch(this.base + "/api/public?region=" + encodeURIComponent(normalizeRegion(region)));
    if (!r.ok) throw new Error("directory_" + r.status);
    return (await r.json()).channels;
  }
  get serverChecksPin() { return true; }
}

/**
 * (a) LiveKit Cloud "Development token server" (formerly "Sandbox"; same endpoint and X-Sandbox-ID header as
 * livekit-client's TokenSource.developmentTokenServer). Only the token server ID is needed — no secret in our code.
 * Request: POST {room_name, participant_identity, participant_name} (proto field names, as the SDK sends them).
 * Response: {server_url, participant_token, room_name, participant_name}. CORS: Access-Control-Allow-Origin: * (checked live 2026-12-16).
 * Dev/test only (LiveKit: "any frontend app can request a token with any permissions"): PIN is verified peer-to-peer,
 * lockout is on-device. The dev tokens carry roomList, so the public directory (live counts, no "talking" flag) is
 * read with LiveKit's ListRooms API — WITHOUT joining any room, so it costs no participant-minutes.
 */
export const DEV_TOKEN_ENDPOINT = "https://cloud-api.livekit.io/api/v2/sandbox/connection-details";
export class DevTokenSource {
  constructor(tokenServerId, { endpoint = DEV_TOKEN_ENDPOINT, fetchImpl = (...a) => globalThis.fetch(...a), now = () => Date.now() } = {}) {
    this.id = String(tokenServerId).trim(); this.endpoint = endpoint; this.fetch = fetchImpl; this.now = now; this.kind = "dev";
    this._dir = null; // cached {serverUrl, token, exp}
  }
  async _req(roomName, identity, name) {
    const body = { room_name: roomName, participant_identity: identity, participant_name: name || identity };
    const r = await this.fetch(this.endpoint, { method: "POST", headers: { "content-type": "application/json", "X-Sandbox-ID": this.id }, body: JSON.stringify(body) });
    if (!r.ok) { const e = new Error("devtoken_" + r.status); e.status = r.status; throw e; }
    const j = await r.json();
    const serverUrl = j.server_url ?? j.serverUrl, token = j.participant_token ?? j.participantToken;
    if (!serverUrl || !token) throw new Error("devtoken_bad_response");
    return { serverUrl, token, roomName: j.room_name ?? j.roomName ?? roomName, identity };
  }
  connectionDetails(ch, identity, name) { return this._req(ch.roomName, identity, name); }
  /** Public directory via ListRooms (counts only). Returns [] / channels; throws if unavailable. */
  async listPublic(region) {
    if (!this._dir || this._dir.exp < this.now()) {
      const d = await this._req("bisim.directory", randomId("dir"), "directory"); // getting a token creates no room
      this._dir = { ...d, exp: this.now() + 10 * 60_000 };
    }
    const api = this._dir.serverUrl.replace(/^ws/, "http").replace(/\/$/, "") + "/twirp/livekit.RoomService/ListRooms";
    const r = await this.fetch(api, { method: "POST", headers: { "content-type": "application/json", authorization: "Bearer " + this._dir.token }, body: "{}" });
    if (r.status === 401 || r.status === 403) { this._dir = null; throw new Error("directory_" + r.status); }
    if (!r.ok) throw new Error("directory_" + r.status);
    const prefix = publicRoomPrefix(region);
    const rooms = ((await r.json()).rooms || []).filter((x) => x.name?.startsWith(prefix) && Number(x.num_participants ?? x.numParticipants ?? 0) > 0);
    return rooms.map((x) => ({ freq: x.name.slice(prefix.length), listeners: Number(x.num_participants ?? x.numParticipants), talking: null }))
      .filter((c) => isValidFreq(c.freq))
      .sort((a, b) => (b.listeners - a.listeners) || a.freq.localeCompare(b.freq));
  }
  get serverChecksPin() { return false; }
}
/** @deprecated v4 name — LiveKit renamed "Sandbox" to "Development token server". */
export const SandboxTokenSource = DevTokenSource;

// ---------- on-device lockout (sandbox mode only; own-server mode is enforced server-side) ----------
export class LocalLockout {
  constructor(store, { max = 5, windowMs = 600_000, lockMs = 900_000, now = () => Date.now() } = {}) {
    this.store = store; this.max = max; this.windowMs = windowMs; this.lockMs = lockMs; this.now = now;
  }
  _get(k) { try { return JSON.parse(this.store.getItem("bisim.lock." + k)) || { fails: [], until: 0 }; } catch { return { fails: [], until: 0 }; } }
  _set(k, v) { this.store.setItem("bisim.lock." + k, JSON.stringify(v)); }
  lockedFor(k) { const v = this._get(k); return Math.max(0, v.until - this.now()); }
  fail(k) {
    const v = this._get(k), t = this.now();
    v.fails = v.fails.filter((x) => t - x < this.windowMs); v.fails.push(t);
    if (v.fails.length >= this.max) { v.until = t + this.lockMs; v.fails = []; }
    this._set(k, v); return this.lockedFor(k);
  }
  success(k) { this._set(k, { fails: [], until: 0 }); }
}

// ---------- peer PIN handshake (sandbox mode) ----------
/**
 * Newcomer sends {t:"hello", vh}; members compare with their own vh and answer {t:"ack"|"nak", to}.
 * The correct vh is never sent to a newcomer, so a wrong-PIN joiner learns nothing from the reply.
 * Resolves "ok" (ack, or nobody else in the room), or "wrong_pin" (nak).
 */
export async function verifierHash(authTag) { return sha256b64(`${VERSION}|vh|${authTag}`); }
export class PeerPinCheck {
  constructor({ identity, vh, send, othersCount, timeoutMs = 2500 }) {
    Object.assign(this, { identity, vh, send, othersCount, timeoutMs });
    this._resolve = null; this.verified = false; this._acks = 0; this._naks = 0;
  }
  /**
   * Any ACK => "ok" (a lingering wrong-PIN peer or a troll cannot lock real members out by answering NAK).
   * Only NAKs from everyone who answered => "wrong_pin". Even a fake ACK gains nothing: without the key no audio decrypts.
   */
  start() {
    return new Promise((resolve) => {
      if (this.othersCount() === 0) { this.verified = true; return resolve("ok"); }
      this._resolve = resolve;
      this.send({ t: "hello", from: this.identity, vh: this.vh });
      this._timer = setTimeout(() => this._finish(true), this.timeoutMs);
    });
  }
  _finish(final) {
    if (!this._resolve) return;
    let r;
    if (this._acks > 0) r = "ok";
    else if (!final) { if (this._naks > 0 && this._naks >= this.othersCount()) r = "wrong_pin"; else return; }
    else r = this._naks > 0 ? "wrong_pin" : this.othersCount() === 0 ? "ok" : "timeout";
    clearTimeout(this._timer); const res = this._resolve; this._resolve = null;
    if (r === "ok") this.verified = true;
    res(r);
  }
  /** Feed every AUTH_TOPIC message here. Only verified members answer newcomers. */
  onMessage(msg, from = msg?.from) {
    if (!msg || from !== msg.from) return; // v4.1: payload sender must match the transport's sender identity
    if (msg.t === "hello" && msg.from !== this.identity) {
      if (this.verified) this.send({ t: msg.vh === this.vh ? "ack" : "nak", from: this.identity, to: msg.from });
    } else if ((msg.t === "ack" || msg.t === "nak") && msg.to === this.identity && this._resolve) {
      if (msg.t === "ack") this._acks++; else this._naks++;
      this._finish(false);
    }
  }
  stop() { clearTimeout(this._timer); this._resolve = null; }
}

// ---------- floor control: one talker at a time ----------
/**
 * v4.1 — transport-agnostic, clock-skew-free, spoof-resistant.
 *  - Ordering uses a random 32-bit nonce per claim (NOT wall-clock time): concurrent claims are, by construction,
 *    made by people who saw a free channel, so time order carries no meaning and skewed phone clocks can't bias it.
 *  - Granted talkers outrank pending claims; between two granted talkers (only possible when both claims crossed in
 *    flight) the smaller nonce wins, so every client reaches the same answer.
 *  - Every message is attributed to the REAL sender identity supplied by the transport (LiveKit participant), never
 *    to an id inside the payload: nobody can claim, hold or release on someone else's behalf.
 *  - All timing (heartbeat timeout, private talk cap) is measured on the receiver's own clock: "hold" carries the
 *    talker's elapsed ms ("el"), not an absolute timestamp.
 *  - A current talker answers any foreign claim immediately with a hold, so a late presser loses inside its grant window.
 * Messages (reliable data, topic FLOOR_TOPIC): claim{n} | hold{n,el} | release{} | sync{}.
 * opts: { identity, send(msg), onChange(state), setMic(bool), talkCapMs (null = no cap), now, setTimeout, clearTimeout, rand }
 */
export class FloorController {
  constructor(opts) {
    this.id = opts.identity;
    this.send = opts.send;
    this.onChange = opts.onChange || (() => {});
    this.setMic = opts.setMic || (async () => {});
    this.talkCapMs = opts.talkCapMs ?? null;
    this.now = opts.now || (() => Date.now());
    this.st = opts.setTimeout || setTimeout; this.ct = opts.clearTimeout || clearTimeout;
    this.grantMs = opts.grantMs ?? GRANT_MS;
    this.rand = opts.rand || (() => { const u = new Uint32Array(1); globalThis.crypto.getRandomValues(u); return u[0]; });
    this.claims = new Map(); // id -> { n, seen, startLocal }
    this.me = "idle";        // idle | pending | talking
    this._timers = new Set();
    this._sweep = setInterval(() => this._expire(), 500);
    if (this._sweep.unref) this._sweep.unref();
  }
  _later(fn, ms) { const t = this.st(() => { this._timers.delete(t); fn(); }, ms); this._timers.add(t); return t; }
  static better(aId, a, bId, b) { // is claim a ahead of claim b?
    const ra = a.startLocal != null ? 0 : 1, rb = b.startLocal != null ? 0 : 1;
    if (ra !== rb) return ra < rb;
    if (a.n !== b.n) return a.n < b.n;
    return aId < bId;
  }
  holder() {
    let bestId = null, best = null;
    for (const [id, c] of this.claims) if (!best || FloorController.better(id, c, bestId, best)) { bestId = id; best = c; }
    return best ? { id: bestId, ...best } : null;
  }
  state() {
    const h = this.holder();
    return { me: this.me, holder: h ? h.id : null, busy: !!h && h.id !== this.id, talkingSince: h ? h.startLocal ?? null : null };
  }
  _emit() { this.onChange(this.state()); }
  _holdMsg() { const c = this.claims.get(this.id); return { t: "hold", n: c.n, el: Math.max(0, this.now() - c.startLocal) }; }

  /** PTT pressed. Returns "granted" | "busy" | "lost" | "cancelled" | "pending". */
  async press() {
    if (this.me !== "idle") return this.me === "talking" ? "granted" : "pending";
    const h = this.holder();
    if (h && h.id !== this.id) { this._emit(); return "busy"; }
    const n = this.rand() >>> 0, t = this.now();
    this.claims.set(this.id, { n, seen: t });
    this.me = "pending"; this.lastReason = null; this.send({ t: "claim", n }); this._emit();
    await new Promise((r) => this._later(r, this.grantMs));
    if (this.me !== "pending") return this.lastReason === "user" ? "cancelled" : "lost";
    const w = this.holder();
    if (!w || w.id !== this.id) { this._drop("lost"); return "lost"; }
    this.me = "talking";
    this.claims.get(this.id).startLocal = this.now();
    await this.setMic(true);
    if (this.me !== "talking") { await this.setMic(false); return this.lastReason === "user" ? "cancelled" : "lost"; } // released while mic opened
    this.send(this._holdMsg());
    this._beat = setInterval(() => { if (this.me === "talking") this.send(this._holdMsg()); }, HOLD_BEAT_MS);
    if (this._beat.unref) this._beat.unref();
    if (this.talkCapMs) this._cap = this._later(() => { if (this.me === "talking") this.release("cap"); }, this.talkCapMs);
    this._emit();
    return "granted";
  }
  /** PTT released (or cap reached). */
  async release(reason = "user") {
    if (this.me === "idle") return;
    const wasTalking = this.me === "talking";
    this._drop(reason);
    if (wasTalking) await this.setMic(false);
  }
  _drop(reason = "lost") {
    clearInterval(this._beat); if (this._cap) this.ct(this._cap);
    this.claims.delete(this.id); this.me = "idle"; this.lastReason = reason;
    this.send({ t: "release" }); this._emit();
  }
  /** Feed every FLOOR_TOPIC message here, with the sender identity FROM THE TRANSPORT (not from the payload). */
  onMessage(msg, from) {
    if (!msg || typeof from !== "string" || from === this.id) return;
    const t = this.now();
    if (msg.t === "claim" || msg.t === "hold") {
      const n = Number(msg.n) >>> 0; if (!Number.isFinite(Number(msg.n))) return;
      const prev = this.claims.get(from);
      const c = { n, seen: t, startLocal: prev?.n === n ? prev.startLocal : undefined };
      if (msg.t === "hold" && c.startLocal == null) c.startLocal = t - Math.min(Math.max(0, Number(msg.el) || 0), 3_600_000);
      this.claims.set(from, c);
      if (this.me === "talking") {
        const w = this.holder();
        if (w && w.id !== this.id) this.release("preempted"); // two claims crossed in flight and the other one won
        else if (msg.t === "claim") this.send(this._holdMsg()); // tell a late presser at once that the channel is taken
      }
    } else if (msg.t === "release") {
      this.claims.delete(from);
    } else if (msg.t === "sync") {
      const c = this.claims.get(this.id);
      if (c && this.me === "talking") this.send(this._holdMsg());
      else if (c && this.me === "pending") this.send({ t: "claim", n: c.n });
    }
    this._emit();
  }
  /** Call when a participant leaves the room. */
  onLeave(id) { if (this.claims.delete(id)) this._emit(); }
  /** Call after (re)connecting: ask the current talker to announce itself. */
  sync() { this.send({ t: "sync" }); }
  _expire() {
    const t = this.now(); let changed = false;
    for (const [id, c] of this.claims) {
      if (id === this.id) continue;
      const stale = t - c.seen > HOLD_TIMEOUT_MS;
      const capped = this.talkCapMs && c.startLocal != null && t - c.startLocal > this.talkCapMs + 1500;
      if (stale || capped) { this.claims.delete(id); changed = true; }
    }
    if (changed) this._emit();
  }
  /** Should audio from this participant be played? Only the floor holder is heard. */
  audible(id) { const h = this.holder(); return !!h && h.id === id; }
  destroy() { clearInterval(this._sweep); clearInterval(this._beat); for (const t of this._timers) this.ct(t); this._timers.clear(); }
}

// ---------- signed control messages (private channels) ----------
/**
 * Private channels: every floor/auth message carries HMAC-SHA256(macKey, topic|sender|payload), with macKey derived from
 * code+PIN on the device. A non-member (e.g. someone who reached the room through the development token server) cannot
 * forge or replay floor messages: the MAC binds the sender's real identity. Public channels: plain JSON (no secret exists).
 * decode() is async; use an OrderedInbox so messages from one sender are processed in arrival order.
 */
export class MsgCodec {
  constructor(macKeyBytes = null) { this.keyP = macKeyBytes ? subtle.importKey("raw", macKeyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]) : null; }
  get signed() { return !!this.keyP; }
  async encode(topic, self, obj) {
    const body = JSON.stringify(obj);
    if (!this.keyP) return te.encode(body);
    const mac = new Uint8Array(await subtle.sign("HMAC", await this.keyP, te.encode(`${topic}|${self}|${body}`)));
    return te.encode(JSON.stringify({ b: body, m: b64(mac) }));
  }
  async decode(topic, from, u8) {
    let o; try { o = JSON.parse(new TextDecoder().decode(u8)); } catch { return null; }
    if (!this.keyP) return o && typeof o === "object" ? o : null;
    if (!o || typeof o.b !== "string" || typeof o.m !== "string") return null;
    let mac; try { mac = Uint8Array.from(atob(o.m), (c) => c.charCodeAt(0)); } catch { return null; }
    const ok = await subtle.verify("HMAC", await this.keyP, mac, te.encode(`${topic}|${from}|${o.b}`));
    if (!ok) return null;
    try { return JSON.parse(o.b); } catch { return null; }
  }
}
/** Serializes async decoding so control messages are handled strictly in arrival order. */
export class OrderedInbox {
  constructor() { this.q = Promise.resolve(); }
  push(fn) { this.q = this.q.then(fn).catch(() => {}); return this.q; }
}

export const encodeMsg = (o) => te.encode(JSON.stringify(o));
export const decodeMsg = (u8) => { try { return JSON.parse(new TextDecoder().decode(u8)); } catch { return null; } };
