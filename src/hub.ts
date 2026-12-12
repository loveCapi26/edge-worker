// Capi own server: the logic shared by the Cloudflare Worker (Durable Object) and the Node version.
//
// What it does (plan, step 6): passes live chat data between its owner and the owner's friends when
// they cannot connect directly; optionally keeps encrypted data for an offline recipient («waiting»
// mode) until it is picked up; is a private Nostr relay for ephemeral events; forwards Web Push.
// Calls (stage «Дзвінки через будь-яку мережу»): hands out TURN logins (Cloudflare Realtime TURN of
// the owner, a few per friend per day) and, when even TURN is blocked, passes a call's media between
// two sockets of one «pipe» room: binary frames sealed by the apps with the chat key.
// Everything it carries is sealed by the apps with chat keys: the server cannot read any of it.
//
// Access: every request carries a key. The owner's key is set by the first «claim»; each friend has
// a key of their own (the server keeps only its SHA-256), revocable one by one. A request without a
// valid key gets the same bare «404» as an empty address.
//
// Written with erasable TypeScript only, so Node runs it as is.

export interface Store {
  get<T>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<void>;
  list<T>(prefix: string): Promise<Map<string, T>>;
}

/**
 * owner: who claimed the server. friend: a key the owner (or a member) made for one person.
 * member: a friend of the owner who uses the server as their own («Використати сервер друга»): can
 * make and revoke keys for their own contacts, but not change the settings or see others' keys.
 */
export type Role = 'owner' | 'member' | 'friend' | 'unclaimed';

export interface SockMeta {
  kind: 'hub' | 'nostr';
  /** Tells sockets apart (the Worker wraps the same socket in a new object each time). */
  id?: string;
  /** Call pipes this socket joined (at most PIPE_ROOMS). */
  rooms?: string[];
  /** SHA-256 of the key the socket came with. */
  key: string;
  role: Role;
  boxes: string[];
  subs?: Record<string, NostrFilter[]>;
}

export interface Sock {
  meta: SockMeta;
  send(text: string): void;
  /** A binary frame (call pipes). */
  sendBytes?(bytes: Uint8Array): void;
  /** Keeps the changed meta (hibernating sockets lose memory). */
  save(meta: SockMeta): void;
}

export interface KeyRow {
  hash: string;
  label: string;
  added: number;
  lastSeen: number | null;
  revoked: number | null;
  /** A member key (see Role). */
  member?: boolean;
  /** Hash of the member who made this key; absent = the owner made it. */
  by?: string;
}

/** How many keys one member may make (their contacts). */
export const MEMBER_KEYS_MAX = 300;
/** After the first request the setup page (the way back to the app after a deploy) works this long, until claimed. */
export const SETUP_MS = 24 * 3_600_000;

export interface Config {
  /** nostore: pass on to whoever listens now, nothing kept; wait: keep for an offline recipient. */
  mode: 'nostore' | 'wait';
  keepDays: number;
  /** Largest item kept or passed. */
  maxBytes: number;
  /** Everything kept together. */
  totalBytes: number;
  /** Friends may pass a call's media through this server when nothing else connects. */
  pipe: boolean;
  /** TURN logins one friend may get per day. */
  turnPerDay: number;
  /** How long a TURN login lasts, seconds (Cloudflare allows up to 48 hours). */
  turnTtl: number;
}

/**
 * The server's version, told in hello with what it can do. The app compares it with what a feature
 * needs and says «Сервер потребує оновлення» instead of pretending it works. Raise it with every
 * change the app relies on, and add the capability.
 *   1 — first template (no version in hello)
 *   2 — messages wait for an offline friend (mode in hello, files up to 5 MB, order of what waits)
 *   3 — call rooms: pipe-left when a socket goes; version and caps in hello
 *   5 — updates itself: the owner's app hands over the signed code (update, update-token)
 *   6 — the update is hardened: a one-time number per update, the highest version kept, a limit
 *       on tries, strict fields, the release keys can be replaced with the backup key
 *   7 — the Cloudflare token never reaches the server: the owner's app keeps it and puts the new
 *       code in through /dav itself; update-check says whether a call is on; update-token is gone
 *       and a token stored by version 5 or 6 (cfUpdate) is wiped at start
 *   8 — a socket that lived through a code change (Cloudflare keeps hibernated sockets) gets the
 *       id it lacked under version 1; before, two such sockets looked like one and calls through
 *       the server went silent
 */
/** How a deployment installs new code (Cloudflare API, or a file next to the Node server). */
export interface Updater {
  target: ReleaseTarget;
  /** It installs code handed over the owner's channel (Node). On Cloudflare: false, the owner's app puts it in. */
  ready(): Promise<boolean>;
  /** sig and key: what the code was checked with (the Node launcher checks the file again before running it). */
  install(code: Uint8Array, version: number, proof: { sig: string; key: string }): Promise<void>;
}

export const SERVER_VERSION = 8;
export const SERVER_CAPS = ['wait', 'wait-files', 'mode-live', 'pipe', 'pipe-left', 'self-update'];

export const DEFAULT_CONFIG: Config = { mode: 'nostore', keepDays: 7, maxBytes: 64 * 1024, totalBytes: 50 * 1024 * 1024, pipe: true, turnPerDay: 20, turnTtl: 6 * 3600 };

/** Room of a call pipe: 16 random bytes in hex. */
const ROOM = /^[0-9a-f]{32}$/;
const PIPE_ROOMS = 4;
/** Largest frame passed through a pipe (a key frame of the call video fits). */
export const PIPE_MAX = 256 * 1024;
/** Bytes one key may push through pipes per minute (about 5 Mbit/s). */
export const PIPE_PER_MINUTE = 40_000_000;

export function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

interface Kept {
  id: string;
  box: string;
  data: string;
  at: number;
  bytes: number;
}

interface NostrFilter {
  kinds?: number[];
  '#t'?: string[];
}

const BOX = /^[0-9a-f]{32,64}$/;
const MAX_BOXES = 2000;

export async function sha256hex(text: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
  return Array.from(d, (b) => b.toString(16).padStart(2, '0')).join('');
}

function randomId(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * What a socket carries, as the current code needs it. A socket that lived through a code change
 * keeps what the old code saved (Cloudflare keeps hibernated sockets across a deploy): version 1
 * saved no id, and two such sockets then looked like one (pipe-peer, pipe-left and call frames
 * went nowhere). Null when nothing needs changing.
 */
export function upgradeMeta(meta: SockMeta | null | undefined): SockMeta | null {
  if (!meta || typeof meta !== 'object') return null;
  if (typeof meta.id === 'string' && meta.id && Array.isArray(meta.boxes)) return null;
  return { ...meta, id: typeof meta.id === 'string' && meta.id ? meta.id : randomId(), boxes: Array.isArray(meta.boxes) ? meta.boxes : [] };
}

export class Hub {
  store: Store;
  sockets: () => Iterable<Sock>;
  now: () => number;
  /** What this deployment can do besides the basics (told to the owner). */
  /** turn: TURN is set up; updater: how this deployment installs new code (core/update). */
  features: { turn: boolean; updater?: Updater; releaseKey?: string; releaseBackupKey?: string };
  /** Pipe traffic per key in the current minute (memory only: a restart forgets it). */
  private pipeUse = new Map<string, { minute: number; bytes: number }>();

  constructor(store: Store, sockets: () => Iterable<Sock>, now: () => number = () => Date.now(), features: { turn: boolean; updater?: Updater; releaseKey?: string; releaseBackupKey?: string } = { turn: false }) {
    this.store = store;
    this.sockets = sockets;
    this.now = now;
    this.features = features;
  }

  /** For the owner's hello: whether this server can update itself, and whether it is set up to. */
  private async updateInfo(): Promise<{ target: string; ready: boolean; key: string } | undefined> {
    const u = this.features.updater;
    return u ? { target: u.target, ready: await u.ready().catch(() => false), key: (await this.releaseKeys()).primary.slice(0, 16) } : undefined;
  }

  /** The release keys in force: built in, unless the backup key has replaced them since. */
  private async releaseKeys(): Promise<ReleaseKeys> {
    const k = await this.store.get<ReleaseKeys & { seq: number }>('releaseKeys');
    if (k && HEX32.test(k.primary) && HEX32.test(k.backup)) return k;
    return this.features.releaseKey ? { primary: this.features.releaseKey, backup: this.features.releaseBackupKey ?? RELEASE_BACKUP_KEY } : { primary: RELEASE_PUBLIC_KEY, backup: RELEASE_BACKUP_KEY };
  }

  private installing = false;

  /** One-time numbers for updates (a minute each): a captured update cannot be sent again. */
  private nonces = new Map<string, number>();

  /**
   * Tries of update ops: at most UPDATE_TRIES an hour, counted in storage (a restart does not reset
   * it), checked before anything in the message is looked at.
   */
  private async updateTry(): Promise<boolean> {
    const now = this.now();
    const tries = ((await this.store.get<number[]>('updateTries')) ?? []).filter((t) => typeof t === 'number' && now - t < 3_600_000);
    if (tries.length >= UPDATE_TRIES) return false;
    await this.store.put('updateTries', [...tries, now]);
    return true;
  }

  async config(): Promise<Config> {
    return { ...DEFAULT_CONFIG, ...((await this.store.get<Partial<Config>>('config')) ?? {}) };
  }

  /** Who this key is; null = not a valid key (answer 404). */
  async auth(key: string | null | undefined): Promise<{ hash: string; role: Role } | null> {
    if (!key || key.length < 16 || key.length > 200) return null;
    const hash = await sha256hex(key);
    const owner = await this.store.get<string>('owner');
    if (!owner) return { hash, role: 'unclaimed' };
    if (owner === hash) return { hash, role: 'owner' };
    const row = await this.store.get<KeyRow>('key:' + hash);
    if (!row || row.revoked) return null;
    if (row.by) {
      // A key made by a member stops working with the member's key.
      const by = await this.store.get<KeyRow>('key:' + row.by);
      if (!by || by.revoked) return null;
    }
    if (!row.lastSeen || this.now() - row.lastSeen > 600_000) await this.store.put('key:' + hash, { ...row, lastSeen: this.now() });
    return { hash, role: row.member ? 'member' : 'friend' };
  }

  /** A socket has just been accepted: nothing to do until it says what it listens to. */
  newMeta(kind: 'hub' | 'nostr', who: { hash: string; role: Role }): SockMeta {
    return { kind, id: randomId(), key: who.hash, role: who.role, boxes: [], ...(kind === 'nostr' ? { subs: {} } : {}) };
  }

  /** The key may have been revoked since the socket opened. */
  private async stillValid(sock: Sock): Promise<boolean> {
    if (sock.meta.role !== 'friend' && sock.meta.role !== 'member') return true;
    const row = await this.store.get<KeyRow>('key:' + sock.meta.key);
    if (!row || row.revoked) return false;
    if (!row.by) return true;
    const by = await this.store.get<KeyRow>('key:' + row.by);
    return !!by && !by.revoked;
  }

  /**
   * The page a fresh server shows at its address: the way back to the app after «Deploy». Only while
   * nobody claimed it, and only for a day after its first request (then the address shows nothing).
   */
  async setupOpen(): Promise<boolean> {
    if (await this.store.get('owner')) return false;
    let born = await this.store.get<number>('born');
    if (!born) {
      born = this.now();
      await this.store.put('born', born);
    }
    return this.now() - born < SETUP_MS;
  }

  async onMessage(sock: Sock, text: string): Promise<void> {
    if (sock.meta.kind === 'nostr') return this.onNostr(sock, text);
    let m: Record<string, unknown>;
    try {
      m = JSON.parse(text);
    } catch {
      return;
    }
    const reply = (o: unknown) => sock.send(JSON.stringify(o));
    const ref = m.ref;
    if (!(await this.stillValid(sock))) return reply({ op: 'error', ref, error: 'revoked' });

    if (sock.meta.role === 'unclaimed') {
      if (m.op !== 'claim') return reply({ op: 'error', ref, error: 'unclaimed' });
      if (await this.store.get('owner')) return reply({ op: 'error', ref, error: 'taken' });
      await this.store.put('owner', sock.meta.key);
      sock.meta = { ...sock.meta, role: 'owner' };
      sock.save(sock.meta);
      return reply({ op: 'claimed', ref });
    }

    switch (m.op) {
      case 'hello': {
        // Everyone learns whether messages wait here (and how long): the app shows it plainly.
        const cfg = await this.config();
        return reply({ op: 'hello', ref, version: SERVER_VERSION, caps: SERVER_CAPS, role: sock.meta.role, config: sock.meta.role === 'owner' ? cfg : undefined, turn: this.features.turn, update: sock.meta.role === 'owner' ? await this.updateInfo() : undefined, wait: cfg.mode === 'wait', keepDays: cfg.keepDays, maxBytes: cfg.maxBytes });
      }
      case 'pipe': {
        const room = typeof m.room === 'string' && ROOM.test(m.room) ? m.room : null;
        if (!room) return reply({ op: 'error', ref, error: 'bad room' });
        if (sock.meta.role !== 'owner' && !(await this.config()).pipe) return reply({ op: 'error', ref, error: 'pipe off' });
        const rooms = [...(sock.meta.rooms ?? []).filter((r) => r !== room), room].slice(-PIPE_ROOMS);
        sock.meta = { ...sock.meta, rooms };
        sock.save(sock.meta);
        let n = 0;
        for (const s of this.sockets()) {
          if (s.meta.id === sock.meta.id || !s.meta.rooms?.includes(room)) continue;
          n++;
          s.send(JSON.stringify({ op: 'pipe-peer', room }));
        }
        return reply({ op: 'piped', ref, room, n });
      }
      case 'unpipe': {
        const room = typeof m.room === 'string' ? m.room : '';
        if (!sock.meta.rooms?.includes(room)) return;
        const rooms = sock.meta.rooms.filter((r) => r !== room);
        sock.meta = { ...sock.meta, rooms };
        sock.save(sock.meta);
        // The other end learns the call is over even if the last frame was lost.
        for (const s of this.sockets()) if (s.meta.id !== sock.meta.id && s.meta.rooms?.includes(room)) s.send(JSON.stringify({ op: 'pipe-left', room }));
        return;
      }
      case 'listen': {
        const boxes = Array.isArray(m.boxes) ? m.boxes.filter((b): b is string => typeof b === 'string' && BOX.test(b)).slice(0, MAX_BOXES) : [];
        sock.meta = { ...sock.meta, boxes };
        sock.save(sock.meta);
        // Whatever waited for these boxes.
        await this.cleanup();
        for (const box of boxes) {
          // In the order they came: a message before the parts of its file.
        const kept = [...(await this.store.list<Kept>(`msg:${box}:`)).values()].sort((a, b) => a.at - b.at);
        for (const k of kept) reply({ op: 'msg', id: k.id, box: k.box, data: k.data });
        }
        return reply({ op: 'listening', ref, n: boxes.length });
      }
      case 'send':
        return reply({ op: 'sent', ref, status: await this.send(m.box, m.data, m.store === true) });
      case 'got': {
        const ids = Array.isArray(m.ids) ? m.ids.filter((x): x is string => typeof x === 'string').slice(0, 500) : [];
        for (const box of sock.meta.boxes) {
          for (const id of ids) {
            const k = `msg:${box}:${id}`;
            const kept = await this.store.get<Kept>(k);
            if (kept) {
              await this.store.delete(k);
              await this.addBytes(-kept.bytes);
            }
          }
        }
        return;
      }
    }

    const member = sock.meta.role === 'member';
    if (sock.meta.role !== 'owner' && !(member && (m.op === 'keys' || m.op === 'addKey' || m.op === 'revoke'))) return reply({ op: 'error', ref, error: 'owner only' });
    switch (m.op) {
      case 'keys': {
        // A member sees only the keys they made.
        const rows = [...(await this.store.list<KeyRow>('key:')).values()].filter((r) => !member || r.by === sock.meta.key);
        return reply({ op: 'keys', ref, keys: rows, bytes: member ? undefined : ((await this.store.get<number>('bytes')) ?? 0) });
      }
      case 'addKey': {
        if (typeof m.hash !== 'string' || !/^[0-9a-f]{64}$/.test(m.hash)) return reply({ op: 'error', ref, error: 'bad hash' });
        const label = typeof m.label === 'string' ? m.label.slice(0, 80) : '';
        const had = await this.store.get<KeyRow>('key:' + m.hash);
        if (member) {
          if (had && had.by !== sock.meta.key) return reply({ op: 'error', ref, error: 'taken' });
          const mine = [...(await this.store.list<KeyRow>('key:')).values()].filter((r) => r.by === sock.meta.key && !r.revoked).length;
          if (!had && mine >= MEMBER_KEYS_MAX) return reply({ op: 'error', ref, error: 'limit' });
        }
        const row: KeyRow = { hash: m.hash, label, added: this.now(), lastSeen: null, revoked: null };
        if (member) row.by = sock.meta.key;
        else if (m.member === true) row.member = true;
        await this.store.put('key:' + m.hash, row);
        return reply({ op: 'ok', ref });
      }
      case 'revoke': {
        const row = typeof m.hash === 'string' ? await this.store.get<KeyRow>('key:' + m.hash) : undefined;
        if (row && member && row.by !== sock.meta.key) return reply({ op: 'error', ref, error: 'not yours' });
        if (row) await this.store.put('key:' + row.hash, { ...row, revoked: this.now() });
        return reply({ op: 'ok', ref });
      }
      case 'update-check': {
        // Before the owner's app puts new code in (through /dav on Cloudflare): not while a call is on.
        const inCall = [...this.sockets()].some((s) => (s.meta.rooms?.length ?? 0) > 0);
        return reply({ op: 'update-check', ref, busy: inCall || this.installing });
      }
      case 'update-nonce': {
        // Step one of an update: a number that the update must carry back, once, within a minute.
        if (!this.features.updater) return reply({ op: 'error', ref, error: 'no updater' });
        const now = this.now();
        for (const [n, t] of this.nonces) if (now - t > NONCE_MS) this.nonces.delete(n);
        if (this.nonces.size >= 8) return reply({ op: 'error', ref, error: 'later' });
        const nonce = [...crypto.getRandomValues(new Uint8Array(16))].map((x) => x.toString(16).padStart(2, '0')).join('');
        this.nonces.set(nonce, now);
        return reply({ op: 'update-nonce', ref, nonce });
      }
      case 'update': {
        // New code from the owner's app (the owner-only check is above). In this order, and the code
        // stays bytes: it is never run or imported here, only handed to the installer once it checks.
        const u = this.features.updater;
        if (!u) return reply({ op: 'error', ref, error: 'no updater' });
        if (!(await this.updateTry())) return reply({ op: 'error', ref, error: 'later' });
        const p = parseUpdate(m, u.target);
        if (!p) return reply({ op: 'error', ref, error: 'bad' });
        const t = this.nonces.get(p.nonce);
        this.nonces.delete(p.nonce);
        if (t === undefined || this.now() - t > NONCE_MS) return reply({ op: 'error', ref, error: 'nonce' });
        const highest = Math.max(SERVER_VERSION, (await this.store.get<number>('highestVersion')) ?? 0);
        if (p.version <= highest) return reply({ op: 'error', ref, error: 'old' });
        const key = (await this.releaseKeys()).primary;
        if (!(await verifyRelease(u.target, p.version, p.code, p.sig, key))) return reply({ op: 'error', ref, error: 'signature' });
        if ([...this.sockets()].some((s) => (s.meta.rooms?.length ?? 0) > 0)) return reply({ op: 'error', ref, error: 'busy' });
        if (this.installing) return reply({ op: 'error', ref, error: 'busy' });
        if (!(await u.ready())) return reply({ op: 'error', ref, error: 'no token' });
        this.installing = true;
        try {
          await u.install(p.code, p.version, { sig: p.sig, key });
        } catch (e) {
          return reply({ op: 'error', ref, error: e instanceof CfFail ? e.why : 'install' });
        } finally {
          this.installing = false;
        }
        // Never back below this, even if the new code falls and the old one runs again.
        await this.store.put('highestVersion', p.version);
        // The new code takes over: this socket closes soon; the app reconnects and hears the version.
        return reply({ op: 'updated', ref, version: p.version });
      }
      case 'release-keys': {
        // The release keys replaced (the working key stolen or lost): only the backup key signs this.
        if (!(await this.updateTry())) return reply({ op: 'error', ref, error: 'later' });
        if (!onlyFields(m, ['op', 'ref', 'primary', 'backup', 'seq', 'sig']) || !HEX32.test(String(m.primary)) || !HEX32.test(String(m.backup)) || !Number.isSafeInteger(m.seq) || (m.seq as number) < 1 || typeof m.sig !== 'string' || !SIG64.test(m.sig)) return reply({ op: 'error', ref, error: 'bad' });
        const cur = await this.releaseKeys();
        const seq = (await this.store.get<{ seq: number }>('releaseKeys'))?.seq ?? 0;
        if ((m.seq as number) <= seq) return reply({ op: 'error', ref, error: 'old' });
        const next = { primary: m.primary as string, backup: m.backup as string, seq: m.seq as number };
        if (!(await verifyKeys(next, m.sig, cur.backup))) return reply({ op: 'error', ref, error: 'signature' });
        await this.store.put('releaseKeys', next);
        return reply({ op: 'ok', ref });
      }
      case 'config': {
        const cur = await this.config();
        const c = (m.config ?? {}) as Partial<Config>;
        const next: Config = {
          pipe: typeof c.pipe === 'boolean' ? c.pipe : cur.pipe,
          turnPerDay: typeof c.turnPerDay === 'number' ? Math.min(Math.max(0, Math.round(c.turnPerDay)), 1000) : cur.turnPerDay,
          turnTtl: typeof c.turnTtl === 'number' ? Math.min(Math.max(600, Math.round(c.turnTtl)), 48 * 3600) : cur.turnTtl,
          mode: c.mode === 'wait' ? 'wait' : c.mode === 'nostore' ? 'nostore' : cur.mode,
          keepDays: typeof c.keepDays === 'number' ? Math.min(Math.max(1, c.keepDays), 30) : cur.keepDays,
          maxBytes: typeof c.maxBytes === 'number' ? Math.min(Math.max(1024, c.maxBytes), 1024 * 1024) : cur.maxBytes,
          totalBytes: typeof c.totalBytes === 'number' ? Math.min(Math.max(1024 * 1024, c.totalBytes), 1024 * 1024 * 1024) : cur.totalBytes,
        };
        await this.store.put('config', next);
        // Switched off: nothing new is kept, but what waits is not lost (picked up or expires).
        for (const s of this.sockets()) if (s.meta.kind === 'hub') s.send(JSON.stringify({ op: 'mode', wait: next.mode === 'wait', keepDays: next.keepDays }));
        return reply({ op: 'config', ref, config: next });
      }
      case 'wipe':
        await this.wipe();
        return reply({ op: 'ok', ref });
    }
    return reply({ op: 'error', ref, error: 'unknown op' });
  }

  /** A socket closed (or a frozen phone dropped): the others in its call rooms learn it at once. */
  gone(sock: Sock): void {
    for (const room of sock.meta.rooms ?? []) {
      for (const s of this.sockets()) if (s.meta.id !== sock.meta.id && s.meta.rooms?.includes(room)) s.send(JSON.stringify({ op: 'pipe-left', room }));
    }
  }

  /**
   * A binary frame of a call pipe: 16 bytes of the room, then a box sealed by the apps. Passed to the
   * other sockets of the room as it is; nothing is kept, nothing answered.
   */
  onBinary(sock: Sock, bytes: Uint8Array): void {
    if (sock.meta.kind !== 'hub' || sock.meta.role === 'unclaimed' || bytes.length < 17 || bytes.length > PIPE_MAX + 16) return;
    const room = hex(bytes.subarray(0, 16));
    if (!sock.meta.rooms?.includes(room)) return;
    const minute = Math.floor(this.now() / 60_000);
    const use = this.pipeUse.get(sock.meta.key);
    if (!use || use.minute !== minute) this.pipeUse.set(sock.meta.key, { minute, bytes: bytes.length });
    else if ((use.bytes += bytes.length) > PIPE_PER_MINUTE) return;
    for (const s of this.sockets()) if (s.meta.id !== sock.meta.id && s.meta.rooms?.includes(room)) s.sendBytes?.(bytes);
  }

  /** May this key get a TURN login now? The owner always; a friend a few times a day. */
  async turnAllowed(who: { hash: string; role: Role }): Promise<boolean> {
    if (who.role === 'owner') return true;
    if (who.role !== 'friend' && who.role !== 'member') return false;
    const cfg = await this.config();
    const day = Math.floor(this.now() / 86_400_000);
    const k = `turn:${who.hash}:${day}`;
    const used = (await this.store.get<number>(k)) ?? 0;
    if (used >= cfg.turnPerDay) return false;
    await this.store.put(k, used + 1);
    return true;
  }

  /** Live to every socket listening on the box; else kept if the mode and the sender allow it. */
  async send(box: unknown, data: unknown, store: boolean): Promise<'live' | 'stored' | 'offline' | 'refused'> {
    if (typeof box !== 'string' || !BOX.test(box) || typeof data !== 'string') return 'refused';
    const cfg = await this.config();
    if (data.length > cfg.maxBytes) return 'refused';
    const id = randomId();
    let live = false;
    for (const s of this.sockets()) {
      if (s.meta.kind === 'hub' && s.meta.boxes.includes(box)) {
        s.send(JSON.stringify({ op: 'msg', id, box, data, live: true }));
        live = true;
      }
    }
    if (live) return 'live';
    if (!store || cfg.mode !== 'wait') return 'offline';
    const total = (await this.store.get<number>('bytes')) ?? 0;
    if (total + data.length > cfg.totalBytes) return 'refused';
    await this.store.put(`msg:${box}:${id}`, { id, box, data, at: this.now(), bytes: data.length } satisfies Kept);
    await this.addBytes(data.length);
    return 'stored';
  }

  private async addBytes(n: number): Promise<void> {
    const total = Math.max(0, ((await this.store.get<number>('bytes')) ?? 0) + n);
    await this.store.put('bytes', total);
  }

  /** Not picked up in time: deleted. */
  async cleanup(): Promise<void> {
    const cfg = await this.config();
    const today = Math.floor(this.now() / 86_400_000);
    for (const k of (await this.store.list('turn:')).keys()) if (Number(k.slice(k.lastIndexOf(':') + 1)) < today) await this.store.delete(k);
    const limit = this.now() - cfg.keepDays * 86_400_000;
    for (const [k, kept] of await this.store.list<Kept>('msg:')) {
      if (kept.at < limit) {
        await this.store.delete(k);
        await this.addBytes(-kept.bytes);
      }
    }
  }

  async wipe(): Promise<void> {
    for (const k of (await this.store.list('msg:')).keys()) await this.store.delete(k);
    await this.store.put('bytes', 0);
  }

  // ---- private Nostr relay: ephemeral events only, nothing kept ----------------------------------

  async onNostr(sock: Sock, text: string): Promise<void> {
    let m: unknown[];
    try {
      m = JSON.parse(text);
    } catch {
      return;
    }
    if (!Array.isArray(m)) return;
    const send = (o: unknown) => sock.send(JSON.stringify(o));
    if (!(await this.stillValid(sock)) || sock.meta.role === 'unclaimed') return send(['NOTICE', 'restricted']);
    if (m[0] === 'REQ' && typeof m[1] === 'string') {
      const filters = (m.slice(2) as NostrFilter[]).filter((f) => f && typeof f === 'object').slice(0, 10);
      const subs = { ...(sock.meta.subs ?? {}), [m[1]]: filters };
      if (Object.keys(subs).length > 20) return send(['CLOSED', m[1], 'too many subscriptions']);
      sock.meta = { ...sock.meta, subs };
      sock.save(sock.meta);
      return send(['EOSE', m[1]]);
    }
    if (m[0] === 'CLOSE' && typeof m[1] === 'string') {
      const subs = { ...(sock.meta.subs ?? {}) };
      delete subs[m[1]];
      sock.meta = { ...sock.meta, subs };
      sock.save(sock.meta);
      return;
    }
    if (m[0] === 'EVENT' && m[1] && typeof m[1] === 'object') {
      const ev = m[1] as { id?: string; kind?: number; tags?: string[][]; content?: string };
      if (typeof ev.id !== 'string' || typeof ev.kind !== 'number' || ev.kind < 20000 || ev.kind >= 30000 || (ev.content?.length ?? 0) > 64_000) {
        return send(['OK', ev.id ?? '', false, 'blocked: ephemeral events only']);
      }
      const tags = new Set((ev.tags ?? []).filter((t) => t[0] === 't').map((t) => t[1]));
      for (const s of this.sockets()) {
        if (s.meta.kind !== 'nostr') continue;
        for (const [sub, filters] of Object.entries(s.meta.subs ?? {})) {
          const match = filters.some((f) => (!f.kinds || f.kinds.includes(ev.kind!)) && (!f['#t'] || f['#t'].some((t) => tags.has(t))));
          if (match) s.send(JSON.stringify(['EVENT', sub, ev]));
        }
      }
      return send(['OK', ev.id, true, '']);
    }
  }
}

// ---- Web Push forwarding (same rules as server/push-relay) ------------------------------------------

const PUSH_HOSTS = [/^fcm\.googleapis\.com$/, /^updates\.push\.services\.mozilla\.com$/, /(^|\.)push\.apple\.com$/, /(^|\.)notify\.windows\.com$/];
const PUSH_HEADERS = ['ttl', 'urgency', 'topic', 'content-encoding', 'content-type', 'authorization'];

function unb64u(text: string): Uint8Array {
  const s = atob(text.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((text.length + 3) % 4));
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
}

/** Returns the push service's status, or null if the request is not a valid push. */
export async function forwardPush(text: string, send: typeof fetch = fetch): Promise<number | null> {
  let req: { endpoint?: string; headers?: Record<string, unknown>; body?: unknown };
  try {
    req = JSON.parse(text);
  } catch {
    return null;
  }
  let target: URL;
  try {
    target = new URL(String(req.endpoint));
  } catch {
    return null;
  }
  if (target.protocol !== 'https:' || !PUSH_HOSTS.some((h) => h.test(target.hostname))) return null;
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(req.headers ?? {})) if (PUSH_HEADERS.includes(k.toLowerCase()) && typeof v === 'string') headers[k] = v;
  if (!headers.TTL && !headers.ttl) headers.TTL = '86400';
  const body = typeof req.body === 'string' && req.body ? unb64u(req.body) : null;
  if (body && body.length > 4096) return 413;
  const res = await send(target.toString(), { method: 'POST', headers, body: body as unknown as BodyInit | null });
  return res.status;
}

export interface IceServer {
  urls: string[];
  username?: string;
  credential?: string;
}

/** TURN over TLS on 443 first: it passes networks that let only web traffic out. */
export function orderTurnUrls(urls: string[]): string[] {
  const rank = (u: string) => (/^turns:.*:443\b/.test(u) ? 0 : /^turn:.*\?transport=udp/.test(u) ? 1 : /^turns:/.test(u) ? 2 : /^turn:/.test(u) ? 3 : 4);
  return [...urls].sort((a, b) => rank(a) - rank(b));
}

/**
 * Short-lived Cloudflare Realtime TURN logins of the server's owner (their TURN key: id and secret
 * as Worker secrets). The API answers with STUN and TURN URLs, including turns:…:443.
 */
export async function cloudflareTurn(keyId: string, secret: string, ttl: number, send: typeof fetch = fetch): Promise<IceServer[] | null> {
  const res = await send(`https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(keyId)}/credentials/generate-ice-servers`, {
    method: 'POST',
    headers: { authorization: 'Bearer ' + secret, 'content-type': 'application/json' },
    body: JSON.stringify({ ttl }),
  }).catch(() => null);
  if (!res || !res.ok) return null;
  const body = (await res.json().catch(() => null)) as { iceServers?: unknown } | null;
  const list = Array.isArray(body?.iceServers) ? body.iceServers : body?.iceServers ? [body.iceServers] : [];
  const out: IceServer[] = [];
  for (const raw of list as { urls?: unknown; username?: unknown; credential?: unknown }[]) {
    const urls = (Array.isArray(raw.urls) ? raw.urls : [raw.urls]).filter((u): u is string => typeof u === 'string' && /^turns?:/.test(u));
    if (!urls.length || typeof raw.username !== 'string' || typeof raw.credential !== 'string') continue;
    out.push({ urls: orderTurnUrls(urls), username: raw.username, credential: raw.credential });
  }
  return out.length ? out : null;
}

/** TURN REST credentials (coturn «use-auth-secret»), valid for a day. */
export async function turnCredentials(secret: string, urls: string[], now = Date.now()): Promise<{ urls: string[]; username: string; credential: string }> {
  const username = `${Math.floor(now / 1000) + 86_400}:capi`;
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(username)));
  let s = '';
  for (const b of sig) s += String.fromCharCode(b);
  return { urls, username, credential: btoa(s) };
}

/** Keys arrive as «k.<key>» in Sec-WebSocket-Protocol (browsers cannot set headers on a WebSocket). */
export function keyFromProtocols(header: string | null | undefined): string | null {
  for (const p of (header ?? '').split(',')) {
    const t = p.trim();
    if (t.startsWith('k.')) return t.slice(2);
  }
  return null;
}

/** The link that brings a fresh server's address back into the app (the app then claims it). */
export function setupLink(appUrl: string, origin: string): string {
  return `${appUrl.split('#')[0]}#srv=${encodeURIComponent(origin)}&own=1`;
}

/** A tiny page with one button; no names that would tell what the server is for. */
export function setupPage(appUrl: string, origin: string): string {
  const link = setupLink(appUrl, origin).replace(/&/g, '&amp;').replace(/"/g, '&quot;');
  return `<!doctype html><html lang="uk"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Готово</title>
<body style="font:18px/1.5 system-ui,sans-serif;margin:0;display:grid;place-items:center;min-height:100vh;background:#f6f7f9;color:#1b1d21">
<main style="max-width:26em;padding:24px;text-align:center"><h1 style="font-size:1.4em">Сервер готовий</h1>
<p>Натисни кнопку: застосунок відкриється і підключить цей сервер як твій.</p>
<p><a href="${link}" style="display:inline-block;padding:14px 24px;border-radius:12px;background:#3a5bd9;color:#fff;text-decoration:none;font-weight:600">Повернутися в застосунок</a></p>
<p style="font-size:.95em">Застосунок на iPhone відкрито з екрана «Додому»? Кнопка відкриє Safari, а не його. Тоді скопіюй адресу й встав її в застосунку: Налаштування → «Сервер для зв’язку» → «Вставити адресу».</p>
<p><code id="a" style="display:block;padding:10px;border-radius:8px;background:#fff;border:1px solid #ccd;word-break:break-all;font-size:.85em">${origin.replace(/&/g, '&amp;').replace(/</g, '&lt;')}</code>
<button onclick="navigator.clipboard&&navigator.clipboard.writeText(document.getElementById('a').textContent).then(function(){this.textContent='Скопійовано'}.bind(this))" style="margin-top:8px;padding:10px 18px;border-radius:10px;border:1px solid #3a5bd9;background:#fff;color:#3a5bd9;font:inherit">Скопіювати адресу</button></p>
<p style="font-size:.85em;color:#666">Сторінка працює лише до першого підключення і не довше доби.</p></main></body></html>`;
}

// ---- WebDAV pass-through: for clouds that do not let a browser in (CORS) -----------------------------

export const DAV_METHODS = ['GET', 'HEAD', 'PUT', 'DELETE', 'PROPFIND', 'MKCOL', 'MOVE', 'COPY'];
/** What the app may send through, and what it may read back. */
export const DAV_CORS: Record<string, string> = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': [...DAV_METHODS, 'OPTIONS'].join(', '),
  'access-control-allow-headers': 'authorization, content-type, depth, destination, overwrite, if-match, if-none-match, x-dav-url, x-dav-auth',
  'access-control-expose-headers': 'etag, content-length, content-type, last-modified',
  'access-control-max-age': '86400',
};
/** A file through the server at most this big. */
export const DAV_MAX_BYTES = 50 * 1024 * 1024;

/** Only https addresses without a login inside; null otherwise. */
export function davTarget(raw: string | null): URL | null {
  if (!raw) return null;
  try {
    const u = new URL(raw);
    return u.protocol === 'https:' && !u.username && !u.password ? u : null;
  } catch {
    return null;
  }
}

/** The headers that go on to the cloud: WebDAV ones, and the cloud's own login from x-dav-auth. */
export function davHeaders(get: (name: string) => string | null): Record<string, string> {
  const out: Record<string, string> = {};
  for (const h of ['depth', 'content-type', 'destination', 'overwrite', 'if-match', 'if-none-match']) {
    const v = get(h);
    if (v) out[h] = v;
  }
  const auth = get('x-dav-auth');
  if (auth) out.authorization = auth;
  return out;
}

/** Only the owner and members (who use the server as their own) may pass files through. */
export const davAllowed = (who: { role: Role } | null) => !!who && (who.role === 'owner' || who.role === 'member');

// ---- self-update ------------------------------------------------------------------------------------
// Updating the server without anyone's help (plan: «Автономне оновлення серверів „як AirPods“").
// The app carries the server's code, signed with the release key; it hands it to its own server
// over the owner's channel; the server checks the signature and that the version only grows, then
// installs it: on Cloudflare through the API with the owner's token (kept only on the server), on
// Node by writing it next to itself. The site never learns that a server exists.

/**
 * The release keys (Ed25519, raw, hex). The working key signs every release; the backup key is kept
 * apart and offline and signs only one thing: replacing both keys (op release-keys), if the working
 * key is stolen or lost. The private halves never enter the repository, the site or CI.
 */
export const RELEASE_PUBLIC_KEY = '5fbc98aef8b12caab2749dca80fa0f9188ea45c7402b3197cc8278e1764f1d80';
export const RELEASE_BACKUP_KEY = 'c10b392c680cd6104b0310803964d4016f791e54abbded14aba1bd63d9fd903d';
export type ReleaseKeys = { primary: string; backup: string };

export type ReleaseTarget = 'worker' | 'node';
/** The biggest code an update may carry (the release is about 32 KB). */
export const UPDATE_MAX_BYTES = 1_000_000;
const UPDATE_TRIES = 6;
const NONCE_MS = 60_000;
const HEX32 = /^[0-9a-f]{64}$/;
const SIG64 = /^[A-Za-z0-9+/]{86}==$/;
const B64 = /^[A-Za-z0-9+/]*={0,2}$/;

const hexBytes = (h: string): BufferSource => Uint8Array.from(h.match(/../g)!.map((x) => parseInt(x, 16)));
export const b64bytes = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
export function bytesB64(b: Uint8Array): string {
  let s = '';
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
}
const codeHash = async (b: Uint8Array) => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', b as BufferSource)));

/** Exactly these fields and no others. */
export function onlyFields(m: Record<string, unknown>, allowed: string[]): boolean {
  return Object.keys(m).every((k) => allowed.includes(k)) && (m.ref === undefined || (typeof m.ref === 'string' && m.ref.length <= 64));
}

/** The update message, strictly: anything else in it, or anything of the wrong form, is refused. */
export function parseUpdate(m: Record<string, unknown>, target: ReleaseTarget): { version: number; code: Uint8Array; sig: string; nonce: string } | null {
  if (!onlyFields(m, ['op', 'ref', 'target', 'version', 'code', 'sig', 'nonce'])) return null;
  if (m.target !== target || !Number.isSafeInteger(m.version) || (m.version as number) < 1 || (m.version as number) > 1_000_000) return null;
  if (typeof m.nonce !== 'string' || !/^[0-9a-f]{32}$/.test(m.nonce) || typeof m.sig !== 'string' || !SIG64.test(m.sig)) return null;
  // Size before decoding: the base64 text of 1 MB is 4/3 of it.
  if (typeof m.code !== 'string' || m.code.length === 0 || m.code.length > Math.ceil(UPDATE_MAX_BYTES / 3) * 4 || m.code.length % 4 !== 0 || !B64.test(m.code)) return null;
  const code = b64bytes(m.code);
  if (code.length > UPDATE_MAX_BYTES) return null;
  return { version: m.version as number, code, sig: m.sig, nonce: m.nonce };
}

/**
 * What the signature covers: what it is (a Capi server release), the kind of server, the version
 * and the SHA-256 of the code. A signature does not move to another kind, version or code.
 */
export async function releaseMessage(target: ReleaseTarget, version: number, code: Uint8Array): Promise<Uint8Array> {
  return new TextEncoder().encode(`capi-server-release-v2\n${target}\n${version}\n${await codeHash(code)}\n`);
}
/** Version 5 servers check this older form (the code's bytes follow the header). */
export function releaseMessageV1(target: ReleaseTarget, version: number, code: Uint8Array): Uint8Array {
  const head = new TextEncoder().encode(`capi-server-release\n${target}\n${version}\n`);
  const out = new Uint8Array(head.length + code.length);
  out.set(head);
  out.set(code, head.length);
  return out;
}
export const keysMessage = (k: ReleaseKeys & { seq: number }) => new TextEncoder().encode(`capi-release-keys\n${k.primary}\n${k.backup}\n${k.seq}\n`);

async function edVerify(publicKeyHex: string, sigB64: string, msg: Uint8Array): Promise<boolean> {
  try {
    if (!HEX32.test(publicKeyHex) || !SIG64.test(sigB64)) return false;
    const key = await crypto.subtle.importKey('raw', hexBytes(publicKeyHex), { name: 'Ed25519' }, false, ['verify']);
    return await crypto.subtle.verify({ name: 'Ed25519' }, key, b64bytes(sigB64) as BufferSource, msg as BufferSource);
  } catch {
    return false;
  }
}
export async function verifyRelease(target: ReleaseTarget, version: number, code: Uint8Array, sigB64: string, publicKeyHex = RELEASE_PUBLIC_KEY): Promise<boolean> {
  return edVerify(publicKeyHex, sigB64, await releaseMessage(target, version, code));
}
export const verifyKeys = (k: ReleaseKeys & { seq: number }, sigB64: string, backupHex: string) => edVerify(backupHex, sigB64, keysMessage(k));

/** A Cloudflare API token: letters, digits, - and _ only (nothing that could end a header). */
export const cfTokenOk = (t: unknown): t is string => typeof t === 'string' && /^[A-Za-z0-9_-]{30,200}$/.test(t);
export const cfAccountOk = (a: unknown): a is string => typeof a === 'string' && /^[0-9a-f]{32}$/.test(a);
/** A worker's name as Cloudflare allows it. */
export const scriptNameOk = (n: unknown): n is string => typeof n === 'string' && /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(n);

// ---- Cloudflare API ------------------------------------------------------------------------------

export const CF_API = 'https://api.cloudflare.com/client/v4';
/** As in wrangler.toml: the same date keeps the same behaviour. */
export const COMPATIBILITY_DATE = '2026-11-01';

/** A request to the API: straight from the server, or (the first update of an old server) through its /dav. */
export type CfSend = (url: string, init: { method: string; headers: Record<string, string>; body?: ArrayBuffer }) => Promise<{ status: number; json(): Promise<unknown> }>;

export type CfError = 'token' | 'account' | 'script' | 'upload' | 'network';
export class CfFail extends Error {
  readonly why: CfError;
  // No parameter properties: Node runs this file by stripping types only.
  constructor(why: CfError, detail = '') {
    super(why + (detail ? ': ' + detail : ''));
    this.why = why;
  }
}

type CfAnswer<T> = { success?: boolean; result?: T; errors?: { message?: string }[] };

async function call<T>(send: CfSend, token: string, method: string, path: string, why: CfError, body?: { bytes: ArrayBuffer; type: string }): Promise<T> {
  let r: { status: number; json(): Promise<unknown> };
  try {
    r = await send(CF_API + path, { method, headers: { authorization: 'Bearer ' + token, ...(body ? { 'content-type': body.type } : {}) }, body: body?.bytes });
  } catch (e) {
    throw new CfFail('network', String(e));
  }
  const a = (await r.json().catch(() => ({}))) as CfAnswer<T>;
  // Only a plain success counts: an answer of any other shape is a failure, never «done».
  if (r.status >= 300 || a?.success !== true) throw new CfFail(why, `${r.status}`);
  return a.result as T;
}

/** The token works, and which account it is for (asked only if the token sees several). */
export async function cfCheck(send: CfSend, token: string, script: string, account?: string): Promise<{ account: string }> {
  // The form of everything first: nothing goes out before it checks.
  if (!cfTokenOk(token)) throw new CfFail('token', 'form');
  if (!scriptNameOk(script)) throw new CfFail('script', 'form');
  if (account !== undefined && !cfAccountOk(account)) throw new CfFail('account', 'form');
  const t = await call<{ status?: string }>(send, token, 'GET', '/user/tokens/verify', 'token');
  if (t?.status !== 'active') throw new CfFail('token', 'status');
  let acc = account;
  if (!acc) {
    const list = await call<unknown>(send, token, 'GET', '/accounts', 'account').catch(() => []);
    // Cloudflare's answer is read strictly too: an id of any other form is not used in a path.
    if (!Array.isArray(list) || list.length !== 1 || !cfAccountOk((list[0] as { id?: unknown })?.id)) throw new CfFail('account', Array.isArray(list) ? String(list.length) : 'form');
    acc = (list[0] as { id: string }).id;
  }
  // The worker is there and the token may touch it.
  await call(send, token, 'GET', `/accounts/${acc}/workers/scripts/${script}/settings`, 'script');
  return { account: acc };
}

/**
 * Puts the new code in place of the worker's: the same name (the address), the same Durable Object
 * class and binding (the data stays: no migration is sent), secrets kept (TURN keys). Either it all
 * lands or nothing changes: a failed upload leaves the running version as it was.
 */
export async function cfUpload(send: CfSend, o: { token: string; account: string; script: string; code: Uint8Array; appUrl?: string }): Promise<void> {
  // Nothing from outside goes into the path or a header unchecked; the metadata is fixed here.
  if (!cfTokenOk(o.token) || !cfAccountOk(o.account) || !scriptNameOk(o.script)) throw new CfFail('upload', 'form');
  const appUrl = o.appUrl && /^https:\/\/[\w.-]+(?::\d+)?\/[\w./-]*$/.test(o.appUrl) ? o.appUrl : undefined;
  const metadata = {
    main_module: 'worker.js',
    compatibility_date: COMPATIBILITY_DATE,
    bindings: [{ type: 'durable_object_namespace', name: 'HUB', class_name: 'CapiHub' }, ...(appUrl ? [{ type: 'plain_text', name: 'APP_URL', text: appUrl }] : [])],
    keep_bindings: ['secret_text'],
    observability: { enabled: false },
  };
  const form = new FormData();
  form.append('metadata', new Blob([JSON.stringify(metadata)], { type: 'application/json' }));
  form.append('worker.js', new Blob([o.code as BlobPart], { type: 'application/javascript+module' }), 'worker.js');
  const req = new Response(form);
  const type = req.headers.get('content-type') ?? 'multipart/form-data';
  await call(send, o.token, 'PUT', `/accounts/${o.account}/workers/scripts/${o.script}`, 'upload', { bytes: await req.arrayBuffer(), type });
}

/** The worker's name from its address on workers.dev (it is the script's name). */
export function scriptFromHost(host: string): string {
  const name = host.endsWith('.workers.dev') ? host.split('.')[0] : '';
  return scriptNameOk(name) ? name : '';
}
