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
  /**
   * What the socket listens to, when it is carried here and not in storage: sockets of versions 1-8,
   * and a change made while the key is over its quota of writes (KEY_LISTEN_WRITES_PER_MINUTE), if
   * it fits in the record (2 KB). When present, newer than the sock:<id> row.
   */
  boxes?: string[];
  subs?: Record<string, NostrFilter[]>;
}

/** What a socket listens to: kept in storage under sock:<id> (a socket's own record holds 2 KB at most on Cloudflare). */
interface Listening {
  boxes: string[];
  subs: Record<string, NostrFilter[]>;
}

export interface Sock {
  meta: SockMeta;
  send(text: string): void;
  /** A binary frame (call pipes). */
  sendBytes?(bytes: Uint8Array): void;
  /** Keeps the changed meta (hibernating sockets lose memory). */
  save(meta: SockMeta): void;
  /** Closes the socket (a revoked key). */
  close?(code: number, reason: string): void;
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
  /**
   * wait (the default from version 10, the user's decision): a message waits, sealed, for an offline
   * recipient until «got», at most keepDays; nostore: only what went to someone online is kept (until
   * «got», at most 7 days).
   */
  mode: 'nostore' | 'wait';
  /** Version of these settings: 2 = mode moved to «wait» once (version 10). */
  v?: number;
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
 *   9 — a message waits until the one it is for says «got» (a phone frozen asleep keeps its socket
 *       open and loses what came there); op ping is answered without waking the server; what a
 *       socket listens to is kept in storage, not with the socket (2 KB at most there); /dav sends
 *       nothing to an IP address or to itself, only the owner reaches Cloudflare's API, and only
 *       signed code goes there; a friend alone in a call room no longer holds updates back
 *  10 — a revoked key's open sockets close at once; a fresh server's page gives a one-time code
 *       once, and only that code claims the server; a CORS preflight is answered only for the
 *       app's own address, a trial deploy of its Pages project and a developer's localhost (others
 *       get the bare 404 of an empty address); messages wait for an offline recipient by default
 *       (saved settings move once), up to 7 days; a key other than the owner's has a quota (bytes,
 *       copies a day, sends and listens a minute, changes of what it listens to, relay REQ and
 *       CLOSE included, a minute and a day); copies for an asleep phone have room of their own
 */
/** How a deployment installs new code (Cloudflare API, or a file next to the Node server). */
export interface Updater {
  target: ReleaseTarget;
  /** It installs code handed over the owner's channel (Node). On Cloudflare: false, the owner's app puts it in. */
  ready(): Promise<boolean>;
  /** sig and key: what the code was checked with (the Node launcher checks the file again before running it). */
  install(code: Uint8Array, version: number, proof: { sig: string; key: string }): Promise<void>;
}

export const SERVER_VERSION = 10;
export const SERVER_CAPS = ['wait', 'wait-files', 'mode-live', 'pipe', 'pipe-left', 'self-update'];

export const DEFAULT_CONFIG: Config = { mode: 'wait', v: 2, keepDays: 7, maxBytes: 64 * 1024, totalBytes: 50 * 1024 * 1024, pipe: true, turnPerDay: 20, turnTtl: 6 * 3600 };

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
  /** Kept only until the one it is for says «got» (the server does not keep messages otherwise). */
  fly?: boolean;
  /** The sender's key (hash), when not the owner: its quota (see KEY_BYTES). */
  by?: string;
}

/**
 * What one key other than the owner's may use (the council's v10 review, В2): every contact of the
 * owner has a key, and copies live up to 7 days. Bytes kept at once, copies kept a day (each is a few
 * writes: Cloudflare's free plan allows 100 000 a day), sends and listens a minute.
 */
export const KEY_BYTES = 10 * 1024 * 1024;
export const KEY_KEPT_PER_DAY = 3_000;
export const KEY_SENDS_PER_MINUTE = 300;
export const KEY_LISTENS_PER_MINUTE = 12;
/**
 * Changes of what a key's sockets listen to (a «listen» to other boxes, a relay REQ or CLOSE with
 * other filters) written to storage as rows, a minute (the council's v10 review: relay requests went
 * round the quotas): at most 17 280 rows a day from one key. Over it the change still takes effect
 * and is never refused (a relay client changes its tags every minute and must not go deaf): it is
 * written with the first write the quota allows, and carried in the socket's own record meanwhile
 * if it fits. Memory only: a server asleep forgets the count.
 */
export const KEY_LISTEN_WRITES_PER_MINUTE = 12;
/** What a socket's own record may carry, in bytes (Cloudflare: 16 384 for serializeAttachment), with room to spare. */
const SOCK_RECORD_MAX = 12_000;
/** Copies of what went to someone online (a phone that fell asleep) have room of their own, apart from what waits for someone offline. */
export const FLY_RESERVE = 50 * 1024 * 1024;

interface KeyUse {
  bytes: number;
  day: number;
  kept: number;
}

/** The longest any message stays on a server (the user's decision: up to 7 days, mine or a friend's). */
export const KEEP_DAYS_MAX = 7;
/**
 * A message delivered live on a server that does not keep messages: kept this long for a «got» (a
 * phone asleep, even for days, still gets what its frozen socket was handed).
 */
const FLY_MS = KEEP_DAYS_MAX * 86_400_000;
/** The most storage reads one «got» may cause. */
const GOT_READS = 64;
/** A call room counts as a call (holds an update back) while frames went through it this recently. */
const ROOM_BUSY_MS = 30_000;

interface NostrFilter {
  kinds?: number[];
  '#t'?: string[];
}

/** A filter this relay serves: a non-empty list of labels (strings); kinds, if given, a list of numbers. */
function validFilter(f: unknown): f is NostrFilter {
  if (!f || typeof f !== 'object') return false;
  const t = (f as NostrFilter)['#t'];
  const k = (f as NostrFilter).kinds;
  if (!Array.isArray(t) || t.length === 0 || !t.every((x) => typeof x === 'string')) return false;
  return k === undefined || (Array.isArray(k) && k.every((x) => typeof x === 'number'));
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
  if (typeof meta.id === 'string' && meta.id) return null;
  return { ...meta, id: randomId() };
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
  /** Sends and listens per key in the current minute (memory only). */
  private rate = new Map<string, { minute: number; sends: number; listens: number; writes: number }>();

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
  /** For /dav: whether this request to Cloudflare's API may go (see cfDavOk). */
  async davOk(target: URL, method: string, body: ArrayBuffer | undefined, type: string | null, release: string | null): Promise<boolean> {
    return cfDavOk(target, method, body, type, release, await this.releaseKeys());
  }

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
    const stored = await this.store.get<Partial<Config>>('config');
    let c: Config = { ...DEFAULT_CONFIG, ...(stored ?? {}) };
    // Settings saved before version 10: messages now wait for an offline recipient (the user's
    // decision), once; the owner can switch it off again.
    if (stored && !stored.v) {
      c = { ...c, mode: 'wait', v: 2 };
      await this.store.put('config', c);
      // Copies for an asleep phone now have their own room: the totals counted again, once.
      let bytes = 0;
      let fly = 0;
      for (const k of (await this.store.list<Kept>('msg:')).values()) k.fly ? (fly += k.bytes) : (bytes += k.bytes);
      await this.store.put('bytes', bytes);
      await this.store.put('flyBytes', fly);
    }
    // A server set to 14 or 30 days before version 10 keeps at most 7 now.
    return { ...c, keepDays: Math.min(c.keepDays, KEEP_DAYS_MAX) };
  }

  /** Another send or listen by this key this minute; false: too many. The owner is not counted. */
  private within(meta: SockMeta, what: 'sends' | 'listens' | 'writes'): boolean {
    if (meta.role === 'owner') return true;
    const minute = Math.floor(this.now() / 60_000);
    let r = this.rate.get(meta.key);
    if (!r) this.rate.set(meta.key, (r = { minute, sends: 0, listens: 0, writes: 0 }));
    if (r.minute !== minute) Object.assign(r, { minute, sends: 0, listens: 0, writes: 0 });
    if (what === 'writes') {
      if (r.writes >= KEY_LISTEN_WRITES_PER_MINUTE) return false;
      r.writes++;
      return true;
    }
    r[what]++;
    return r[what] <= (what === 'sends' ? KEY_SENDS_PER_MINUTE : KEY_LISTENS_PER_MINUTE);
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
    return { kind, id: randomId(), key: who.hash, role: who.role };
  }

  private listening = new Map<string, Listening>();
  /** When frames last went through each call room. */
  private roomAt = new Map<string, number>();

  private async listensOf(s: Sock): Promise<Listening> {
    const id = s.meta.id ?? '';
    let l = this.listening.get(id);
    if (!l) {
      const carried = s.meta.boxes || s.meta.subs ? { boxes: s.meta.boxes ?? [], subs: s.meta.subs ?? {} } : undefined;
      l = carried ?? (id ? await this.store.get<Listening>('sock:' + id) : undefined) ?? { boxes: [], subs: {} };
      if (id) this.listening.set(id, l);
    }
    return l;
  }

  /** Sockets whose latest change is not in storage yet (the key was over its quota of writes). */
  private unwritten = new Set<string>();

  /**
   * What the socket listens to changes. It takes effect at once and is never refused: a socket that
   * listens to nothing would miss what comes (a relay client ignores CLOSED). Storage is written
   * within the key's quota of writes (Cloudflare's free plan allows 100 000 written rows a day);
   * over it, the change waits for the first write the quota allows (flushListens), and meanwhile it
   * is carried in the socket's own record if it fits there (2 KB), for a server that sleeps. At
   * worst, after a sleep, a socket listens to what it listened to a minute ago, until its next change.
   */
  private async setListens(s: Sock, l: Listening): Promise<void> {
    if (!s.meta.id) s.meta = { ...s.meta, id: randomId() };
    const id = s.meta.id!;
    const had = this.listening.get(id);
    // A relay client sends the same REQ again and again: nothing to write.
    if (had && JSON.stringify(had) === JSON.stringify(l)) return;
    this.listening.set(id, l);
    if (!this.within(s.meta, 'writes')) {
      this.unwritten.add(id);
      const meta = { ...s.meta, boxes: l.boxes, subs: l.subs };
      if (new TextEncoder().encode(JSON.stringify(meta)).length <= SOCK_RECORD_MAX) {
        s.meta = meta;
        s.save(meta);
      }
      return;
    }
    await this.writeListens(s, l);
  }

  private async writeListens(s: Sock, l: Listening): Promise<void> {
    this.unwritten.delete(s.meta.id!);
    await this.store.put('sock:' + s.meta.id, l);
    // Carried in the socket's own record (an old socket, or a change over the quota): small again.
    if (s.meta.boxes || s.meta.subs) {
      const { boxes: _b, subs: _s, ...rest } = s.meta;
      s.meta = rest;
    }
    s.save(s.meta);
  }

  /** A change that waited for the quota is written with the first write the quota allows. */
  private async flushListens(s: Sock): Promise<void> {
    const id = s.meta.id;
    if (!id || !this.unwritten.has(id)) return;
    const l = this.listening.get(id);
    if (!l) return void this.unwritten.delete(id);
    if (this.within(s.meta, 'writes')) await this.writeListens(s, l);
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

  /**
   * The one-time code that claims a fresh server (the council's audit, stage 0): made when the setup
   * page is first shown and put only into that page's link back to the app. The page shows it once;
   * whoever opens it later gets no code. Null: shown already, or claimed.
   */
  async claimCode(): Promise<string | null> {
    if ((await this.store.get('owner')) || (await this.store.get('claimShown'))) return null;
    const code = randomId() + randomId();
    await this.store.put('claimShown', this.now());
    await this.store.put('claimHash', await sha256hex(code));
    return code;
  }

  async onMessage(sock: Sock, text: string): Promise<void> {
    if (sock.meta.kind === 'nostr') return this.onNostr(sock, text);
    await this.flushListens(sock);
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
      // Once the setup page gave out its code, only that code claims the server. A server whose page
      // was never shown (set up by hand) is claimed by the first app, as before.
      const want = await this.store.get<string>('claimHash');
      if (want && (typeof m.code !== 'string' || (await sha256hex(m.code)) !== want)) return reply({ op: 'error', ref, error: 'code' });
      await this.store.put('owner', sock.meta.key);
      await this.store.delete('claimHash');
      sock.meta = { ...sock.meta, role: 'owner' };
      sock.save(sock.meta);
      return reply({ op: 'claimed', ref });
    }

    switch (m.op) {
      // The app's heartbeat (Cloudflare answers the bare {"op":"ping"} itself, without waking the server).
      case 'ping':
        return reply({ op: 'pong', ref });
      case 'hello': {
        // Everyone learns whether messages wait here (and how long): the app shows it plainly.
        const cfg = await this.config();
        return reply({ op: 'hello', ref, now: this.now(), version: SERVER_VERSION, caps: SERVER_CAPS, role: sock.meta.role, config: sock.meta.role === 'owner' ? cfg : undefined, turn: this.features.turn, update: sock.meta.role === 'owner' ? await this.updateInfo() : undefined, wait: cfg.mode === 'wait', keepDays: cfg.keepDays, maxBytes: cfg.maxBytes });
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
        if (!this.within(sock.meta, 'listens')) return reply({ op: 'error', ref, error: 'busy' });
        const boxes = Array.isArray(m.boxes) ? m.boxes.filter((b): b is string => typeof b === 'string' && BOX.test(b)).slice(0, MAX_BOXES) : [];
        await this.setListens(sock, { ...(await this.listensOf(sock)), boxes });
        // Whatever waited for these boxes, before anything old is cleared away: what is handed out
        // here is gone only after «got».
        for (const box of boxes) {
          // In the order they came: a message before the parts of its file.
          const kept = [...(await this.store.list<Kept>(`msg:${box}:`)).values()].sort((a, b) => a.at - b.at);
          for (const k of kept) reply({ op: 'msg', id: k.id, box: k.box, data: k.data });
        }
        reply({ op: 'listening', ref, n: boxes.length });
        await this.cleanup(boxes);
        return;
      }
      case 'send':
        if (!this.within(sock.meta, 'sends')) return reply({ op: 'sent', ref, status: 'refused' });
        return reply({ op: 'sent', ref, status: await this.send(m.box, m.data, m.store === true, sock.meta.role === 'owner' ? undefined : sock.meta.key) });
      case 'got': {
        // One «got» costs at most GOT_READS reads of storage: with its box (apps of version 10+) only
        // that box is looked at; without it (older apps) the ids are few and the scan stops at the cap.
        const listening = (await this.listensOf(sock)).boxes;
        const boxes = typeof m.box === 'string' ? (listening.includes(m.box) ? [m.box] : []) : listening;
        const ids = Array.isArray(m.ids) ? m.ids.filter((x): x is string => typeof x === 'string' && x.length <= 40).slice(0, typeof m.box === 'string' ? GOT_READS : 8) : [];
        let reads = 0;
        for (const box of boxes) {
          for (const id of ids) {
            if (++reads > GOT_READS) return;
            const k = `msg:${box}:${id}`;
            const kept = await this.store.get<Kept>(k);
            if (kept) await this.drop(k, kept);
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
        if (row) {
          await this.store.put('key:' + row.hash, { ...row, revoked: this.now() });
          // A revoked key's open sockets go at once (and those of keys it made), not when they next
          // send something: a socket that only listens kept getting messages before.
          const made = new Set([...(await this.store.list<KeyRow>('key:')).values()].filter((r) => r.by === row.hash).map((r) => r.hash));
          for (const s of [...this.sockets()]) {
            if (s.meta.key !== row.hash && !made.has(s.meta.key)) continue;
            s.send(JSON.stringify({ op: 'error', error: 'revoked' }));
            this.gone(s);
            s.close?.(4003, 'revoked');
          }
        }
        return reply({ op: 'ok', ref });
      }
      case 'update-check': {
        // Before the owner's app puts new code in (through /dav on Cloudflare): not while a call is on.
        // A call: two or more in a room, and frames going through it. One person alone in a room
        // (a friend who joined and stayed) does not hold the update back.
        const now = this.now();
        const socks = [...this.sockets()];
        const inCall = [...this.roomAt].some(([room, at]) => now - at < ROOM_BUSY_MS && socks.filter((s) => s.meta.rooms?.includes(room)).length >= 2);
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
          v: 2,
          pipe: typeof c.pipe === 'boolean' ? c.pipe : cur.pipe,
          turnPerDay: typeof c.turnPerDay === 'number' ? Math.min(Math.max(0, Math.round(c.turnPerDay)), 1000) : cur.turnPerDay,
          turnTtl: typeof c.turnTtl === 'number' ? Math.min(Math.max(600, Math.round(c.turnTtl)), 48 * 3600) : cur.turnTtl,
          mode: c.mode === 'wait' ? 'wait' : c.mode === 'nostore' ? 'nostore' : cur.mode,
          keepDays: typeof c.keepDays === 'number' ? Math.min(Math.max(1, c.keepDays), KEEP_DAYS_MAX) : Math.min(cur.keepDays, KEEP_DAYS_MAX),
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
    const id = sock.meta.id;
    if (id) {
      this.listening.delete(id);
      void this.store.delete('sock:' + id).catch(() => {});
    }
    // why 'gone': the socket dropped, not a hang-up; the app waits a few seconds for it to come back.
    for (const room of sock.meta.rooms ?? []) {
      for (const s of this.sockets()) if (s.meta.id !== sock.meta.id && s.meta.rooms?.includes(room)) s.send(JSON.stringify({ op: 'pipe-left', room, why: 'gone' }));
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
    this.roomAt.set(room, this.now());
    if (this.roomAt.size > 200) for (const [r, at] of this.roomAt) if (this.now() - at > ROOM_BUSY_MS) this.roomAt.delete(r);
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

  /**
   * Live to every socket listening on the box. A message (store) is also kept until the one it is for
   * says «got»: a phone frozen asleep keeps its socket open, and what came there is lost when it wakes
   * on a new socket. Where messages wait (mode wait), it is kept for keepDays; otherwise only for a
   * while after it went out live, and never for someone who is not there.
   */
  async send(box: unknown, data: unknown, store: boolean, by?: string): Promise<'live' | 'stored' | 'offline' | 'refused'> {
    if (typeof box !== 'string' || !BOX.test(box) || typeof data !== 'string') return 'refused';
    const cfg = await this.config();
    if (data.length > cfg.maxBytes) return 'refused';
    const id = randomId();
    const to: Sock[] = [];
    for (const s of this.sockets()) if (s.meta.kind === 'hub' && (await this.listensOf(s)).boxes.includes(box)) to.push(s);
    const live = to.length > 0;
    let kept = false;
    if (store && (live || cfg.mode === 'wait')) {
      // What went to someone online is a copy for a phone that fell asleep: room of its own, so
      // what waits for someone offline can not push it out.
      const fly = live;
      const room = fly ? FLY_RESERVE : cfg.totalBytes;
      const total = (await this.store.get<number>(fly ? 'flyBytes' : 'bytes')) ?? 0;
      const use = by ? await this.keyUse(by) : null;
      const keyOk = !use || (use.bytes + data.length <= Math.min(KEY_BYTES, cfg.totalBytes / 4) && use.kept < KEY_KEPT_PER_DAY);
      if (total + data.length <= room && keyOk) {
        await this.store.put(`msg:${box}:${id}`, { id, box, data, at: this.now(), bytes: data.length, ...(fly ? { fly: true } : {}), ...(by ? { by } : {}) } satisfies Kept);
        await this.addBytes(data.length, fly);
        if (use && by) await this.store.put('use:' + by, { ...use, bytes: use.bytes + data.length, kept: use.kept + 1 } satisfies KeyUse);
        kept = true;
      } else if (!live) return 'refused';
    }
    for (const s of to) s.send(JSON.stringify({ op: 'msg', id, box, data, live: true }));
    if (live) return 'live';
    return kept ? 'stored' : 'offline';
  }

  private async addBytes(n: number, fly = false): Promise<void> {
    const name = fly ? 'flyBytes' : 'bytes';
    const total = Math.max(0, ((await this.store.get<number>(name)) ?? 0) + n);
    await this.store.put(name, total);
  }

  /** This key's use today (bytes kept now, copies kept today). */
  private async keyUse(by: string): Promise<KeyUse> {
    const day = Math.floor(this.now() / 86_400_000);
    const u = await this.store.get<KeyUse>('use:' + by);
    return u ? (u.day === day ? u : { ...u, day, kept: 0 }) : { bytes: 0, day, kept: 0 };
  }

  /** A kept copy gone (picked up or expired): its room comes back, to the server and to its sender's key. */
  private async drop(k: string, kept: Kept): Promise<void> {
    await this.store.delete(k);
    await this.addBytes(-kept.bytes, !!kept.fly);
    if (kept.by) {
      const u = await this.store.get<KeyUse>('use:' + kept.by);
      if (u) await this.store.put('use:' + kept.by, { ...u, bytes: Math.max(0, u.bytes - kept.bytes) });
    }
  }

  /** Not picked up in time: deleted. */
  async cleanup(handed: string[] = []): Promise<void> {
    const cfg = await this.config();
    const today = Math.floor(this.now() / 86_400_000);
    for (const k of (await this.store.list('turn:')).keys()) if (Number(k.slice(k.lastIndexOf(':') + 1)) < today) await this.store.delete(k);
    const limit = this.now() - Math.min(cfg.keepDays, KEEP_DAYS_MAX) * 86_400_000;
    const flyLimit = this.now() - FLY_MS;
    for (const [k, kept] of await this.store.list<Kept>('msg:')) {
      // A copy just handed out on a socket stays until its «got» (or the next cleanup).
      if (handed.includes(kept.box)) continue;
      if (kept.at < limit || (kept.fly && kept.at < flyLimit)) await this.drop(k, kept);
    }
    // What closed sockets listened to (a socket can go without a close, as when the server restarts).
    const live = new Set([...this.sockets()].map((x) => x.meta.id));
    for (const s of this.sockets()) await this.flushListens(s);
    for (const k of (await this.store.list('sock:')).keys()) if (!live.has(k.slice(5))) await this.store.delete(k);
  }

  async wipe(): Promise<void> {
    for (const k of (await this.store.list('msg:')).keys()) await this.store.delete(k);
    for (const k of (await this.store.list('use:')).keys()) await this.store.delete(k);
    await this.store.put('bytes', 0);
    await this.store.put('flyBytes', 0);
  }

  // ---- private Nostr relay: ephemeral events only, nothing kept ----------------------------------

  async onNostr(sock: Sock, text: string): Promise<void> {
    await this.flushListens(sock);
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
      // Only what this relay is for: events by label. A filter without labels (or with a label or a
      // kind that is not a list) matches nothing here; the REQ is still answered (old apps, probes).
      const filters = (m.slice(2) as NostrFilter[]).filter(validFilter).slice(0, 10);
      const l = await this.listensOf(sock);
      const subs = { ...l.subs, [m[1]]: filters };
      if (Object.keys(subs).length > 20) return send(['CLOSED', m[1], 'too many subscriptions']);
      await this.setListens(sock, { ...l, subs });
      return send(['EOSE', m[1]]);
    }
    if (m[0] === 'CLOSE' && typeof m[1] === 'string') {
      const l = await this.listensOf(sock);
      const subs = { ...l.subs };
      delete subs[m[1]];
      await this.setListens(sock, { ...l, subs });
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
        for (const [sub, filters] of Object.entries((await this.listensOf(s)).subs)) {
          // (Filters stored before version 10 are checked again: one without labels matches nothing.)
          const match = filters.some((f) => validFilter(f) && (!f.kinds || f.kinds.includes(ev.kind!)) && f['#t']!.some((t) => tags.has(t)));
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

/**
 * A CORS preflight carries no key, so it can not be checked like a request. It is answered only for
 * the app's own address (APP_URL); anyone else gets the same bare 404 as an empty address, so a
 * scan can not tell a Capi server by its answer (the council's audit, stage 0). Without APP_URL
 * (a local server) every origin is answered.
 */
export function preflightOk(origin: string | null | undefined, appUrl: string | undefined): boolean {
  if (!appUrl) return true;
  if (!origin) return false;
  try {
    const app = new URL(appUrl);
    const o = new URL(origin);
    if (o.origin === app.origin) return true;
    // The app being built on the developer's computer (the council's v10 review, В6).
    if (o.protocol === 'http:' && (o.hostname === 'localhost' || o.hostname === '127.0.0.1')) return true;
    // A trial deploy of the same Pages project (<id>.<project>.pages.dev): only its owner can put one there.
    return o.protocol === 'https:' && app.hostname.endsWith('.pages.dev') && o.hostname.endsWith('.' + app.hostname);
  } catch {
    return false;
  }
}

/** The link that brings a fresh server's address back into the app, with the one-time code (the app then claims it). */
export function setupLink(appUrl: string, origin: string, code: string): string {
  return `${appUrl.split('#')[0]}#srv=${encodeURIComponent(origin)}&own=1&c=${encodeURIComponent(code)}`;
}

/** A tiny page with one button; no names that would tell what the server is for. */
export function setupPage(appUrl: string, origin: string, code: string | null): string {
  if (!code)
    return `<!doctype html><html lang="uk"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Готово</title>
<body style="font:18px/1.5 system-ui,sans-serif;margin:0;display:grid;place-items:center;min-height:100vh;background:#f6f7f9;color:#1b1d21">
<main style="max-width:26em;padding:24px;text-align:center"><h1 style="font-size:1.4em">Посилання вже показано</h1>
<p>Цю сторінку можна відкрити лише раз: посилання в застосунок працює для того, хто відкрив її першим.</p>
<p style="font-size:.95em">Якщо це був не ти, видали цей сервер у Cloudflare і розгорни новий.</p></main></body></html>`;
  const full = setupLink(appUrl, origin, code);
  const link = full.replace(/&/g, '&amp;').replace(/"/g, '&quot;');
  return `<!doctype html><html lang="uk"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Готово</title>
<body style="font:18px/1.5 system-ui,sans-serif;margin:0;display:grid;place-items:center;min-height:100vh;background:#f6f7f9;color:#1b1d21">
<main style="max-width:26em;padding:24px;text-align:center"><h1 style="font-size:1.4em">Сервер готовий</h1>
<p>Натисни кнопку: застосунок відкриється і підключить цей сервер як твій.</p>
<p><a href="${link}" style="display:inline-block;padding:14px 24px;border-radius:12px;background:#3a5bd9;color:#fff;text-decoration:none;font-weight:600">Повернутися в застосунок</a></p>
<p style="font-size:.95em">Застосунок на iPhone відкрито з екрана «Додому»? Кнопка відкриє Safari, а не його. Тоді скопіюй посилання й встав його в застосунку: Налаштування → «Сервер для зв’язку» → «Вставити адресу».</p>
<p><code id="a" style="display:block;padding:10px;border-radius:8px;background:#fff;border:1px solid #ccd;word-break:break-all;font-size:.85em">${full.replace(/&/g, '&amp;').replace(/</g, '&lt;')}</code>
<button onclick="navigator.clipboard&&navigator.clipboard.writeText(document.getElementById('a').textContent).then(function(){this.textContent='Скопійовано'}.bind(this))" style="margin-top:8px;padding:10px 18px;border-radius:10px;border:1px solid #3a5bd9;background:#fff;color:#3a5bd9;font:inherit">Скопіювати посилання</button></p>
<p style="font-size:.85em;color:#666">Сторінка показується лише раз. У посиланні — одноразовий код: сервер стане твоїм лише з ним. Нікому його не пересилай.</p></main></body></html>`;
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

/** Cloudflare's API: only the owner's app goes there (to put in new code), and only for that. */
export const CF_API_HOST = 'api.cloudflare.com';

/**
 * Only https addresses by name, without a login inside: never an IP address, a local name or this
 * server itself (ownHost), so nobody reaches what only the server can reach. Null otherwise.
 */
export function davTarget(raw: string | null, ownHost = ''): URL | null {
  if (!raw) return null;
  try {
    const u = new URL(raw);
    if (u.protocol !== 'https:' || u.username || u.password) return null;
    const h = u.hostname.toLowerCase().replace(/\.$/, '');
    // «api.cloudflare.com.» is the same host: the name is made plain before every check that follows
    // (owner only, signed code), so a trailing dot can not walk around them.
    if (!h || h.endsWith('.')) return null;
    u.hostname = h;
    if (/^[\d.]+$/.test(h) || h.startsWith('[') || h.includes(':') || !h.includes('.')) return null;
    if (h === 'localhost' || /\.(localhost|local|internal|home|lan|arpa)$/.test(h)) return null;
    if (ownHost && (u.host.toLowerCase() === ownHost.toLowerCase() || h === ownHost.toLowerCase().replace(/:\d+$/, ''))) return null;
    return u;
  } catch {
    return null;
  }
}

/** Reads a body, counting the bytes themselves (a Content-Length may lie): null past max. */
export async function readLimited(body: ReadableStream<Uint8Array> | null, max: number): Promise<ArrayBuffer | null> {
  if (!body) return new ArrayBuffer(0);
  const parts: Uint8Array[] = [];
  let n = 0;
  const reader = body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.length;
    if (n > max) {
      await reader.cancel().catch(() => {});
      return null;
    }
    parts.push(value);
  }
  const out = new Uint8Array(n);
  let at = 0;
  for (const p of parts) out.set(p, (at += p.length) - p.length);
  return out.buffer;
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

/** Only the owner and members (who use the server as their own) may pass files through; Cloudflare's API, only the owner. */
export const davAllowed = (who: { role: Role } | null, target?: URL | null) => !!who && (who.role === 'owner' || (who.role === 'member' && target?.hostname.toLowerCase() !== CF_API_HOST));

const CF_SCRIPT_PUT = /^\/client\/v4\/accounts\/[0-9a-f]{32}\/workers\/scripts\/[a-z0-9-]{1,63}$/;

/**
 * What the owner's app may ask of Cloudflare's API through this server: reading (the token, the
 * account), and putting in new code only if it is a release signed with the release key, not older
 * than this server, with the metadata the app always sends. So a page that is not the real app, even
 * holding the owner's key and token, cannot put other code on this server.
 */
/**
 * The metadata of a code upload: only what the app itself sends (cfUpload), field by field. Anything
 * more (migrations could delete the server's data, other bindings could hand it to someone) is refused.
 */
export function cfMetadataOk(md: unknown): boolean {
  if (!md || typeof md !== 'object' || Array.isArray(md)) return false;
  const o = md as Record<string, unknown>;
  const allowed = new Set(['main_module', 'compatibility_date', 'bindings', 'keep_bindings', 'observability']);
  if (Object.keys(o).some((k) => !allowed.has(k))) return false;
  if (o.main_module !== 'worker.js') return false;
  if (o.compatibility_date !== undefined && (typeof o.compatibility_date !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(o.compatibility_date))) return false;
  if (o.observability !== undefined && JSON.stringify(o.observability) !== '{"enabled":false}') return false;
  if (o.keep_bindings !== undefined) {
    const kb = o.keep_bindings;
    if (!Array.isArray(kb) || kb.length > 3 || new Set(kb).size !== kb.length || kb.some((x) => !['secret_text', 'plain_text', 'json'].includes(x as string))) return false;
  }
  if (!Array.isArray(o.bindings) || o.bindings.length < 1 || o.bindings.length > 2) return false;
  let hub = 0;
  let app = 0;
  for (const b of o.bindings as Record<string, unknown>[]) {
    if (!b || typeof b !== 'object') return false;
    const keys = Object.keys(b).sort().join(',');
    if (b.type === 'durable_object_namespace' && b.name === 'HUB' && b.class_name === 'CapiHub' && keys === 'class_name,name,type') hub++;
    else if (b.type === 'plain_text' && b.name === 'APP_URL' && typeof b.text === 'string' && /^https:\/\/[\w.-]+(?::\d+)?\/[\w./-]*$/.test(b.text) && keys === 'name,text,type') app++;
    else return false;
  }
  return hub === 1 && app <= 1;
}

export async function cfDavOk(target: URL, method: string, body: ArrayBuffer | undefined, type: string | null, release: string | null, keys: ReleaseKeys): Promise<boolean> {
  if (target.hostname.toLowerCase() !== CF_API_HOST) return true;
  if (method === 'GET' || method === 'HEAD') return true;
  if (method !== 'PUT' || !CF_SCRIPT_PUT.test(target.pathname) || target.search || !body || !type?.startsWith('multipart/form-data')) return false;
  const m = /^(\d{1,6})\.([A-Za-z0-9+/]{86}==)$/.exec(release ?? '');
  if (!m || Number(m[1]) < SERVER_VERSION) return false;
  let form: FormData;
  try {
    form = await new Response(body, { headers: { 'content-type': type } }).formData();
  } catch {
    return false;
  }
  // The whole form, not its first parts: exactly one metadata and one worker.js, nothing else.
  const names = [...(form as unknown as { keys(): Iterable<string> }).keys()];
  if (names.length !== 2 || !names.includes('metadata') || !names.includes('worker.js')) return false;
  const code = form.get('worker.js');
  const meta = form.get('metadata');
  if (!code || typeof code === 'string' || !meta) return false;
  try {
    if (!cfMetadataOk(JSON.parse(typeof meta === 'string' ? meta : await meta.text()))) return false;
  } catch {
    return false;
  }
  const bytes = new Uint8Array(await code.arrayBuffer());
  if (bytes.length > UPDATE_MAX_BYTES) return false;
  return verifyRelease('worker', Number(m[1]), bytes, m[2], keys.primary);
}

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

async function call<T>(send: CfSend, token: string, method: string, path: string, why: CfError, body?: { bytes: ArrayBuffer; type: string; release?: string }): Promise<T> {
  let r: { status: number; json(): Promise<unknown> };
  try {
    r = await send(CF_API + path, { method, headers: { authorization: 'Bearer ' + token, ...(body ? { 'content-type': body.type } : {}), ...(body?.release ? { 'x-capi-release': body.release } : {}) }, body: body?.bytes });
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
export async function cfUpload(send: CfSend, o: { token: string; account: string; script: string; code: Uint8Array; appUrl?: string; release?: { version: number; sig: string } }): Promise<void> {
  // Nothing from outside goes into the path or a header unchecked; the metadata is fixed here.
  if (!cfTokenOk(o.token) || !cfAccountOk(o.account) || !scriptNameOk(o.script)) throw new CfFail('upload', 'form');
  const appUrl = o.appUrl && /^https:\/\/[\w.-]+(?::\d+)?\/[\w./-]*$/.test(o.appUrl) ? o.appUrl : undefined;
  const metadata = {
    main_module: 'worker.js',
    compatibility_date: COMPATIBILITY_DATE,
    bindings: [{ type: 'durable_object_namespace', name: 'HUB', class_name: 'CapiHub' }, ...(appUrl ? [{ type: 'plain_text', name: 'APP_URL', text: appUrl }] : [])],
    // The owner's own settings stay: secrets (TURN) and plain values set by hand in the dashboard.
    keep_bindings: ['secret_text', 'plain_text', 'json'],
    observability: { enabled: false },
  };
  const form = new FormData();
  form.append('metadata', new Blob([JSON.stringify(metadata)], { type: 'application/json' }));
  form.append('worker.js', new Blob([o.code as BlobPart], { type: 'application/javascript+module' }), 'worker.js');
  const req = new Response(form);
  const type = req.headers.get('content-type') ?? 'multipart/form-data';
  // The server (version 9 and later) checks this signature before it passes the code on.
  const release = o.release ? `${o.release.version}.${o.release.sig}` : undefined;
  await call(send, o.token, 'PUT', `/accounts/${o.account}/workers/scripts/${o.script}`, 'upload', { bytes: await req.arrayBuffer(), type, release });
}

/** The worker's name from its address on workers.dev (it is the script's name). */
export function scriptFromHost(host: string): string {
  const name = host.endsWith('.workers.dev') ? host.split('.')[0] : '';
  return scriptNameOk(name) ? name : '';
}
