/**
 * 连接清单（adr-032 §4）：形状存在 ctx.data 的 "connections"，密码存在 ctx.secrets（宿主加密），
 * 键是 `pw.<id>.read` / `pw.<id>.op`。页面发来的东西当 unknown 逐项检查，出错的话给主人看（中文）。
 */
import crypto from "node:crypto";
import { validHost, validSshUser } from "./ssh.ts";
import { type Conn, InputError, type Kind, type Mode, type Tls } from "./types.ts";

export interface DataApi {
  write(key: string, value: unknown): Promise<void>;
  /** 现读整份：改之前重读，别拿自己开头读的那份旧清单去盖别人刚写的 */
  get?(): Promise<Record<string, unknown>>;
}

/**
 * 每条命令各建一个 ConnStore、各读一份清单再整张写回：两条改连接的命令同时跑，后写的就把先写的盖掉
 *（一条连接无报错地没了，它的密码成了孤儿）。同一个进程里的改动排成一队，轮到时先重读。
 */
let queue: Promise<unknown> = Promise.resolve();
function inTurn<T>(run: () => Promise<T>): Promise<T> {
  const next = queue.then(run, run);
  queue = next.catch(() => {});
  return next;
}
export interface SecretsApi {
  get(key: string): Promise<string | null>;
  set(key: string, value: string | null): Promise<void>;
  keys(): Promise<string[]>;
}

export type Role = "read" | "op";
export const secretKey = (id: string, role: Role) => `pw.${id}.${role}`;

const NAME = /^[a-z0-9][a-z0-9_-]{0,39}$/;
const ID = /^c[0-9a-f]{12}$/;
const KINDS: Kind[] = ["server", "mysql", "redis"];
export const MAX_CONNECTIONS = 100;

const rec = (v: unknown): Record<string, unknown> | undefined =>
  typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;

function str(v: unknown, label: string, max: number, required = false): string | undefined {
  if (v === undefined || v === null || v === "") {
    if (required) throw new InputError(`${label}不能空`);
    return undefined;
  }
  if (typeof v !== "string") throw new InputError(`${label}不对`);
  const t = v.trim();
  if (!t) {
    if (required) throw new InputError(`${label}不能空`);
    return undefined;
  }
  if (t.length > max) throw new InputError(`${label}太长（最多 ${max} 字）`);
  return t;
}

/** 主机、账号这类：不许空白、不许以 - 开头（会被 ssh 当参数） */
function token(v: unknown, label: string, max: number, required = false): string | undefined {
  const t = str(v, label, max, required);
  if (t !== undefined && (/\s/.test(t) || t.startsWith("-"))) throw new InputError(`${label}不能有空格、不能以 - 开头`);
  return t;
}

/** 主机：域名、IP、IPv6、ssh 别名用得着的字符之外一概不收（分号、$、反引号这些会进给主人粘贴的命令和老版本 ssh 的 ProxyCommand） */
function hostOf(v: unknown): string {
  const h = token(v, "主机", 255, true) as string;
  if (!validHost(h)) throw new InputError("主机只能用字母、数字和 . _ - : @ [ ]（域名、IP 或 ~/.ssh/config 里的别名）");
  return h;
}

/** ssh 的登录名：和 ssh.ts 用的时候查的是同一条，存得进去就用得了 */
function sshUser(v: unknown, label: string): string | undefined {
  const u = token(v, label, 64);
  if (u !== undefined && !validSshUser(u)) throw new InputError(`${label}只能用字母、数字和 . _ + - \\（不带 @主机）`);
  return u;
}

function port(v: unknown, fallback?: number): number | undefined {
  if (v === undefined || v === null || v === "") return fallback;
  // 字符串只认十进制数字：Number() 还认 0x16、1e3 这些写法
  if (typeof v === "string" && !/^\d+$/.test(v.trim())) throw new InputError("端口要是 1–65535 的整数");
  const n = typeof v === "string" ? Number(v) : v;
  if (typeof n !== "number" || !Number.isInteger(n) || n < 1 || n > 65535) throw new InputError("端口要是 1–65535 的整数");
  return n;
}

const tlsOf = (v: unknown): Tls => (v === "prefer" || v === "require" || v === "verify" ? v : "off");
/** Redis 没有「服务器支持就加密」这一档（握手里看不出来）：prefer 按 require 算 */
const redisTlsOf = (v: unknown): Tls => (v === "verify" ? "verify" : v === "require" || v === "prefer" ? "require" : "off");
const modeOf = (v: unknown): Mode => (v === "operate" ? "operate" : "read");

/** 读一条存盘的或页面发来的连接；坏了抛 InputError */
export function readConn(raw: unknown, base: { id: string; createdAt: number; now: number }): Conn {
  const r = rec(raw);
  if (!r) throw new InputError("连接不对");
  const kind = r.kind as Kind;
  if (!KINDS.includes(kind)) throw new InputError("种类不对");
  const name = str(r.name, "名字", 40, true) as string;
  if (!NAME.test(name)) throw new InputError("名字只用小写字母、数字、- 和 _，以字母或数字开头（AI 用它指定连接）");
  const common = {
    id: base.id,
    name,
    note: str(r.note, "备注", 500) ?? "",
    mode: modeOf(r.mode),
    disabled: r.disabled === true,
    createdAt: base.createdAt,
    updatedAt: base.now,
  };
  const host = hostOf(r.host);
  const via = str(r.via, "经过的服务器", 20);
  if (via !== undefined && !ID.test(via)) throw new InputError("经过的服务器不对，重新选一台");
  if (kind === "server") {
    const user = sshUser(r.user, "账号");
    const opUser = sshUser(r.opUser, "操作账号");
    const identityFile = str(r.identityFile, "私钥路径", 1024);
    const opIdentityFile = str(r.opIdentityFile, "操作私钥路径", 1024);
    const p = port(r.port);
    return {
      ...common,
      kind,
      host,
      ...(p ? { port: p } : {}),
      ...(user ? { user } : {}),
      ...(identityFile ? { identityFile } : {}),
      ...(opUser ? { opUser } : {}),
      ...(opIdentityFile ? { opIdentityFile } : {}),
    };
  }
  if (kind === "mysql") {
    const database = token(r.database, "库名", 64);
    const opUser = token(r.opUser, "操作账号", 64);
    return {
      ...common,
      kind,
      host,
      port: port(r.port, 3306) as number,
      user: token(r.user, "读账号", 64, true) as string,
      ...(database ? { database } : {}),
      ...(opUser ? { opUser } : {}),
      ...(via ? { via } : {}),
      tls: tlsOf(r.tls),
    };
  }
  const db = r.db === undefined || r.db === "" ? 0 : Number(r.db);
  if (!Number.isInteger(db) || db < 0 || db > 255) throw new InputError("库号要是 0–255 的整数");
  const user = token(r.user, "ACL 用户", 64);
  const opUser = token(r.opUser, "操作用的 ACL 用户", 64);
  return {
    ...common,
    kind: "redis",
    host,
    port: port(r.port, 6379) as number,
    db,
    ...(user ? { user } : {}),
    ...(opUser ? { opUser } : {}),
    ...(via ? { via } : {}),
    tls: redisTlsOf(r.tls),
  };
}

export class ConnStore {
  private conns: Conn[] = [];
  private readonly data: DataApi;
  private readonly secrets: SecretsApi;

  constructor(data: DataApi, secrets: SecretsApi) {
    this.data = data;
    this.secrets = secrets;
  }

  /** 读存盘：坏的条目丢掉 */
  load(all: Record<string, unknown>) {
    const list = Array.isArray(all.connections) ? all.connections : [];
    this.conns = [];
    for (const raw of list) {
      const r = rec(raw);
      if (!r || typeof r.id !== "string" || !ID.test(r.id)) continue;
      try {
        const c = readConn(r, { id: r.id, createdAt: Number(r.createdAt) || 0, now: Number(r.updatedAt) || 0 });
        if (!this.conns.some((x) => x.name === c.name)) this.conns.push(c);
      } catch {}
    }
  }

  list(): Conn[] {
    return [...this.conns];
  }

  get(id: string): Conn | undefined {
    return this.conns.find((c) => c.id === id);
  }

  byName(name: string): Conn | undefined {
    return this.conns.find((c) => c.name === name);
  }

  private async persist() {
    await this.data.write("connections", this.conns);
  }

  /**
   * 新建或修改。passwords：给了字符串就存，给 null 就删，不给不动。
   * 「经过的服务器」必须是已有的服务器连接，且不能是自己。
   */
  save(raw: unknown, passwords: { read?: string | null; op?: string | null } = {}): Promise<Conn> {
    return inTurn(async () => {
      await this.reload();
      return this.saveNow(raw, passwords);
    });
  }

  /**
   * 在现有的连接上改几项：build 拿到的是轮到自己时重读出来的那条，不是命令开头读的那份——
   * 不然同时来的另一条改动（主人刚在页面上把它停用）会被这次「读出来、改几项、整条写回去」盖掉。
   */
  edit(id: string, build: (before: Conn) => { raw: unknown; passwords?: { read?: string | null; op?: string | null } }): Promise<Conn> {
    return inTurn(async () => {
      await this.reload();
      const before = this.get(id);
      if (!before) throw new InputError("这个连接已经不在了");
      const { raw, passwords } = build(before);
      return this.saveNow(raw, passwords);
    });
  }

  patch(id: string, patch: { mode?: Mode; disabled?: boolean }): Promise<Conn> {
    return inTurn(async () => {
      await this.reload();
      return this.patchNow(id, patch);
    });
  }

  remove(id: string): Promise<void> {
    return inTurn(async () => {
      await this.reload();
      return this.removeNow(id);
    });
  }

  private async reload() {
    if (this.data.get) this.load(await this.data.get());
  }

  private async saveNow(raw: unknown, passwords: { read?: string | null; op?: string | null } = {}): Promise<Conn> {
    const r = rec(raw);
    const id = typeof r?.id === "string" && r.id ? r.id : undefined;
    const before = id ? this.get(id) : undefined;
    if (id && !before) throw new InputError("这个连接已经不在了");
    if (!before && this.conns.length >= MAX_CONNECTIONS) throw new InputError(`最多 ${MAX_CONNECTIONS} 个连接`);
    const now = Date.now();
    const c = readConn(r, {
      id: before?.id ?? `c${crypto.randomBytes(6).toString("hex")}`,
      createdAt: before?.createdAt ?? now,
      now,
    });
    if (before && before.kind !== c.kind) throw new InputError("种类不能改，删掉重建");
    if (this.conns.some((x) => x.name === c.name && x.id !== c.id)) throw new InputError(`已经有叫 ${c.name} 的连接了`);
    if (c.kind !== "server" && c.via) {
      const via = this.get(c.via);
      if (!via || via.kind !== "server") throw new InputError("经过的服务器不在了，重新选一台");
    }
    for (const role of ["read", "op"] as const) {
      const v = passwords[role];
      if (v !== undefined && v !== null && (typeof v !== "string" || v.length > 4096)) throw new InputError("密码不对");
    }
    // 三步，中间哪一步失败都不会让一份密码配着不是它的地址：
    // 先把要换、要清的旧密码删掉 → 存清单 → 再存新密码。
    //（先存密码再存清单的话，清单没写成时新连接的密码成了没主的；先存清单再删旧密码的话，删失败时旧密码会跟着新地址走）
    const changing = (["read", "op"] as const).filter((role) => passwords[role] !== undefined);
    if (before) for (const role of changing) await this.secrets.set(secretKey(c.id, role), null);
    this.conns = before ? this.conns.map((x) => (x.id === c.id ? c : x)) : [...this.conns, c];
    await this.persist();
    for (const role of changing) {
      const v = passwords[role];
      if (typeof v === "string" && v !== "") await this.secrets.set(secretKey(c.id, role), v);
    }
    return c;
  }

  private async patchNow(id: string, patch: { mode?: Mode; disabled?: boolean }): Promise<Conn> {
    const c = this.get(id);
    if (!c) throw new InputError("这个连接已经不在了");
    const next = {
      ...c,
      ...(patch.mode ? { mode: modeOf(patch.mode) } : {}),
      ...(typeof patch.disabled === "boolean" ? { disabled: patch.disabled } : {}),
      updatedAt: Date.now(),
    } as Conn;
    this.conns = this.conns.map((x) => (x.id === id ? next : x));
    await this.persist();
    return next;
  }

  /** 删连接连同密码；有数据库、Redis 经过它的，一并拒绝 */
  private async removeNow(id: string): Promise<void> {
    const c = this.get(id);
    if (!c) return;
    const users = this.conns.filter((x) => x.kind !== "server" && x.via === id);
    if (users.length) throw new InputError(`${users.map((u) => u.name).join("、")} 经过这台服务器，先改掉它们`);
    this.conns = this.conns.filter((x) => x.id !== id);
    await this.secrets.set(secretKey(id, "read"), null);
    await this.secrets.set(secretKey(id, "op"), null);
    await this.persist();
  }

  async password(id: string, role: Role): Promise<string> {
    return (await this.secrets.get(secretKey(id, role))) ?? "";
  }

  /** 哪些连接存了哪种密码（给页面显示「已存」，不回值） */
  async stored(): Promise<Record<string, Role[]>> {
    const out: Record<string, Role[]> = {};
    for (const k of await this.secrets.keys()) {
      const m = /^pw\.(c[0-9a-f]{12})\.(read|op)$/.exec(k);
      if (m) (out[m[1] as string] ??= []).push(m[2] as Role);
    }
    return out;
  }
}
