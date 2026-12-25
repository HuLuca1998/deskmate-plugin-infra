/**
 * 工具共用的部件：认来处（本项目勾了哪些连接）、按名字找连接、开连接、给 AI 的结果长什么样（adr-032 §6）。
 * 给 AI 看的话用英文，给主人看的（记录、页面）用中文。
 */
import type { Audit } from "./audit.ts";
import { HANDSHAKE_TIMEOUT_MS, type MysqlSession, mysqlConnect } from "./mysql.ts";
import { type RedisSession, redisConnect } from "./redis.ts";
import { type Link, type SshTarget, sshRun, sshTunnel, tcpConnect } from "./ssh.ts";
import type { ConnStore, Role } from "./store.ts";
import { type Conn, InputError, type Kind, type MysqlConn, type Origin, type RedisConn, type ServerConn } from "./types.ts";

export interface ToolResult {
  content: { type: "text"; text: string }[];
  isError?: boolean;
}

export interface ToolSpec {
  name: string;
  title: string;
  description: string;
  inputSchema: Record<string, unknown>;
  effect: "read" | "local" | "outward";
  run(args: Record<string, unknown>, call: { origin?: unknown }): Promise<ToolResult>;
}

/** 外面能换掉的：测试里用假的 ssh、假的连接 */
export interface Env {
  store: ConnStore;
  audit: Audit;
  ssh: typeof sshRun;
  tunnel: typeof sshTunnel;
  tcp: typeof tcpConnect;
  /** 连接清单改了（管连接的工具）：报资源、告诉插件页。回 false 是没报上（宿主那边的资源清单还是旧的） */
  changed?: () => Promise<boolean>;
  /** 宿主不等了（超时、页面关了）：ssh 子进程、数据库和 Redis 的连接跟着停，不留到各自的超时 */
  signal?: AbortSignal;
}

/** 连接的地址：给 AI 看、给主人看都用这一种写法 */
export function addressOf(c: Conn, all: Conn[]): string {
  if (c.kind === "server") return `${c.user ? `${c.user}@` : ""}${c.host}${c.port ? `:${c.port}` : ""}`;
  const via = c.via ? all.find((x) => x.id === c.via)?.name : undefined;
  const where = `${c.host}:${c.port}${c.kind === "mysql" ? (c.database ? `/${c.database}` : "") : `/${c.db}`}`;
  return via ? `${where} via ${via}` : where;
}

/**
 * 参数进记录前：名字像密码的值打码（infra_add / infra_update 的 password、op_password）；
 * 工具不认的参数只记名字、不记值——把 password 错写成 pwd 的那次调用会被拒，但它的参数照样要进失败记录。
 */
const SECRET_KEY = /pass(word|phrase)?|pwd|secret|token/i;
export function redact(args: Record<string, unknown>, known?: Set<string>): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(args).map(([k, v]) => {
      if (known && !known.has(k)) return [k, "(not a parameter of this tool; value not recorded)"];
      return [k, SECRET_KEY.test(k) && v !== undefined && v !== null && v !== "" ? "***" : v];
    }),
  );
}

export const OUT = { default: 32 * 1024, max: 64 * 1024 };

/** 一个工具一次干活的结果：text 给 AI；summary 进记录 */
export interface Done {
  text: string;
  truncated?: boolean;
}

const rec = (v: unknown): Record<string, unknown> | undefined =>
  typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;

export function originOf(call: { origin?: unknown }): Origin {
  const r = rec(call.origin);
  const s = (v: unknown) => (typeof v === "string" && v ? v : undefined);
  const resources = Array.isArray(r?.resources) ? r.resources.filter((x): x is string => typeof x === "string") : [];
  const session = s(r?.session);
  const project = s(r?.project);
  return { ...(session ? { session } : {}), ...(project ? { project } : {}), resources };
}

export const NO_CONNECTIONS =
  "No connections are enabled for this project. The owner chooses them in the project's settings (Resources section); connections not checked there are invisible here.";

/** 这个来处看得见的连接：本项目勾了的，按名字排 */
export function visible(env: Env, o: Origin): Conn[] {
  const ids = new Set(o.resources);
  return env.store
    .list()
    .filter((c) => ids.has(c.id))
    .sort((a, b) => a.name.localeCompare(b.name));
}

/** 按名字找连接；不在本项目的说「没有」，不透露它存在 */
export function pick<K extends Kind>(env: Env, o: Origin, name: unknown, kinds: K[]): Extract<Conn, { kind: K }> {
  const list = visible(env, o);
  if (list.length === 0) throw new InputError(NO_CONNECTIONS);
  const want = list.filter((c) => (kinds as Kind[]).includes(c.kind));
  const names = want.map((c) => c.name).join(", ") || "(none)";
  if (typeof name !== "string" || !name) {
    if (want.length === 1) return check(want[0] as Extract<Conn, { kind: K }>);
    throw new InputError(`Say which connection ("connection"). Available: ${names}`);
  }
  const c = want.find((x) => x.name === name);
  if (!c) throw new InputError(`No connection named "${name}" here. Available: ${names}`);
  return check(c as Extract<Conn, { kind: K }>);
}

function check<C extends Conn>(c: C): C {
  if (c.disabled) throw new InputError(`Connection "${c.name}" is disabled by the owner.`);
  return c;
}

/** 工具自己说「办不了」（路径不存在、docker 用不了）：照样是出错，记录里带上是哪条连接 */
export class Refused extends InputError {
  readonly conn: Conn | undefined;
  constructor(message: string, conn?: Conn) {
    super(message);
    this.conn = conn;
  }
}

export function needOperate(c: Conn) {
  if (c.mode !== "operate")
    throw new InputError(
      `Connection "${c.name}" is read-only. Use the read tools, or ask the owner to switch it to operate mode in the Servers & Data page.`,
    );
}

/** 截到 max 个字（按字符），截了的在末尾说清楚怎么拿后面的 */
export function clip(text: string, max: number, hint = "narrow the request (tail / offset / grep / filters)"): { text: string; truncated: boolean } {
  if (text.length <= max) return { text, truncated: false };
  return { text: `${text.slice(0, max)}\n… [truncated at ${Math.round(max / 1024)}KB; ${hint}]`, truncated: true };
}

/** 制表符表格：格里的制表符、换行换成空格 */
export function table(cols: string[], rows: (string | number | null | undefined)[][]): string {
  const cellOf = (v: string | number | null | undefined) =>
    v === null || v === undefined ? "NULL" : String(v).replace(/[\t\r\n]+/g, " ");
  return [cols.join("\t"), ...rows.map((r) => r.map(cellOf).join("\t"))].join("\n");
}

export const int = (v: unknown, def: number, min: number, max: number): number => {
  const n = typeof v === "string" && v.trim() ? Number(v) : v;
  if (typeof n !== "number" || !Number.isFinite(n)) return def;
  return Math.min(max, Math.max(min, Math.floor(n)));
};

/** 可选的字符串参数；超长报错而不是悄悄截断（截断的正则、路径执行起来和 AI 给的不是一回事） */
export const optStr = (v: unknown, max = 1000, label = "value"): string | undefined => {
  if (typeof v !== "string" || !v.trim()) return undefined;
  if (v.length > max) throw new InputError(`"${label}" is too long (max ${max})`);
  return v;
};

/** 要当路径用的参数：以 - 开头的会被 find / ls / grep 当成选项或表达式（find -delete），前面补 ./ */
export const reqPath = (v: unknown, label: string, max = 1024): string => {
  const p = reqStr(v, label, max);
  return p.startsWith("-") ? `./${p}` : p;
};

export const reqStr = (v: unknown, label: string, max = 4096): string => {
  if (typeof v !== "string" || !v.trim()) throw new InputError(`"${label}" is required`);
  if (v.length > max) throw new InputError(`"${label}" is too long (max ${max})`);
  return v;
};

/** 服务器的 ssh 目标：可操作的工具用操作账号（没配就用同一个） */
export function sshTarget(c: ServerConn, role: Role): SshTarget {
  const op = role === "op";
  const user = op ? (c.opUser ?? c.user) : c.user;
  const identityFile = op ? (c.opIdentityFile ?? c.identityFile) : c.identityFile;
  return { host: c.host, ...(c.port ? { port: c.port } : {}), ...(user ? { user } : {}), ...(identityFile ? { identityFile } : {}) };
}

/** 数据库、Redis 的底层流：直连，或经过某台服务器的隧道（隧道总用那台服务器的读账号） */
export async function linkTo(env: Env, c: MysqlConn | RedisConn): Promise<Link> {
  if (!c.via) return stopOnAbort(env, await env.tcp(c.host, c.port));
  const via = env.store.get(c.via);
  if (!via || via.kind !== "server") throw new InputError(`Connection "${c.name}" goes through a server that no longer exists.`);
  // 主人把那台服务器停用了：经过它的连接也不能再从它身上打隧道（没勾给本项目不拦：库勾了就连得上）
  if (via.disabled) throw new InputError(`Connection "${c.name}" goes through a server connection the owner has disabled.`);
  return stopOnAbort(env, env.tunnel(sshTarget(via, "read"), c.host, c.port));
}

/** 宿主喊停时把底下的流关掉：等在上面的握手、查询跟着醒过来报错，隧道的 ssh 也跟着退 */
function stopOnAbort(env: Env, link: Link): Link {
  const signal = env.signal;
  if (!signal) return link;
  const stop = () => link.stream.destroy();
  if (signal.aborted) stop();
  else {
    signal.addEventListener("abort", stop, { once: true });
    link.stream.once("close", () => signal.removeEventListener("abort", stop));
  }
  return link;
}

/** 握手的时限：经隧道的要把 ssh 自己连那台服务器的时间（ConnectTimeout 10 秒）也算进去 */
const handshakeMs = (c: MysqlConn | RedisConn) => (c.via ? HANDSHAKE_TIMEOUT_MS + 10000 : HANDSHAKE_TIMEOUT_MS);

async function withReason<T>(link: Link, p: Promise<T>): Promise<T> {
  try {
    return await p;
  } catch (e) {
    const why = await link.reason();
    throw why ? new Error(why) : e;
  }
}

export async function openMysql(env: Env, c: MysqlConn, role: Role): Promise<MysqlSession> {
  const op = role === "op" && !!c.opUser;
  const link = await linkTo(env, c);
  return withReason(
    link,
    mysqlConnect({
      stream: link.stream,
      user: op ? (c.opUser as string) : c.user,
      password: await env.store.password(c.id, op ? "op" : "read"),
      ...(c.database ? { database: c.database } : {}),
      tls: c.tls,
      host: c.host,
      timeoutMs: handshakeMs(c),
    }),
  );
}

export async function openRedis(env: Env, c: RedisConn, role: Role): Promise<RedisSession> {
  const op = role === "op" && !!c.opUser;
  const link = await linkTo(env, c);
  const user = op ? c.opUser : c.user;
  return withReason(
    link,
    redisConnect({
      stream: link.stream,
      ...(user ? { user } : {}),
      password: await env.store.password(c.id, op ? "op" : "read"),
      db: c.db,
      tls: c.tls,
      host: c.host,
      timeoutMs: handshakeMs(c),
    }),
  );
}

/** 一个干活的函数包成工具：认来处、计时、记录、把出错变成 AI 看得懂的结果 */
export function tool(
  env: Env,
  spec: Omit<ToolSpec, "run">,
  work: (args: Record<string, unknown>, o: Origin) => Promise<Done & { conn?: Conn; summary?: string }>,
): ToolSpec {
  const known = new Set(Object.keys((spec.inputSchema.properties as Record<string, unknown> | undefined) ?? {}));
  return {
    ...spec,
    async run(args, call) {
      const o = originOf(call);
      const at = Date.now();
      const id = env.audit.newId(at);
      const named = typeof args.connection === "string" ? env.store.byName(args.connection) : undefined;
      const mine = named && o.resources.includes(named.id) ? named : undefined;
      const base = {
        id,
        at,
        tool: spec.name,
        ...(o.session ? { session: o.session } : {}),
        ...(o.project ? { project: o.project } : {}),
        args: redact(args, known),
      };
      const connOf = (c: Conn | undefined) => (c ? { conn: c.id, connName: c.name } : {});
      // 能改东西的先记一行再动手：命令发到了服务器、这头却被宿主到点收掉或崩了，也查得到这次调用
      if (spec.effect !== "read")
        env.audit.write({ ...base, ...connOf(mine), summary: summarize(args).slice(0, 300), ok: false, pending: true, ms: 0, size: 0, truncated: false, output: "" });
      try {
        const r = await work(args, o);
        const head = r.conn ? `[${r.conn.name} · ${Date.now() - at}ms${r.truncated ? " · truncated" : ""}]\n` : "";
        const text = head + r.text;
        env.audit.write({ ...base, ...connOf(r.conn), summary: (r.summary || summarize(args)).slice(0, 300), ok: true, ms: Date.now() - at, size: text.length, truncated: !!r.truncated, output: text });
        return { content: [{ type: "text", text }] };
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        const c = e instanceof Refused && e.conn ? e.conn : mine;
        env.audit.write({ ...base, ...connOf(c), summary: summarize(args).slice(0, 300), ok: false, error: msg.slice(0, 500), ms: Date.now() - at, size: msg.length, truncated: false, output: msg });
        return { content: [{ type: "text", text: `Error: ${msg}` }], isError: true };
      }
    },
  };
}

/** 参数里最能代表这次在干嘛的那个 */
function summarize(args: Record<string, unknown>): string {
  for (const k of ["command", "sql", "argv", "path", "pattern", "key", "match", "container", "unit", "tables"]) {
    const v = args[k];
    if (typeof v === "string" && v) return v;
    if (Array.isArray(v)) return v.map(String).join(" ");
  }
  return "";
}
