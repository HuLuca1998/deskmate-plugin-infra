/**
 * 自己写的 Redis 客户端（RESP2，插件零依赖，adr-032 §3）：一问一答，不做订阅、不做流水线。
 * 回复超过上限就丢掉这条连接，不把一个大键整个读进内存。
 */
import type { Duplex } from "node:stream";
import tls from "node:tls";

export class RedisError extends Error {}

export type Reply = string | number | null | Reply[] | RedisError;

const MAX_REPLY = 8 * 1024 * 1024;

class Incomplete extends Error {}
const INCOMPLETE = new Incomplete();

/** 从 buf 的 pos 处解析一个完整回复；不够回 INCOMPLETE */
function parse(buf: Buffer, pos: number): { value: Reply; end: number } {
  const nl = buf.indexOf("\r\n", pos);
  if (nl < 0) throw INCOMPLETE;
  const type = String.fromCharCode(buf[pos] ?? 0);
  const line = buf.toString("utf8", pos + 1, nl);
  const next = nl + 2;
  if (type === "+") return { value: line, end: next };
  if (type === "-") return { value: new RedisError(line), end: next };
  if (type === ":") return { value: Number(line), end: next };
  if (type === "$") {
    const n = Number(line);
    if (n < 0) return { value: null, end: next };
    if (buf.length < next + n + 2) throw INCOMPLETE;
    return { value: buf.toString("utf8", next, next + n), end: next + n + 2 };
  }
  if (type === "*") {
    const n = Number(line);
    if (n < 0) return { value: null, end: next };
    const out: Reply[] = [];
    let at = next;
    for (let i = 0; i < n; i++) {
      const r = parse(buf, at);
      out.push(r.value);
      at = r.end;
    }
    return { value: out, end: at };
  }
  throw new Error(`bad RESP type byte ${JSON.stringify(type)}`);
}

export function encode(argv: string[]): Buffer {
  const parts: Buffer[] = [Buffer.from(`*${argv.length}\r\n`)];
  for (const a of argv) {
    const b = Buffer.from(a, "utf8");
    parts.push(Buffer.from(`$${b.length}\r\n`), b, Buffer.from("\r\n"));
  }
  return Buffer.concat(parts);
}

export interface RedisConnectOptions {
  stream: Duplex;
  user?: string;
  password: string;
  db: number;
  tls: boolean;
  servername?: string;
}

export class RedisSession {
  private stream: Duplex;
  private buf: Buffer = Buffer.alloc(0);
  private wait: { ok: (r: Reply) => void; fail: (e: Error) => void } | undefined;
  private failure: Error | undefined;

  constructor(stream: Duplex) {
    this.stream = stream;
    stream.on("data", (d: Buffer) => {
      this.buf = this.buf.length ? Buffer.concat([this.buf, d]) : d;
      if (this.buf.length > MAX_REPLY) {
        this.fail(new Error(`reply larger than ${MAX_REPLY / 1024 / 1024}MB; narrow the command`));
        this.destroy();
        return;
      }
      this.pump();
    });
    const closed = () => this.fail(new Error("connection closed by the server"));
    stream.on("end", closed);
    stream.on("close", closed);
    stream.on("error", (e: Error) => this.fail(e));
  }

  private fail(e: Error) {
    if (!this.failure) this.failure = e;
    const w = this.wait;
    this.wait = undefined;
    w?.fail(e);
  }

  private pump() {
    if (!this.wait) return;
    let r: { value: Reply; end: number };
    try {
      r = parse(this.buf, 0);
    } catch (e) {
      if (e === INCOMPLETE) return;
      this.fail(e as Error);
      return;
    }
    this.buf = this.buf.subarray(r.end);
    const w = this.wait;
    this.wait = undefined;
    w.ok(r.value);
  }

  /** 发一条命令等回复；Redis 回的错误不抛，原样回 RedisError（调用方决定怎么说） */
  call(argv: string[]): Promise<Reply> {
    if (this.failure) return Promise.reject(this.failure);
    const p = new Promise<Reply>((ok, fail) => {
      this.wait = { ok, fail };
    });
    this.stream.write(encode(argv));
    this.pump();
    return p;
  }

  /** 发一条命令；Redis 回错误就抛 */
  async must(argv: string[]): Promise<Reply> {
    const r = await this.call(argv);
    if (r instanceof RedisError) throw r;
    return r;
  }

  close() {
    this.stream.end(encode(["QUIT"]));
    this.destroy();
  }

  destroy() {
    this.stream.destroy();
  }
}

export async function redisConnect(o: RedisConnectOptions): Promise<RedisSession> {
  let stream = o.stream;
  if (o.tls) {
    // 自建的 Redis 证书多是自签：只加密、不验证 CA（和 MySQL 那边一致）
    const s = tls.connect({ socket: stream, rejectUnauthorized: false, ...(o.servername ? { servername: o.servername } : {}) });
    await new Promise<void>((ok, fail) => {
      s.once("secureConnect", () => ok());
      s.once("error", fail);
    });
    stream = s;
  }
  const r = new RedisSession(stream);
  try {
    if (o.password || o.user) {
      const auth = await r.call(o.user ? ["AUTH", o.user, o.password] : ["AUTH", o.password]);
      if (auth instanceof RedisError) throw new Error(`Redis authentication failed: ${auth.message}`);
    }
    if (o.db) await r.must(["SELECT", String(o.db)]);
    return r;
  } catch (e) {
    r.destroy();
    throw e;
  }
}

/** 把回复画成给 AI 看的文字：数组一行一个，嵌套缩进 */
export function formatReply(r: Reply, indent = ""): string {
  if (r === null) return `${indent}(nil)`;
  if (r instanceof RedisError) return `${indent}(error) ${r.message}`;
  if (typeof r === "number") return `${indent}(integer) ${r}`;
  if (typeof r === "string") return `${indent}${r}`;
  if (r.length === 0) return `${indent}(empty array)`;
  return r.map((v, i) => (Array.isArray(v) ? `${indent}${i + 1})\n${formatReply(v, `${indent}   `)}` : `${indent}${i + 1}) ${formatReply(v)}`)).join("\n");
}

/** 操作也拦的命令（adr-032 §5.4）：会出大事的、和一问一答对不上的 */
const BLOCKED = new Set([
  "FLUSHALL", "FLUSHDB", "SHUTDOWN", "DEBUG", "REPLICAOF", "SLAVEOF", "FAILOVER", "MODULE",
  "MONITOR", "SUBSCRIBE", "PSUBSCRIBE", "SSUBSCRIBE", "SYNC", "PSYNC", "BLPOP", "BRPOP", "BLMOVE",
  "BRPOPLPUSH", "BZPOPMIN", "BZPOPMAX", "BLMPOP", "BZMPOP", "WAIT", "WAITAOF", "QUIT", "RESET", "HELLO", "AUTH", "SELECT",
  // 脚本里能调上面任何一条被拦的命令（EVAL "return redis.call('FLUSHALL')"）：整类拦掉
  "EVAL", "EVAL_RO", "EVALSHA", "EVALSHA_RO", "FCALL", "FCALL_RO",
  // 整库对调、把键搬到别的实例、整库遍历卡住服务（用 redis_scan）
  "SWAPDB", "MIGRATE", "KEYS",
]);
const BLOCKED_SUB: Record<string, string[]> = {
  CONFIG: ["SET", "REWRITE", "RESETSTAT"],
  ACL: ["SETUSER", "DELUSER", "SAVE", "LOAD"],
  CLUSTER: ["RESET", "FAILOVER", "FORGET", "FLUSHSLOTS", "DELSLOTS", "SETSLOT"],
  CLIENT: ["KILL", "PAUSE", "NO-EVICT"],
  SCRIPT: ["FLUSH", "LOAD", "KILL"],
  FUNCTION: ["FLUSH", "DELETE", "RESTORE", "LOAD"],
};

export function blockedCommand(argv: string[]): string | undefined {
  const cmd = (argv[0] ?? "").toUpperCase();
  if (BLOCKED.has(cmd)) return `${cmd} is blocked by the plugin even in operate mode`;
  if (cmd === "XREAD" || cmd === "XREADGROUP") {
    if (argv.some((a) => a.toUpperCase() === "BLOCK")) return `${cmd} BLOCK waits forever; drop BLOCK`;
  }
  const sub = (argv[1] ?? "").toUpperCase();
  if (BLOCKED_SUB[cmd]?.includes(sub)) return `${cmd} ${sub} is blocked by the plugin even in operate mode`;
  return undefined;
}
