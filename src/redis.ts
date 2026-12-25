/**
 * 自己写的 Redis 客户端（RESP2，插件零依赖，adr-032 §3）：一问一答，不做订阅、不做流水线。
 * 回复超过上限就丢掉这条连接，不把一个大键整个读进内存。对面发来的每个字节都当不可信。
 */
import { isUtf8 } from "node:buffer";
import type { Duplex } from "node:stream";
import tls from "node:tls";

export class RedisError extends Error {}

export type Reply = string | number | null | Reply[] | RedisError;

export const MAX_REPLY = 8 * 1024 * 1024;
/** 连上端口后，TLS + AUTH + PING + SELECT 最多等这么久 */
export const REDIS_HANDSHAKE_TIMEOUT_MS = 10000;

/** 长度、个数：只认十进制整数。`$abc` 这种算坏回复，不能当成 NaN 让缓冲区永远不往前走 */
function count(buf: Buffer, from: number, to: number): number {
  const text = buf.toString("latin1", from, to);
  if (!/^-?\d{1,15}$/.test(text)) throw new Error(`bad RESP length ${JSON.stringify(text.slice(0, 20))} (is this really Redis?)`);
  const n = Number(text);
  // 自己说有这么长 / 这么多个：不用等它真发过来再拒绝
  if (n > MAX_REPLY) throw new Error(`reply larger than ${MAX_REPLY / 1024 / 1024}MB; narrow the command`);
  return n;
}

/** 扫到哪儿了：at 是下一个还没看的字节，need 是还差几个回复没看完 */
export interface Scan {
  at: number;
  need: number;
}

/**
 * 只数长度、不建字符串，接着上次的位置看 buf 里够不够一个完整回复。够了回 true（scan.at 是它的结束位置）。
 * 每来一块就从头整个解析一遍的话，一个 8MB 的数组要解析一百多遍，每遍都把所有元素转成字符串。
 */
export function scanReply(buf: Buffer, len: number, scan: Scan): boolean {
  while (scan.need > 0) {
    const nl = buf.indexOf("\r\n", scan.at);
    if (nl < 0 || nl + 2 > len) return false;
    const type = buf[scan.at];
    if (type === 0x24) {
      const n = count(buf, scan.at + 1, nl);
      const end = n < 0 ? nl + 2 : nl + 2 + n + 2;
      if (end > len) return false;
      scan.at = end;
    } else if (type === 0x2a) {
      const n = count(buf, scan.at + 1, nl);
      if (n > 0) scan.need += n;
      scan.at = nl + 2;
    } else if (type === 0x2b || type === 0x2d || type === 0x3a) scan.at = nl + 2;
    else throw new Error(`bad RESP type byte ${JSON.stringify(String.fromCharCode(type ?? 0))} (is this really Redis?)`);
    scan.need--;
  }
  return true;
}

/** 末尾是不是半个 UTF-8 字符（开头字节后面的接续字节没到齐）：是的话回这半个字占几个字节 */
function halfChar(b: Buffer): number {
  for (let k = 1; k <= 3 && k <= b.length; k++) {
    const c = b[b.length - k] as number;
    if ((c & 0xc0) === 0x80) continue; // 接续字节，再往前找开头
    const needs = c >= 0xf0 ? 4 : c >= 0xe0 ? 3 : c >= 0xc2 ? 2 : 0;
    return needs > k ? k : 0;
  }
  return 0;
}

/** 一个值里的字节：不是合法 UTF-8 的（msgpack、protobuf、压缩过的）说明是二进制、给开头一截十六进制，不打一串 � */
function text(buf: Buffer, from: number, to: number): string {
  const b = buf.subarray(from, to);
  if (isUtf8(b)) return b.toString("utf8");
  // 只取了一段（GETRANGE 0 4095）时，末尾可能正好切在一个多字节字符中间：去掉那半个字，前面的照常是文字
  const cut = halfChar(b);
  if (cut > 0 && isUtf8(b.subarray(0, b.length - cut))) return b.toString("utf8", 0, b.length - cut);
  return `(binary, ${b.length} bytes) 0x${b.subarray(0, 64).toString("hex")}${b.length > 64 ? "…" : ""}`;
}

/** 从 buf 的 pos 处解析一个已经确认完整的回复 */
export function parseReply(buf: Buffer, pos: number): { value: Reply; end: number } {
  const nl = buf.indexOf("\r\n", pos);
  if (nl < 0) throw new Error("incomplete RESP reply");
  const type = buf[pos];
  const next = nl + 2;
  if (type === 0x2b) return { value: buf.toString("utf8", pos + 1, nl), end: next };
  if (type === 0x2d) return { value: new RedisError(buf.toString("utf8", pos + 1, nl)), end: next };
  if (type === 0x3a) {
    // 超过 2^53 的计数器转成数字会失真：留着原来的字
    const line = buf.toString("latin1", pos + 1, nl);
    const n = Number(line);
    return { value: Number.isSafeInteger(n) ? n : line, end: next };
  }
  if (type === 0x24) {
    const n = count(buf, pos + 1, nl);
    if (n < 0) return { value: null, end: next };
    return { value: text(buf, next, next + n), end: next + n + 2 };
  }
  if (type === 0x2a) {
    const n = count(buf, pos + 1, nl);
    if (n < 0) return { value: null, end: next };
    const out: Reply[] = [];
    let at = next;
    for (let i = 0; i < n; i++) {
      const r = parseReply(buf, at);
      out.push(r.value);
      at = r.end;
    }
    return { value: out, end: at };
  }
  throw new Error(`bad RESP type byte ${JSON.stringify(String.fromCharCode(type ?? 0))}`);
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
  /** TLS + 认证的时限（毫秒），默认 REDIS_HANDSHAKE_TIMEOUT_MS */
  timeoutMs?: number;
}

export class RedisSession {
  private stream: Duplex;
  /** 收到的字节：容量翻倍着长，不是每来一块就整个重拼 */
  private buf: Buffer = Buffer.allocUnsafe(4096);
  private len = 0;
  private scan: Scan = { at: 0, need: 1 };
  private wait: { ok: (r: Reply) => void; fail: (e: Error) => void } | undefined;
  private failure: Error | undefined;

  constructor(stream: Duplex) {
    this.stream = stream;
    stream.on("data", (d: Buffer) => {
      if (this.len + d.length > MAX_REPLY) {
        this.fail(new Error(`reply larger than ${MAX_REPLY / 1024 / 1024}MB; narrow the command`));
        this.destroy();
        return;
      }
      if (this.len + d.length > this.buf.length) {
        const grown = Buffer.allocUnsafe(Math.max(this.buf.length * 2, this.len + d.length));
        this.buf.copy(grown, 0, 0, this.len);
        this.buf = grown;
      }
      d.copy(this.buf, this.len);
      this.len += d.length;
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
    let value: Reply;
    try {
      if (!scanReply(this.buf, this.len, this.scan)) return;
      value = parseReply(this.buf, 0).value;
    } catch (e) {
      // 坏回复之后读到哪儿了说不清：这条连接不能再用
      this.fail(e as Error);
      this.destroy();
      return;
    }
    const end = this.scan.at;
    this.buf.copy(this.buf, 0, end, this.len);
    this.len -= end;
    this.scan = { at: 0, need: 1 };
    const w = this.wait;
    this.wait = undefined;
    w.ok(value);
  }

  /** 发一条命令等回复；Redis 回的错误不抛，原样回 RedisError（调用方决定怎么说） */
  call(argv: string[]): Promise<Reply> {
    if (this.failure) return Promise.reject(this.failure);
    // 一问一答：上一条还没回就发下一条，回复就对不上号了
    if (this.wait) return Promise.reject(new Error("another Redis command is still waiting for its reply on this connection"));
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
    if (this.stream.destroyed) return;
    this.fail(new Error("connection closed"));
    this.stream.end(encode(["QUIT"]));
    const hard = setTimeout(() => this.stream.destroy(), 300);
    hard.unref();
    this.stream.once("close", () => clearTimeout(hard));
  }

  destroy() {
    this.stream.destroy();
  }
}

/** TLS、认证、探一下、选库，整个过程有时限；失败时把底下的流关掉 */
export async function redisConnect(o: RedisConnectOptions): Promise<RedisSession> {
  const ms = o.timeoutMs ?? REDIS_HANDSHAKE_TIMEOUT_MS;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let current: Duplex = o.stream;
  const late = new Promise<never>((_ok, fail) => {
    timer = setTimeout(
      () => fail(new Error(`the port answered, but Redis did not reply within ${Math.round(ms / 100) / 10}s. Is it really Redis on that port, and does it expect TLS (or not)?`)),
      ms,
    );
  });
  const hello = async (): Promise<RedisSession> => {
    if (o.tls) {
      // 自建的 Redis 证书多是自签：只加密、不验证 CA（和 MySQL 那边一致）
      const s = tls.connect({ socket: o.stream, rejectUnauthorized: false, ...(o.servername ? { servername: o.servername } : {}) });
      current = s;
      const gone = () => s.destroy(new Error("connection closed during the TLS handshake"));
      o.stream.once("close", gone);
      await new Promise<void>((ok, fail) => {
        s.once("secureConnect", () => ok());
        s.once("error", fail);
      });
      o.stream.off("close", gone);
    }
    const r = new RedisSession(current);
    if (o.password || o.user) {
      const auth = await r.call(o.user ? ["AUTH", o.user, o.password] : ["AUTH", o.password]);
      if (auth instanceof RedisError) throw new Error(`Redis authentication failed: ${auth.message}`);
    }
    // 探一下：对面真是 Redis、认证也够了。读用户不一定有 PING 的权限（NOPERM），那也说明这两样都成立
    const pong = await r.call(["PING"]);
    if (pong instanceof RedisError && /^(NOAUTH|WRONGPASS)/i.test(pong.message))
      throw new Error(`this Redis requires a password${o.password ? " and the stored one was not accepted" : ", and none is stored for this connection"}: ${pong.message}`);
    if (o.db) await r.must(["SELECT", String(o.db)]);
    return r;
  };
  try {
    return await Promise.race([hello(), late]);
  } catch (e) {
    current.destroy();
    o.stream.destroy();
    throw e;
  } finally {
    clearTimeout(timer);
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

/** 操作也拦的命令（adr-032 §5.4）：会出大事的、和一问一答对不上的。redis_command 可以被主人设成「总是允许」，这张表是唯一的闸 */
const BLOCKED = new Set([
  "FLUSHALL", "FLUSHDB", "SHUTDOWN", "DEBUG", "REPLICAOF", "SLAVEOF", "FAILOVER", "MODULE",
  "MONITOR", "SUBSCRIBE", "PSUBSCRIBE", "SSUBSCRIBE", "SYNC", "PSYNC", "BLPOP", "BRPOP", "BLMOVE",
  "BRPOPLPUSH", "BZPOPMIN", "BZPOPMAX", "BLMPOP", "BZMPOP", "WAIT", "WAITAOF", "QUIT", "RESET", "HELLO", "AUTH", "SELECT",
  // 脚本里能调上面任何一条被拦的命令（EVAL "return redis.call('FLUSHALL')"）：整类拦掉
  "EVAL", "EVAL_RO", "EVALSHA", "EVALSHA_RO", "FCALL", "FCALL_RO",
  // 整库对调、把键搬到别的实例、整库遍历卡住服务（用 redis_scan）
  "SWAPDB", "MIGRATE", "KEYS",
  // 同步落盘把整个实例卡住；复制、调试用的内部命令；拿序列化的内容直接盖一个键
  "SAVE", "BGSAVE", "BGREWRITEAOF", "REPLCONF", "PFDEBUG", "PFSELFTEST", "RESTORE", "RESTORE-ASKING",
  // 一次调用一条连接：事务排了队也不会执行
  "MULTI", "EXEC", "DISCARD", "WATCH", "UNWATCH",
  // RediSearch：连索引带文档一起删
  "FT.DROPINDEX", "FT.DROP",
]);
const BLOCKED_SUB: Record<string, string[]> = {
  CONFIG: ["SET", "REWRITE", "RESETSTAT"],
  ACL: ["SETUSER", "DELUSER", "SAVE", "LOAD"],
  SCRIPT: ["FLUSH", "LOAD", "KILL", "DEBUG"],
  FUNCTION: ["FLUSH", "DELETE", "RESTORE", "LOAD", "KILL"],
  SLOWLOG: ["RESET"],
  LATENCY: ["RESET"],
  MEMORY: ["PURGE"],
};
/** 这几条命令的子命令五花八门、新版本还在加（CLUSTER DELSLOTSRANGE、CLIENT REPLY OFF）：只认读的，别的一律拦 */
const ALLOWED_SUB: Record<string, string[]> = {
  CLUSTER: ["INFO", "NODES", "SLOTS", "SHARDS", "MYID", "MYSHARDID", "KEYSLOT", "COUNTKEYSINSLOT", "GETKEYSINSLOT", "COUNT-FAILURE-REPORTS", "LINKS", "REPLICAS", "SLAVES", "HELP"],
  CLIENT: ["LIST", "INFO", "ID", "GETNAME", "GETREDIR", "TRACKINGINFO", "HELP"],
  SENTINEL: ["MASTERS", "MASTER", "REPLICAS", "SLAVES", "SENTINELS", "GET-MASTER-ADDR-BY-NAME", "CKQUORUM", "MYID", "HELP"],
};
/** SETRANGE / SETBIT 的偏移量多大就分配多大：一条命令能要走 512MB。超过 64MB 的不放 */
const MAX_OFFSET_BYTES = 64 * 1024 * 1024;

export function blockedCommand(argv: string[]): string | undefined {
  const cmd = (argv[0] ?? "").toUpperCase();
  const sub = (argv[1] ?? "").toUpperCase();
  const no = (what: string) => `${what} is blocked by the plugin even in operate mode`;
  if (BLOCKED.has(cmd)) return no(cmd);
  if (cmd === "XREAD" || cmd === "XREADGROUP") {
    if (argv.some((a) => a.toUpperCase() === "BLOCK")) return `${cmd} BLOCK waits forever; drop BLOCK`;
  }
  if (BLOCKED_SUB[cmd]?.includes(sub)) return no(`${cmd} ${sub}`);
  if (Object.hasOwn(ALLOWED_SUB, cmd) && !ALLOWED_SUB[cmd]?.includes(sub)) return `${no(`${cmd} ${sub}`.trim())}; only ${cmd} ${ALLOWED_SUB[cmd]?.join(" / ")} are allowed`;
  if (cmd === "ACL" && sub === "LOG" && (argv[2] ?? "").toUpperCase() === "RESET") return no("ACL LOG RESET");
  if (cmd === "SETRANGE" || cmd === "SETBIT") {
    const offset = Number(argv[2]);
    const limit = cmd === "SETBIT" ? MAX_OFFSET_BYTES * 8 : MAX_OFFSET_BYTES;
    if (!Number.isFinite(offset) || offset > limit) return `${cmd} with an offset over ${MAX_OFFSET_BYTES / 1048576}MB is blocked (it allocates that much memory in one go)`;
  }
  return undefined;
}

const SECRET_CONFIG = /pass|auth/i;
const HASH = /#?\b[0-9a-f]{64}\b/gi;

/**
 * 回复里的密码不带回给 AI、不进调用记录：CONFIG GET 的 requirepass / masterauth / 各种 *-pass，
 * ACL LIST / GETUSER 里的密码哈希。
 */
export function maskRedisReply(argv: string[], r: Reply): Reply {
  const cmd = (argv[0] ?? "").toUpperCase();
  const sub = (argv[1] ?? "").toUpperCase();
  if (cmd === "CONFIG" && sub === "GET" && Array.isArray(r))
    return r.map((v, i) => (i % 2 === 1 && typeof v === "string" && v !== "" && typeof r[i - 1] === "string" && SECRET_CONFIG.test(r[i - 1] as string) ? "(hidden)" : v));
  if (cmd === "ACL") {
    const mask = (v: Reply): Reply => (typeof v === "string" ? v.replace(HASH, "#(hidden)") : Array.isArray(v) ? v.map(mask) : v);
    return mask(r);
  }
  return r;
}
