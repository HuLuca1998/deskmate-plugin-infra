/**
 * Redis 协议这一层的单测：RESP 的解析（半包、嵌套、空值、坏长度、超大）、连接时的认证和时限、
 * 操作模式的拦截表、回复里的密码打码。对面是内存里的假 Redis，不连任何真实例。
 */
import assert from "node:assert/strict";
import { duplexPair } from "node:stream";
import test from "node:test";
import { blockedCommand, encode, formatReply, MAX_REPLY, maskRedisReply, parseReply, RedisError, RedisSession, redisConnect, type Reply, scanReply } from "./redis.ts";
import { arr, bulk, err, int, list, NIL, OK, PONG, serveRedis } from "./testing/fake-redis.ts";

const within = <T>(p: Promise<T>, ms = 3000): Promise<T> =>
  Promise.race([
    p,
    new Promise<never>((_ok, fail) => {
      const t = setTimeout(() => fail(new Error(`still pending after ${ms}ms`)), ms);
      t.unref();
    }),
  ]);
const tick = (ms = 20) => new Promise((r) => setTimeout(r, ms));

/** 一条会话和它对面：feed 往客户端喂原始字节 */
function session() {
  const [client, server] = duplexPair();
  server.on("error", () => {});
  server.resume();
  return { s: new RedisSession(client), client, feed: (b: string | Buffer) => server.write(b) };
}
const parse = (raw: string | Buffer): Reply => {
  const b = Buffer.from(raw);
  assert.equal(scanReply(b, b.length, { at: 0, need: 1 }), true, "完整的回复");
  return parseReply(b, 0).value;
};

test("RESP：各种类型、空值、嵌套；超过 2^53 的整数不失真；二进制的值不打成一串 �", () => {
  assert.equal(parse("+OK\r\n"), "OK");
  assert.equal(parse(":42\r\n"), 42);
  assert.equal(parse(":-7\r\n"), -7);
  assert.equal(parse(":9007199254740993\r\n"), "9007199254740993", "转成数字会变成 …992");
  assert.equal(parse("$5\r\nhello\r\n"), "hello");
  assert.equal(parse("$0\r\n\r\n"), "");
  assert.equal(parse("$-1\r\n"), null);
  assert.equal(parse("*-1\r\n"), null);
  assert.deepEqual(parse("*0\r\n"), []);
  assert.deepEqual(parse("*3\r\n$1\r\na\r\n*2\r\n:1\r\n$-1\r\n+x\r\n"), ["a", [1, null], "x"]);
  assert.equal(parse("$6\r\n张三\r\n"), "张三");
  const e = parse("-NOPERM no permissions\r\n");
  assert.ok(e instanceof RedisError);
  assert.equal(e.message, "NOPERM no permissions");
  // 值里自己带着 \r\n 的
  assert.equal(parse("$4\r\na\r\nb\r\n"), "a\r\nb");
  const bin = parse(bulk(Buffer.from([0x82, 0xa1, 0x61, 0x01, 0xff, 0xfe])));
  assert.equal(bin, "(binary, 6 bytes) 0x82a16101fffe");
  assert.match(String(parse(bulk(Buffer.alloc(200, 0xff)))), /^\(binary, 200 bytes\) 0x(ff){64}…$/);
  assert.equal(formatReply(["a", [1, null], new RedisError("boom")]), "1) a\n2)\n   1) (integer) 1\n   2) (nil)\n3) (error) boom");
  assert.equal(formatReply([]), "(empty array)");
});

test("RESP：不完整的等着；坏的类型字节、不是数字的长度是错，不是「永远不完整」", () => {
  const incomplete = (raw: string) => {
    const b = Buffer.from(raw);
    return scanReply(b, b.length, { at: 0, need: 1 });
  };
  for (const part of ["", "+OK", "+OK\r", "$5\r\nhel", "$5\r\nhello", "$5\r\nhello\r", "*2\r\n$1\r\na\r\n", "*2\r\n$1\r\na\r\n$1\r\n"]) assert.equal(incomplete(part), false, JSON.stringify(part));
  assert.throws(() => incomplete("$abc\r\nxxx\r\n"), /bad RESP length "abc"/);
  assert.throws(() => incomplete("*1e3\r\n"), /bad RESP length/);
  assert.throws(() => incomplete("$ 5\r\nhello\r\n"), /bad RESP length/);
  assert.throws(() => incomplete("HTTP/1.1 400 Bad Request\r\n\r\n"), /bad RESP type byte "H" \(is this really Redis\?\)/);
  assert.throws(() => incomplete(`$${MAX_REPLY + 1}\r\n`), /reply larger than 8MB/);
  assert.throws(() => incomplete("*99999999999\r\n"), /reply larger than 8MB/);
});

test("会话：一个字节一个字节到、两条回复挤在一块到，都读得对；上一条没回完不许发下一条", async () => {
  const a = session();
  const p = a.s.call(["LRANGE", "k", "0", "-1"]);
  for (const byte of Buffer.from("*2\r\n$3\r\nfoo\r\n$3\r\nbar\r\n")) {
    a.feed(Buffer.from([byte]));
    await new Promise((r) => setImmediate(r));
  }
  assert.deepEqual(await p, ["foo", "bar"]);
  const b = session();
  const first = b.s.call(["GET", "a"]);
  b.feed("$1\r\nx\r\n$1\r\ny\r\n");
  assert.equal(await first, "x");
  assert.equal(await b.s.call(["GET", "b"]), "y", "多出来的那条留给下一次");
  const c = session();
  const waiting = c.s.call(["GET", "a"]);
  await assert.rejects(c.s.call(["GET", "b"]), /still waiting for its reply/);
  c.feed("$1\r\nz\r\n");
  assert.equal(await waiting, "z");
});

test("大回复只解析一遍：十万个元素分一千多块到，不是每来一块就从头把所有元素转一遍字符串", async () => {
  const n = 100_000;
  const whole = list(Array.from({ length: n }, (_, i) => `k${i}`));
  const { s, feed } = session();
  const realToString = Buffer.prototype.toString;
  let calls = 0;
  Buffer.prototype.toString = function (this: Buffer, ...args: unknown[]) {
    calls++;
    return realToString.apply(this, args as []);
  } as typeof Buffer.prototype.toString;
  try {
    const p = s.call(["LRANGE", "k", "0", "-1"]);
    for (let off = 0; off < whole.length; off += 1024) {
      feed(whole.subarray(off, off + 1024));
      if (off % (64 * 1024) === 0) await new Promise((r) => setImmediate(r));
    }
    const v = await within(p, 20000);
    assert.ok(Array.isArray(v) && v.length === n && v[n - 1] === `k${n - 1}`);
  } finally {
    Buffer.prototype.toString = realToString;
  }
  // 数长度一次、解析一次：每个元素两三次；每来一块重解析的话是上亿次
  assert.ok(calls < n * 5, `toString 调了 ${calls} 次`);
});

test("回复超过 8MB、坏回复：这条连接断开，等着的那次调用拿到说得清的错", async () => {
  const a = session();
  const p = a.s.call(["GET", "big"]);
  a.feed(`$${7 * 1024 * 1024}\r\n`);
  for (let i = 0; i < 9; i++) a.feed(Buffer.alloc(1024 * 1024, 1));
  await assert.rejects(within(p), /reply larger than 8MB; narrow the command/);
  await tick();
  assert.equal(a.client.destroyed, true);
  await assert.rejects(a.s.call(["PING"]), /reply larger than 8MB/);
  const b = session();
  const q = b.s.call(["GET", "x"]);
  b.feed("$abc\r\nxxx\r\n");
  await assert.rejects(within(q), /bad RESP length/);
  await tick();
  assert.equal(b.client.destroyed, true);
});

test("连接：带账号密码先 AUTH，再探一下、选库；密码不对、没填密码、对面不是 Redis、不说话，各有各的说法", async () => {
  const open = (handler: (argv: string[]) => string | Buffer | undefined, o: { user?: string; password?: string; db?: number; timeoutMs?: number } = {}) => {
    const [client, server] = duplexPair();
    const seen: string[][] = [];
    serveRedis(server, (argv) => {
      seen.push(argv);
      return handler(argv);
    });
    return { seen, client, done: redisConnect({ stream: client, password: o.password ?? "", db: o.db ?? 0, tls: false, timeoutMs: o.timeoutMs ?? 2000, ...(o.user ? { user: o.user } : {}) }) };
  };
  const fine = (argv: string[]) => (argv[0] === "PING" ? PONG : OK);
  const a = open(fine, { user: "ro", password: "pw", db: 3 });
  await a.done;
  assert.deepEqual(a.seen, [["AUTH", "ro", "pw"], ["PING"], ["SELECT", "3"]]);
  const b = open(fine, { password: "pw" });
  await b.done;
  assert.deepEqual(b.seen, [["AUTH", "pw"], ["PING"]]);
  // 密码不对
  const c = open((argv) => (argv[0] === "AUTH" ? err("WRONGPASS invalid username-password pair or user is disabled.") : PONG), { password: "bad" });
  await assert.rejects(c.done, /Redis authentication failed: WRONGPASS/);
  assert.equal(c.client.destroyed, true);
  // 要密码而连接没填
  const d = open(() => err("NOAUTH Authentication required."));
  await assert.rejects(d.done, /requires a password, and none is stored for this connection: NOAUTH/);
  // 读用户没有 PING 的权限：照样算连上了
  const e = open((argv) => (argv[0] === "PING" ? err("NOPERM this user has no permissions to run the 'ping' command") : OK), { user: "ro", password: "pw" });
  await e.done;
  // 选库失败
  const f = open((argv) => (argv[0] === "SELECT" ? err("ERR DB index is out of range") : argv[0] === "PING" ? PONG : OK), { db: 99 });
  await assert.rejects(f.done, /DB index is out of range/);
  // 对面是 HTTP
  const g = open(() => "HTTP/1.1 400 Bad Request\r\n\r\n");
  await assert.rejects(g.done, /is this really Redis/);
  // 一句话不回
  const at = Date.now();
  const h = open(() => undefined, { timeoutMs: 120 });
  await assert.rejects(within(h.done), /Redis did not reply within 0\.1s\. Is it really Redis/);
  assert.ok(Date.now() - at < 2000);
  assert.equal(h.client.destroyed, true);
});

test("操作模式的拦截表：审查列的每一条都拦；读的子命令和普通写照常", () => {
  for (const bad of [
    ["SAVE"],
    ["BGSAVE"],
    ["BGREWRITEAOF"],
    ["CLIENT", "REPLY", "OFF"],
    ["CLUSTER", "DELSLOTSRANGE", "0", "16383"],
    ["CLUSTER", "MEET", "10.0.0.9", "6379"],
    ["CLUSTER", "REPLICATE", "abc"],
    ["CLUSTER", "ADDSLOTS", "1"],
    ["CLUSTER", "BUMPEPOCH"],
    ["cluster", "delslots", "1"],
    ["RESTORE", "k", "0", "x", "REPLACE"],
    ["SLOWLOG", "RESET"],
    ["LATENCY", "RESET"],
    ["ACL", "LOG", "RESET"],
    ["REPLCONF", "listening-port", "1"],
    ["PFDEBUG", "GETREG", "k"],
    ["MEMORY", "PURGE"],
    ["FUNCTION", "KILL"],
    ["FT.DROPINDEX", "idx", "DD"],
    ["SETRANGE", "k", "536870911", "x"],
    ["SETBIT", "k", "4294967295", "1"],
    ["SETRANGE", "k", "nan", "x"],
    // 自己补的：只认读的子命令、事务、哨兵
    ["CLIENT", "UNPAUSE"],
    ["CLIENT", "UNBLOCK", "5"],
    ["CLIENT", "SETNAME", "x"],
    ["CLIENT"],
    ["CLUSTER", "SOMETHING-NEW"],
    ["SENTINEL", "FAILOVER", "mymaster"],
    ["SENTINEL", "REMOVE", "mymaster"],
    ["MULTI"],
    ["EXEC"],
    ["SCRIPT", "DEBUG", "YES"],
    ["RESTORE-ASKING", "k", "0", "x"],
  ])
    assert.ok(blockedCommand(bad), `${bad.join(" ")} 应该拦`);
  for (const ok of [
    ["CLUSTER", "INFO"],
    ["CLUSTER", "NODES"],
    ["cluster", "keyslot", "k"],
    ["CLIENT", "LIST"],
    ["CLIENT", "INFO"],
    ["SENTINEL", "MASTERS"],
    ["SLOWLOG", "GET", "10"],
    ["LATENCY", "LATEST"],
    ["MEMORY", "USAGE", "k"],
    ["ACL", "LOG"],
    ["ACL", "LIST"],
    ["FUNCTION", "LIST"],
    ["SETRANGE", "k", "10", "x"],
    ["SETBIT", "k", "100000000", "1"],
    ["DEL", "k"],
    ["EXPIRE", "k", "60"],
    ["XADD", "s", "*", "f", "v"],
  ])
    assert.equal(blockedCommand(ok), undefined, ok.join(" "));
});

test("回复里的密码打码：CONFIG GET 的 requirepass / masterauth，ACL LIST / GETUSER 的密码哈希", () => {
  assert.deepEqual(maskRedisReply(["CONFIG", "GET", "requirepass"], ["requirepass", "s3cret"]), ["requirepass", "(hidden)"]);
  assert.deepEqual(
    maskRedisReply(["config", "get", "*"], ["maxmemory", "0", "masterauth", "m-pass", "requirepass", "", "tls-key-file-pass", "kp", "port", "6379"]),
    ["maxmemory", "0", "masterauth", "(hidden)", "requirepass", "", "tls-key-file-pass", "(hidden)", "port", "6379"],
  );
  const hash = "a".repeat(64);
  assert.deepEqual(maskRedisReply(["ACL", "LIST"], [`user default on #${hash} ~* &* +@all`, "user ro on nopass ~* +@read"]), ["user default on #(hidden) ~* &* +@all", "user ro on nopass ~* +@read"]);
  assert.deepEqual(maskRedisReply(["ACL", "GETUSER", "default"], ["flags", ["on"], "passwords", [hash], "commands", "+@all"]), ["flags", ["on"], "passwords", ["#(hidden)"], "commands", "+@all"]);
  // 别的命令的回复不动（哪怕长得像哈希）
  assert.deepEqual(maskRedisReply(["GET", "k"], hash), hash);
  assert.deepEqual(maskRedisReply(["CONFIG", "GET", "maxmemory"], ["maxmemory", "100"]), ["maxmemory", "100"]);
});

test("编码：参数按字节数写长度（中文、空串都对）", () => {
  assert.equal(encode(["SET", "键", ""]).toString(), "*3\r\n$3\r\nSET\r\n$3\r\n键\r\n$0\r\n\r\n");
  // 假服务器的帮手和客户端的解析是同一种写法
  assert.deepEqual(parse(arr([bulk("a"), int(5), NIL])), ["a", 5, null]);
});
