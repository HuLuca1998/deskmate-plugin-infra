/**
 * TLS 的「验证证书」这一档（MySQL、Redis 共用）：本机起假服务器、现生成证书（测试 CA 临时加进这个进程信任的 CA），不连任何真库。
 * 验的是：verify 验 CA 和名字，验不过什么都不发；require / prefer 照旧只加密，而且不因为证书碰巧验得过就多信一分。
 */
import assert from "node:assert/strict";
import { duplexPair } from "node:stream";
import tls from "node:tls";
import test from "node:test";
import { mysqlConnect } from "./mysql.ts";
import { CAP } from "./mysql-wire.ts";
import { redisConnect } from "./redis.ts";
import { readConn } from "./store.ts";
import { testCerts } from "./testing/certs.ts";
import { authSwitch, greeting, ok, pair, SERVER_CAPS, type Wire } from "./testing/fake-mysql.ts";
import { OK, PONG, serveRedis } from "./testing/fake-redis.ts";
import { Audit } from "./audit.ts";
import { type Env, openMysql, openRedis } from "./kit.ts";
import { ConnStore } from "./store.ts";
import { tlsOptions } from "./tls.ts";
import type { MysqlConn, RedisConn } from "./types.ts";

// 证书上的名字：db.test、localhost、127.0.0.1
const certs = testCerts(["db.test", "localhost"], ["127.0.0.1"]);
if (certs) tls.setDefaultCACertificates([...tls.getCACertificates("default"), certs.ca]);
const skip = certs ? false : "这台机器没有 openssl 命令，生成不了测试证书";
const tick = (ms = 30) => new Promise((r) => setTimeout(r, ms));
const base = { id: "c000000000001", createdAt: 0, now: 0 };

test("连接里的 tls 字段：MySQL 四档，Redis 三档（prefer 按 require 算）；不认识的当不加密；默认值不变", () => {
  const my = (v: unknown) => (readConn({ kind: "mysql", name: "x", host: "h", user: "u", ...(v === undefined ? {} : { tls: v }) }, base) as MysqlConn).tls;
  assert.deepEqual(["off", "prefer", "require", "verify"].map(my), ["off", "prefer", "require", "verify"]);
  assert.equal(my(undefined), "off", "默认值不变");
  assert.equal(my("VERIFY"), "off");
  assert.equal(my(true), "off");
  const rd = (v: unknown) => (readConn({ kind: "redis", name: "x", host: "h", ...(v === undefined ? {} : { tls: v }) }, base) as RedisConn).tls;
  assert.deepEqual(["off", "prefer", "require", "verify"].map(rd), ["off", "require", "require", "verify"]);
  assert.equal(rd(undefined), "off");
});

test("握 TLS 的参数：只有 verify 才验证书，名字照连接里填的主机来对；SNI 只给域名", () => {
  for (const mode of ["prefer", "require"] as const) {
    const o = tlsOptions(mode, "db.test");
    assert.equal(o.rejectUnauthorized, false, mode);
    assert.equal(o.checkServerIdentity, undefined);
    assert.equal(o.servername, "db.test");
  }
  const v = tlsOptions("verify", "db.test");
  assert.equal(v.rejectUnauthorized, true);
  assert.equal(v.servername, "db.test");
  assert.equal(typeof v.checkServerIdentity, "function");
  assert.equal(tlsOptions("verify", "10.0.0.5").servername, undefined, "IP 不当 SNI");
  assert.equal(tlsOptions("verify", "::1").servername, undefined);
});

/** 假 MySQL：声明支持 TLS，升级后把收到的包体记下来；after 决定登录包之后怎么回 */
function mysqlServer(key: string, cert: string, after: (server: Wire, seq: number, seen: Buffer[]) => Promise<void> | void = (s, seq) => void s.send(seq + 1, ok())) {
  const { client, server } = pair();
  const seen: Buffer[] = [];
  void (async () => {
    server.send(0, greeting({ caps: SERVER_CAPS | CAP.SSL }));
    const req = await server.read();
    if (!req) return;
    void server.startTls(key, cert).catch(() => {});
    const login = await server.read();
    if (!login) return;
    seen.push(login.payload);
    await after(server, login.seq, seen);
    for (let p = await server.read(); p; p = await server.read()) seen.push(p.payload);
  })();
  return { client, seen };
}
const connect = (s: { client: Parameters<typeof mysqlConnect>[0]["stream"] }, mode: "prefer" | "require" | "verify", host: string) =>
  mysqlConnect({ stream: s.client, user: "u", password: "hunter2-secret", tls: mode, host, timeoutMs: 3000 });

test("MySQL verify：CA 签的、名字对得上才连得上；这时服务器要明文密码可以给", { skip }, async () => {
  assert.ok(certs);
  const a = mysqlServer(certs.key, certs.cert);
  const s = await connect(a, "verify", "db.test");
  assert.equal(s.encrypted, true);
  assert.equal(s.verified, true);
  // 填的是 IP：对证书里的 IP
  assert.equal((await connect(mysqlServer(certs.key, certs.cert), "verify", "127.0.0.1")).verified, true);
  // 证书验过了，对面确实是那台服务器：mysql_clear_password 照给
  const b = mysqlServer(certs.key, certs.cert, async (server, seq, seen) => {
    server.send(seq + 1, authSwitch("mysql_clear_password"));
    const pw = await server.read();
    assert.ok(pw);
    seen.push(pw.payload);
    server.send(pw.seq + 1, ok());
  });
  await connect(b, "verify", "db.test");
  assert.deepEqual(b.seen.at(-1), Buffer.from("hunter2-secret\0"));
});

test("MySQL verify 验不过：自签的、名字对不上的、IP 不在证书里的，都停在握手，登录包都不发", { skip }, async () => {
  assert.ok(certs);
  const cases: [string, ReturnType<typeof mysqlServer>, string, RegExp][] = [
    ["自签证书", mysqlServer(certs.selfKey, certs.selfCert), "db.test", /TLS certificate check failed.*not signed by a CA this computer trusts/],
    ["名字对不上", mysqlServer(certs.key, certs.cert), "other.test", /TLS certificate check failed.*is not issued for "other\.test"/],
    // 没有 SNI 的时候不能随便拿个名字（localhost）去对：这张证书对 localhost 是有效的
    ["IP 不在证书里", mysqlServer(certs.key, certs.cert), "10.9.9.9", /TLS certificate check failed.*is not issued for "10\.9\.9\.9"/],
  ];
  for (const [what, srv, host, why] of cases) {
    await assert.rejects(connect(srv, "verify", host), why, what);
    await tick();
    assert.equal(srv.seen.length, 0, `${what}：验不过还是把登录包发了`);
    assert.equal(srv.client.destroyed, true, what);
  }
  // 服务器不支持 TLS
  const { client, server } = pair();
  server.send(0, greeting());
  await assert.rejects(mysqlConnect({ stream: client, user: "u", password: "pw", tls: "verify", host: "db.test", timeoutMs: 500 }), /does not support TLS/);
});

test("MySQL require / prefer 行为不变：自签证书照连；证书碰巧验得过也不算验过，明文密码不给", { skip }, async () => {
  assert.ok(certs);
  for (const mode of ["require", "prefer"] as const) {
    const self = await connect(mysqlServer(certs.selfKey, certs.selfCert), mode, "db.test");
    assert.equal(self.encrypted, true, mode);
    assert.equal(self.verified, false);
    // 名字对不上也照连（只加密）
    assert.equal((await connect(mysqlServer(certs.key, certs.cert), mode, "other.test")).encrypted, true);
    // CA 签的、名字也对：还是没验过（主人没选 verify）
    const good = await connect(mysqlServer(certs.key, certs.cert), mode, "db.test");
    assert.equal(good.verified, false, `${mode}：证书碰巧有效不等于主人要求验证`);
    const asks = mysqlServer(certs.key, certs.cert, (server, seq) => void server.send(seq + 1, authSwitch("mysql_clear_password")));
    await assert.rejects(connect(asks, mode, "db.test"), /was not verified, so it was not sent\. Set this connection's TLS to "verify"/);
    await tick();
    assert.ok(!Buffer.concat(asks.seen).includes("hunter2-secret"), `${mode}：明文密码发出去了`);
  }
});

/** 假 Redis：TLS 握上之后才开始答话 */
function redisServer(key: string, cert: string) {
  const [client, server] = duplexPair();
  const seen: string[][] = [];
  const secure = new tls.TLSSocket(server, { isServer: true, secureContext: tls.createSecureContext({ key, cert }) });
  secure.on("error", () => {});
  serveRedis(secure, (argv) => {
    seen.push(argv);
    return argv[0] === "PING" ? PONG : OK;
  });
  return { client, seen };
}

test("Redis：verify 验 CA 和名字，验不过 AUTH 不发；require 照旧只加密", { skip }, async () => {
  assert.ok(certs);
  const open = (s: ReturnType<typeof redisServer>, mode: "require" | "verify" | "prefer", host: string) =>
    redisConnect({ stream: s.client, password: "redis-secret", db: 0, tls: mode, host, timeoutMs: 3000 });
  const good = redisServer(certs.key, certs.cert);
  await open(good, "verify", "db.test");
  assert.deepEqual(good.seen, [["AUTH", "redis-secret"], ["PING"]]);
  await open(redisServer(certs.key, certs.cert), "verify", "127.0.0.1");
  for (const [what, srv, host, why] of [
    ["自签证书", redisServer(certs.selfKey, certs.selfCert), "db.test", /TLS certificate check failed.*not signed by a CA/],
    ["名字对不上", redisServer(certs.key, certs.cert), "other.test", /is not issued for "other\.test"/],
    ["IP 不在证书里", redisServer(certs.key, certs.cert), "10.9.9.9", /is not issued for "10\.9\.9\.9"/],
  ] as const) {
    await assert.rejects(open(srv, "verify", host), why, what);
    await tick();
    assert.deepEqual(srv.seen, [], `${what}：验不过还是把密码发了`);
    assert.equal(srv.client.destroyed, true, what);
  }
  // require / prefer：自签的、名字不对的照连
  for (const mode of ["require", "prefer"] as const) {
    const self = redisServer(certs.selfKey, certs.selfCert);
    await open(self, mode, "other.test");
    assert.deepEqual(self.seen[0], ["AUTH", "redis-secret"], mode);
  }
  // off：不握 TLS（对面在等 TLS，所以等不到回话）
  const plain = redisServer(certs.key, certs.cert);
  await assert.rejects(redisConnect({ stream: plain.client, password: "", db: 0, tls: "off", timeoutMs: 150 }), /did not reply within/);
});

test("工具开连接时把连接里填的档位和主机带到握手：verify 的连接对着名字不对的证书连不上，对的连得上", { skip }, async () => {
  assert.ok(certs);
  const fs = await import("node:fs");
  const os = await import("node:os");
  const path = await import("node:path");
  const store = new ConnStore({ write: async () => {} }, { get: async () => "pw", set: async () => {}, keys: async () => [] });
  let next: { client: import("node:stream").Duplex } | undefined;
  const env: Env = {
    store,
    audit: new Audit(fs.mkdtempSync(path.join(os.tmpdir(), "infra-tls-"))),
    ssh: async () => {
      throw new Error("no ssh");
    },
    tunnel: () => {
      throw new Error("no tunnel");
    },
    tcp: async () => ({ stream: (next as { client: import("node:stream").Duplex }).client, reason: async () => undefined }),
  };
  const my = (host: string, mode: string) => readConn({ kind: "mysql", name: "db", host, user: "u", tls: mode }, base) as MysqlConn;
  next = mysqlServer(certs.key, certs.cert);
  const s = await openMysql(env, my("db.test", "verify"), "read");
  assert.equal(s.verified, true);
  next = mysqlServer(certs.key, certs.cert);
  await assert.rejects(openMysql(env, my("other.test", "verify"), "read"), /is not issued for "other\.test"/);
  next = mysqlServer(certs.key, certs.cert);
  assert.equal((await openMysql(env, my("other.test", "require"), "read")).verified, false);
  const rd = (host: string, mode: string) => readConn({ kind: "redis", name: "cache", host, tls: mode }, base) as RedisConn;
  next = redisServer(certs.key, certs.cert);
  await openRedis(env, rd("db.test", "verify"), "read");
  next = redisServer(certs.key, certs.cert);
  await assert.rejects(openRedis(env, rd("other.test", "verify"), "read"), /is not issued for "other\.test"/);
  next = redisServer(certs.selfKey, certs.selfCert);
  await openRedis(env, rd("other.test", "require"), "read");
});
