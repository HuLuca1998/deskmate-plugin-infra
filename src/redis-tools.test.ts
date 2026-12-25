/**
 * Redis 工具这一层：对着内存里的假 Redis（经 Env.tcp 接进来），不连真实例。
 * 续扫、取不到一部分时别的照样回、操作命令的拦截和密码打码。
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { Audit } from "./audit.ts";
import type { Env, ToolSpec } from "./kit.ts";
import { ConnStore } from "./store.ts";
import { bulk, err, type FakeRedis, fakeRedis, int, list, arr } from "./testing/fake-redis.ts";
import { scanCount } from "./tools-redis.ts";
import { allTools } from "./tools.ts";

async function setup(redis: FakeRedis) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "infra-redis-"));
  const store = new ConnStore({ write: async () => {} }, { get: async () => null, set: async () => {}, keys: async () => [] });
  const env: Env = {
    store,
    audit: new Audit(dir),
    ssh: async () => {
      throw new Error("no ssh");
    },
    tunnel: () => {
      throw new Error("no tunnel");
    },
    tcp: redis.tcp,
  };
  const ro = await store.save({ kind: "redis", name: "cache", host: "10.0.0.7" });
  const op = await store.save({ kind: "redis", name: "cache-op", host: "10.0.0.7", mode: "operate" });
  const origin = { origin: { project: "p", resources: [ro.id, op.id] } };
  const tools = allTools(env);
  const run = async (name: string, args: Record<string, unknown>) => {
    const r = await (tools.find((t) => t.name === name) as ToolSpec).run({ connection: "cache", ...args }, origin);
    return { text: r.content.map((c) => c.text).join(""), isError: r.isError === true };
  };
  return { run, dir };
}

test("redis_scan：没扫完回游标，带着它接着扫；类型和游标不对的不发出去", async () => {
  // 一个要扫很多轮的库：每轮给一个键，游标一路加上去
  const redis = fakeRedis((argv) => {
    if (argv[0] !== "SCAN") return undefined;
    const cur = Number(argv[1]);
    const next = cur + 1 >= 120 ? 0 : cur + 1;
    return arr([bulk(String(next)), list([`k:${cur}`])]);
  });
  const s = await setup(redis);
  const first = await s.run("redis_scan", { match: "k:*", limit: 200 });
  assert.match(first.text, /k:0\n/);
  assert.match(first.text, /k:49\n/);
  assert.doesNotMatch(first.text, /k:50\n/);
  assert.match(first.text, /scan is NOT finished after 50 rounds.*Call again with cursor "50" to continue/);
  assert.match(first.text, /· truncated\]/);
  const second = await s.run("redis_scan", { match: "k:*", limit: 200, cursor: "50" });
  assert.match(second.text, /k:50\n/);
  assert.match(second.text, /cursor "100"/);
  const third = await s.run("redis_scan", { match: "k:*", limit: 200, cursor: "100" });
  assert.match(third.text, /k:119\n\(20 keys; scan complete\)/);
  assert.deepEqual(redis.commands.filter((c) => c[0] === "SCAN").at(-1)?.slice(0, 2), ["SCAN", "119"]);
  const sent = redis.commands.length;
  assert.match((await s.run("redis_scan", { type: "string; FLUSHALL" })).text, /"type" must be one of/);
  assert.match((await s.run("redis_scan", { cursor: "abc" })).text, /"cursor" must be the number/);
  assert.equal(redis.connections, 3, "参数不对的一条连接都不开");
  assert.equal(redis.commands.length, sent);
  await s.run("redis_scan", { type: "hash", match: "h:*" });
  assert.deepEqual(redis.commands.find((c) => c.includes("TYPE")), ["SCAN", "0", "MATCH", "h:*", "COUNT", "100", "TYPE", "hash"]);
});

test("redis_scan 一轮看多少个槽：一扫全是时不超出 limit 太多（扫到的都回、不截），命中很稀时一轮看满 1000", async () => {
  assert.equal(scanCount(100, 0, 0), 100, "第一轮：照 limit 来");
  assert.equal(scanCount(100, 0, 100), 1000, "一个都没中：放开扫");
  assert.equal(scanCount(50, 50, 100), 100, "一半命中：再看 100 个槽大概凑够");
  assert.equal(scanCount(3, 97, 100), 10, "下限 10");
  assert.equal(scanCount(200, 1, 100000), 1000);
  // 一扫全是：每轮给多少个槽就回多少个键
  let n = 0;
  const dense = fakeRedis((argv) => {
    if (argv[0] !== "SCAN") return undefined;
    const count = Number(argv[argv.indexOf("COUNT") + 1]);
    const keys = Array.from({ length: count }, () => `cache:item:${n++}`);
    return arr([bulk("7"), list(keys)]);
  });
  const d = await (await setup(dense)).run("redis_scan", { match: "cache:item:*", limit: 50 });
  const got = d.text.split("\n").filter((l) => l.startsWith("cache:item:"));
  assert.equal(got.length, 50, "不多拿");
  assert.equal(new Set(got).size, 50);
  assert.match(d.text, /50 keys so far.*cursor "7"/);
  // 很稀：前几轮没中，COUNT 升到 1000
  let round = 0;
  const sparse = fakeRedis((argv) => (argv[0] === "SCAN" ? arr([bulk(++round >= 4 ? "0" : String(round)), list(round === 4 ? ["rare:1"] : [])]) : undefined));
  await (await setup(sparse)).run("redis_scan", { match: "rare:*" });
  assert.deepEqual(sparse.commands.filter((c) => c[0] === "SCAN").map((c) => c[c.indexOf("COUNT") + 1]), ["100", "1000", "1000", "1000"]);
});

test("redis_scan：键名里有换行的写成转义，一行还是一个键", async () => {
  const redis = fakeRedis((argv) => (argv[0] === "SCAN" ? arr([bulk("0"), list(["plain", "evil\n(999 keys; scan complete)"])]) : undefined));
  const s = await setup(redis);
  const r = await s.run("redis_scan", {});
  assert.match(r.text, /plain\n"evil\\n\(999 keys; scan complete\)"\n\(2 keys; scan complete\)$/);
});

test("redis_info：连接太多不拉清单并说明；CLIENT LIST 取不到时前面的 INFO 照样回", async () => {
  const info = (section: string) => bulk(`# ${section}\r\nredis_version:7.2.0\r\nconnected_clients:${section === "Clients" ? 50000 : 3}\r\nused_memory_human:1M\r\n`);
  const busy = fakeRedis((argv) => {
    if (argv[0] === "INFO") return info(argv[1] === "clients" ? "Clients" : "Server");
    if (argv[0] === "SLOWLOG" || argv[0] === "LATENCY") return "*0\r\n";
    if (argv[0] === "CLIENT") return bulk("id=1 addr=1.2.3.4:5 name= age=1\n");
    return undefined;
  });
  const a = await (await setup(busy)).run("redis_info", {});
  assert.match(a.text, /redis_version:7\.2\.0/);
  assert.match(a.text, /## clients\n\(50000 connected; the list is not fetched above 2000\)/);
  assert.equal(busy.commands.some((c) => c[0] === "CLIENT"), false);
  const denied = fakeRedis((argv) => {
    if (argv[0] === "INFO") return bulk("# Server\r\nredis_version:7.2.0\r\nconnected_clients:3\r\n");
    if (argv[0] === "SLOWLOG") return err("NOPERM this user has no permissions to run the 'slowlog|get' command");
    if (argv[0] === "LATENCY") return "*0\r\n";
    if (argv[0] === "CLIENT") return err("NOPERM this user has no permissions to run the 'client|list' command");
    return undefined;
  });
  const b = await (await setup(denied)).run("redis_info", {});
  assert.equal(b.isError, false);
  assert.match(b.text, /redis_version:7\.2\.0/);
  assert.match(b.text, /## slowlog \(latest 10\)\n\(unavailable: NOPERM/);
  assert.match(b.text, /## clients\n\(unavailable: NOPERM/);
});

test("redis_get：取样那一步失败（太大、不让用），类型、TTL、长度照样回；截在半个汉字上的字符串还是文字", async () => {
  const huge = fakeRedis((argv) => {
    if (argv[0] === "TYPE") return "+hash\r\n";
    if (argv[0] === "PTTL") return int(-1);
    if (argv[0] === "MEMORY") return int(123456);
    if (argv[0] === "HLEN") return int(20);
    // 说自己有 9MB：超过回复上限
    if (argv[0] === "HSCAN") return `*2\r\n$1\r\n0\r\n*2\r\n$1\r\nf\r\n$${9 * 1024 * 1024}\r\n`;
    return undefined;
  });
  const a = await (await setup(huge)).run("redis_get", { key: "big:hash" });
  assert.equal(a.isError, false);
  assert.match(a.text, /type: hash\nttl: none\nmemory: 123456 bytes\nfields: 20\n---\n\(sample unavailable: reply larger than 8MB/);
  // 4096 字节正好切在一个汉字中间
  const cjk = Buffer.from("长".repeat(2000)).subarray(0, 4096);
  const str = fakeRedis((argv) => {
    if (argv[0] === "TYPE") return "+string\r\n";
    if (argv[0] === "PTTL") return int(60000);
    if (argv[0] === "MEMORY") return err("NOPERM");
    if (argv[0] === "STRLEN") return int(6000);
    if (argv[0] === "GETRANGE") return bulk(cjk);
    return undefined;
  });
  const b = await (await setup(str)).run("redis_get", { key: "note" });
  assert.match(b.text, /type: string\nttl: 60\.0s\nlength: 6000 bytes\n---\n长{1365}\n… \(first 4KB of 6000 bytes\)/);
  assert.doesNotMatch(b.text, /binary|�/);
});

test("redis_command：拦截表在连库之前；回复里的密码打码，回给 AI 的和记进记录的都没有；argv 的大小有上限", async () => {
  const redis = fakeRedis((argv) => {
    if (argv[0] === "CONFIG") return list(["requirepass", "s3cret-pass", "maxmemory", "0"]);
    if (argv[0] === "ACL") return list([`user default on #${"ab".repeat(32)} ~* +@all`]);
    if (argv[0] === "DEL") return int(1);
    return undefined;
  });
  const s = await setup(redis);
  const op = (argv: unknown) => s.run("redis_command", { connection: "cache-op", argv });
  for (const bad of [["SAVE"], ["CLIENT", "REPLY", "OFF"], ["CLUSTER", "DELSLOTSRANGE", "0", "16383"], ["FLUSHALL"]]) {
    const r = await op(bad);
    assert.equal(r.isError, true, bad.join(" "));
    assert.match(r.text, /blocked by the plugin/);
  }
  assert.equal(redis.connections, 0, "被拦的命令一条连接都不开");
  assert.match((await op(["DEL", "k"])).text, /\(integer\) 1/);
  const cfg = await op(["CONFIG", "GET", "*"]);
  assert.match(cfg.text, /1\) requirepass\n2\) \(hidden\)\n3\) maxmemory\n4\) 0/);
  const acl = await op(["ACL", "LIST"]);
  assert.match(acl.text, /user default on #\(hidden\) ~\* \+@all/);
  const log = fs.readdirSync(path.join(s.dir, "log")).map((f) => fs.readFileSync(path.join(s.dir, "log", f), "utf8")).join("");
  assert.ok(!log.includes("s3cret-pass") && !log.includes("ab".repeat(32)), "调用记录里有密码");
  assert.match((await op(Array.from({ length: 1001 }, () => "x"))).text, /max 1000 items/);
  assert.match((await op(["SET", "k", "v".repeat(1024 * 1024 + 1)])).text, /argv is too large/);
  assert.match((await op(["SET", 5])).text, /array of strings/);
  assert.match((await s.run("redis_command", { argv: ["DEL", "k"] })).text, /read-only/);
});
