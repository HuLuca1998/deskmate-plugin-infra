/**
 * 数据库工具这一层：对着内存里的假 MySQL（经 Env.tcp 接进来），不连真库。
 * 只读会话怎么开（限时、sql_mode、只读事务）、超时后已经执行的部分怎么回、握手的时限接没接上。
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { duplexPair } from "node:stream";
import test from "node:test";
import { Audit } from "./audit.ts";
import { type Env, openMysql, openRedis, type ToolSpec } from "./kit.ts";
import { ConnStore } from "./store.ts";
import { type FakeMysql, fakeMysql, ok, type Reply, resultSet } from "./testing/fake-mysql.ts";
import { safeSqlMode } from "./tools-db.ts";
import { allTools } from "./tools.ts";
import type { MysqlConn, RedisConn } from "./types.ts";

async function setup(db: FakeMysql) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "infra-db-"));
  const store = new ConnStore({ write: async () => {} }, { get: async () => "pw", set: async () => {}, keys: async () => [] });
  const env: Env = {
    store,
    audit: new Audit(dir),
    ssh: async () => {
      throw new Error("no ssh");
    },
    tunnel: () => {
      throw new Error("no tunnel");
    },
    tcp: db.tcp,
  };
  const ro = await store.save({ kind: "mysql", name: "db", host: "10.0.0.6", user: "ro", database: "app" });
  const op = await store.save({ kind: "mysql", name: "db-op", host: "10.0.0.6", user: "ro", opUser: "rw", mode: "operate" });
  const origin = { origin: { project: "p", resources: [ro.id, op.id] } };
  const tools = allTools(env);
  const run = async (name: string, args: Record<string, unknown>) => {
    const r = await (tools.find((t) => t.name === name) as ToolSpec).run({ connection: "db", ...args }, origin);
    return { text: r.content.map((c) => c.text).join(""), isError: r.isError === true };
  };
  return { run, env, store };
}

/** 一台记着自己会话 sql_mode 的假库；fixed：SET sql_mode 被拒绝（改不了） */
function modeServer(initial: string, o: { fixed?: boolean; noTimeLimit?: boolean } = {}) {
  const mode = new Map<number, string>();
  return fakeMysql((sql, conn): Reply => {
    if (/^SET SESSION (MAX_EXECUTION_TIME|max_statement_time)/i.test(sql)) return o.noTimeLimit ? { error: [1193, "Unknown system variable 'MAX_EXECUTION_TIME'"] } : "ok";
    if (sql === "SELECT @@SESSION.sql_mode") return resultSet([{ name: "@@SESSION.sql_mode" }], [[mode.get(conn) ?? initial]]);
    const set = /^SET SESSION sql_mode = '(.*)'$/.exec(sql);
    if (set) {
      if (o.fixed) return { error: [1227, "Access denied; you need (at least one of) the SUPER privilege(s) for this operation"] };
      mode.set(conn, set[1] as string);
      return "ok";
    }
    if (sql === "START TRANSACTION READ ONLY") return "ok";
    return resultSet([{ name: "n" }], [["1"]]);
  });
}

test("sql_mode 去掉哪几项：NO_BACKSLASH_ESCAPES、ANSI_QUOTES，连同会把它们带回来的组合模式", () => {
  assert.equal(safeSqlMode("ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION"), undefined);
  assert.equal(safeSqlMode(""), undefined);
  assert.equal(safeSqlMode("STRICT_TRANS_TABLES,NO_BACKSLASH_ESCAPES"), "STRICT_TRANS_TABLES");
  assert.equal(safeSqlMode("REAL_AS_FLOAT,PIPES_AS_CONCAT,ANSI_QUOTES,IGNORE_SPACE,ONLY_FULL_GROUP_BY,ANSI"), "REAL_AS_FLOAT,PIPES_AS_CONCAT,IGNORE_SPACE,ONLY_FULL_GROUP_BY");
  assert.equal(safeSqlMode("pipes_as_concat, ansi_quotes ,oracle"), "PIPES_AS_CONCAT");
  assert.equal(safeSqlMode("NO_BACKSLASH_ESCAPES"), "");
});

test("db_query：服务器的 sql_mode 让引号、反斜杠换了意思时，先在本会话关掉并读回确认，再跑 AI 的 SQL", async () => {
  // 审查里的两条：这两种模式下，只读判定看到的和服务器执行的不是同一句
  const sneaky = "SELECT 'a\\' INTO OUTFILE '/tmp/x' -- '";
  const db = modeServer("ONLY_FULL_GROUP_BY,NO_BACKSLASH_ESCAPES,ANSI_QUOTES,ANSI");
  const s = await setup(db);
  const r = await s.run("db_query", { sql: sneaky });
  assert.equal(r.isError, false, r.text);
  assert.deepEqual(db.queries, [
    "SET SESSION MAX_EXECUTION_TIME = 30000",
    "SELECT @@SESSION.sql_mode",
    "SET SESSION sql_mode = 'ONLY_FULL_GROUP_BY'",
    "SELECT @@SESSION.sql_mode",
    "START TRANSACTION READ ONLY",
    sneaky,
  ]);
  // 普通的 sql_mode：不去动它
  const plain = modeServer("ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES");
  await (await setup(plain)).run("db_query", { sql: "select 1" });
  assert.deepEqual(plain.queries, ["SET SESSION MAX_EXECUTION_TIME = 30000", "SELECT @@SESSION.sql_mode", "START TRANSACTION READ ONLY", "select 1"]);
});

test("db_query：sql_mode 关不掉（或读不到）就不跑，AI 的 SQL 一个字都不发；自己拼的固定查询不受影响", async () => {
  for (const sql of ["SELECT 'a\\' INTO OUTFILE '/tmp/x' -- '", 'SELECT * FROM "other"."t"', "select 1"]) {
    const db = modeServer("ANSI_QUOTES,NO_BACKSLASH_ESCAPES", { fixed: true });
    const s = await setup(db);
    const r = await s.run("db_query", { sql });
    assert.equal(r.isError, true, sql);
    assert.match(r.text, /sql_mode ANSI_QUOTES, NO_BACKSLASH_ESCAPES.*could not switch it off.*nothing was run/);
    assert.ok(!db.queries.includes(sql), "判定信不过的时候，SQL 不能发出去");
    assert.ok(!db.queries.includes("START TRANSACTION READ ONLY"));
  }
  // 读不到 sql_mode 的（有的兼容库、代理）：同样不跑
  const blind = fakeMysql((sql) => (sql.includes("@@SESSION.sql_mode") ? { error: [1193, "Unknown system variable 'sql_mode'"] } : "ok"));
  const b = await (await setup(blind)).run("db_query", { sql: "select 1" });
  assert.equal(b.isError, true);
  assert.ok(!blind.queries.includes("select 1"));
  // 表清单是插件自己拼的 SQL，不靠这条判定：照常
  const db = modeServer("ANSI_QUOTES", { fixed: true });
  const t = await (await setup(db)).run("db_tables", {});
  assert.equal(t.isError, false, t.text);
});

test("db_query：服务器不认限时的设置要说一声；读满行数后没跑的语句要说有几条", async () => {
  const db = modeServer("", { noTimeLimit: true });
  const r = await (await setup(db)).run("db_query", { sql: "select 1" });
  assert.match(r.text, /n\n1\n\(1 row\)\n\n\(note: this server did not accept a per-statement time limit, so only the plugin's own 30s cut-off applies\)/);
  const many = fakeMysql((sql) => (/^select/i.test(sql) && !sql.includes("@@") ? resultSet([{ name: "n" }], [["1"], ["2"], ["3"]]) : sql.includes("@@") ? resultSet([{ name: "m" }], [[""]]) : "ok"));
  const m = await (await setup(many)).run("db_query", { sql: "select a; select b; select c", max_rows: 2 });
  assert.match(m.text, /stopped after 2 rows/);
  assert.match(m.text, /\(2 more statement\(s\) were not run/);
  assert.ok(!many.queries.includes("select b"));
});

test("db_execute 超时：已经执行（已经生效）的那几条跟着报错回去，写明卡在第几条；杀没杀成照实说", async () => {
  const stmts = "update t set a=1; update t set a=2; update t set a=3; update t set a=4";
  for (const killWorks of [true, false]) {
    const db = fakeMysql((sql): Reply => {
      if (/^KILL QUERY \d+$/.test(sql)) return killWorks ? "ok" : { error: [1094, "Unknown thread id"] };
      if (sql === "update t set a=3") return { hang: true };
      return [ok(5)];
    });
    const s = await setup(db);
    const at = Date.now();
    const r = await s.run("db_execute", { connection: "db-op", sql: stmts, timeout: 1 });
    assert.ok(Date.now() - at < 5000);
    assert.equal(r.isError, true);
    assert.match(r.text, /timed out after 1s/);
    assert.match(r.text, /Before the timeout:\n-- \[1\/4\] update t set a=1\nOK, 5 rows affected\n\n-- \[2\/4\] update t set a=2\nOK, 5 rows affected/);
    assert.match(r.text, /statement 3 of 4 was running when the time ran out; 1 after it were not run\. Everything reported above has already taken effect/);
    assert.ok(!db.queries.includes("update t set a=4"));
    if (killWorks) assert.match(r.text, /the running statement was killed on the server/);
    else assert.match(r.text, /could NOT confirm the running statement was stopped, it may still be running \(connection id 1: .*KILL 1\)/);
    assert.equal(db.queries.filter((q) => q.startsWith("KILL QUERY")).length, 1, "另开一条连接去杀");
  }
});

test("db_execute：提示注释原样发；正常跑完每条的结果都在；不是可操作的连接不让", async () => {
  const db = fakeMysql(() => [ok(1)]);
  const s = await setup(db);
  const sql = "UPDATE /*+ NO_MERGE(t) */ t SET a = 1; /* note */ DELETE FROM t WHERE id = 2";
  const r = await s.run("db_execute", { connection: "db-op", sql });
  assert.equal(r.isError, false, r.text);
  assert.deepEqual(db.queries, ["UPDATE /*+ NO_MERGE(t) */ t SET a = 1", "DELETE FROM t WHERE id = 2"]);
  assert.match(r.text, /\[1\/2\][\s\S]*OK, 1 rows affected[\s\S]*\[2\/2\]/);
  assert.equal(db.quits, 1, "跑完好好告别（COM_QUIT）");
  assert.match((await s.run("db_execute", { sql: "delete from t" })).text, /read-only/);
});

test("握手的时限接在工具开连接的地方：端口通了但对面不说话，直连 10 秒、经隧道 20 秒报错（用假时钟）", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const store = new ConnStore({ write: async () => {} }, { get: async () => "pw", set: async () => {}, keys: async () => [] });
  // 对面那头没人：写过去的没人理，也没有任何东西回来
  const silent = () => ({ stream: duplexPair()[0], reason: async () => undefined });
  const env: Env = {
    store,
    audit: new Audit(fs.mkdtempSync(path.join(os.tmpdir(), "infra-db-"))),
    ssh: async () => {
      throw new Error("no ssh");
    },
    tunnel: () => silent(),
    tcp: async () => silent(),
  };
  const jump = await store.save({ kind: "server", name: "jump", host: "10.0.0.5" });
  const direct = (await store.save({ kind: "mysql", name: "direct", host: "10.0.0.6", user: "ro" })) as MysqlConn;
  const tunnelled = (await store.save({ kind: "mysql", name: "tunnelled", host: "127.0.0.1", user: "ro", via: jump.id })) as MysqlConn;
  const cache = (await store.save({ kind: "redis", name: "cache", host: "10.0.0.7" })) as RedisConn;
  const settle = async () => {
    for (let i = 0; i < 20; i++) await Promise.resolve();
  };
  const watch = (p: Promise<unknown>) => {
    const state = { error: undefined as Error | undefined };
    p.catch((e: Error) => {
      state.error = e;
    });
    return state;
  };
  const a = watch(openMysql(env, direct, "read"));
  const b = watch(openMysql(env, tunnelled, "read"));
  const c = watch(openRedis(env, cache, "read"));
  await settle();
  t.mock.timers.tick(9900);
  await settle();
  assert.equal(a.error, undefined, "还没到 10 秒");
  t.mock.timers.tick(200);
  await settle();
  assert.match(a.error?.message ?? "", /no MySQL handshake within 10s/);
  assert.match(c.error?.message ?? "", /Redis did not reply within 10s/);
  assert.equal(b.error, undefined, "经隧道的多等 10 秒（ssh 自己连服务器的时间）");
  t.mock.timers.tick(10000);
  await settle();
  assert.match(b.error?.message ?? "", /no MySQL handshake within 20s/);
});
