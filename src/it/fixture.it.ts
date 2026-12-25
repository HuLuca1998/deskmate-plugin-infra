/**
 * 靶场实测（adr-032 §10 第 2 层）：真 MySQL 8、真 Redis 7、真 Linux（Alpine 的 BusyBox 和 Debian 的 GNU 工具）。
 * 先 npm run fixture 起靶场，再 npm run it。服务器工具的脚本经 docker exec 在容器里跑（和 ssh 发过去的是同一条命令），
 * 只是把 ssh 这一截换掉了；ssh 本身（ControlMaster、隧道）不在这里测。
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { Audit } from "../audit.ts";
import type { Env, ToolSpec } from "../kit.ts";
import { probe } from "../probe.ts";
import { readExit } from "../shell.ts";
import { type RunResult, tcpConnect } from "../ssh.ts";
import { ConnStore } from "../store.ts";
import { withMysql } from "../tools-db.ts";
import { allTools } from "../tools.ts";

const BOX: Record<string, string> = {
  alpine: "deskmate-infra-fixture-box-alpine-1",
  debian: "deskmate-infra-fixture-redis-1",
};

/** 把「ssh 主机」换成「docker exec 容器」：主机名就是容器的键 */
function dockerSsh(target: { host: string }, command: string, o: { timeoutMs: number; maxBytes: number }): Promise<RunResult> {
  const started = Date.now();
  return new Promise((resolve) => {
    const child = spawn("docker", ["exec", "-i", BOX[target.host] ?? target.host, "sh", "-c", command], { stdio: ["ignore", "pipe", "pipe"] });
    const chunks: Buffer[] = [];
    let size = 0;
    let truncated = false;
    let err = "";
    child.stdout.on("data", (d: Buffer) => {
      if (truncated) return;
      if (size + d.length > o.maxBytes) {
        chunks.push(d.subarray(0, o.maxBytes - size));
        truncated = true;
        child.kill();
        return;
      }
      chunks.push(d);
      size += d.length;
    });
    child.stderr.on("data", (d: Buffer) => (err += d.toString()));
    child.on("close", () => {
      const { code, rest } = readExit(err);
      resolve({ out: Buffer.concat(chunks), truncated, code, sshError: rest, timedOut: false, ms: Date.now() - started });
    });
  });
}

function secrets() {
  const m = new Map<string, string>();
  return { get: async (k: string) => m.get(k) ?? null, set: async (k: string, v: string | null) => void (v === null ? m.delete(k) : m.set(k, v)), keys: async () => [...m.keys()] };
}

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "infra-it-"));
const store = new ConnStore({ write: async () => {} }, secrets());
const env: Env = {
  store,
  audit: new Audit(dir),
  ssh: dockerSsh,
  tunnel: () => {
    throw new Error("no tunnel");
  },
  tcp: tcpConnect,
};
const tools = allTools(env);
const ids: string[] = [];
const origin = () => ({ origin: { project: "p", session: "s", resources: ids } });
async function call(name: string, args: Record<string, unknown>) {
  const t = tools.find((x) => x.name === name) as ToolSpec;
  const r = await t.run(args, origin());
  return { error: r.isError === true, text: r.content.map((c) => c.text).join("") };
}
async function add(c: Record<string, unknown>, pw: { read?: string; op?: string } = {}) {
  const saved = await store.save(c, pw);
  ids.push(saved.id);
  return saved;
}

test.before(async () => {
  await add({ kind: "server", name: "alpine", host: "alpine" });
  await add({ kind: "server", name: "debian", host: "debian", mode: "operate" });
  await add({ kind: "mysql", name: "db", host: "127.0.0.1", port: 43306, user: "ro", database: "app", tls: "off" }, { read: "ropw" });
  await add({ kind: "mysql", name: "db-tls", host: "127.0.0.1", port: 43306, user: "ro", database: "app", tls: "require" }, { read: "ropw" });
  await add({ kind: "mysql", name: "db-legacy", host: "127.0.0.1", port: 43306, user: "legacy", tls: "off" }, { read: "legacypw" });
  await add({ kind: "mysql", name: "db-rw-as-read", host: "127.0.0.1", port: 43306, user: "rw", database: "app", tls: "off" }, { read: "rwpw" });
  await add({ kind: "mysql", name: "db-op", host: "127.0.0.1", port: 43306, user: "ro", opUser: "rw", database: "app", mode: "operate", tls: "prefer" }, { read: "ropw", op: "rwpw" });
  await add({ kind: "mysql", name: "db-badpw", host: "127.0.0.1", port: 43306, user: "ro", tls: "off" }, { read: "nope" });
  await add({ kind: "redis", name: "cache", host: "127.0.0.1", port: 46379, user: "ro" }, { read: "ropw" });
  await add({ kind: "redis", name: "cache-op", host: "127.0.0.1", port: 46379, user: "ro", opUser: "rw", mode: "operate" }, { read: "ropw", op: "rwpw" });
  await add({ kind: "redis", name: "cache-default", host: "127.0.0.1", port: 46379 }, { read: "rootpw" });
  // 上一轮（变异轮里只读事务被改坏时真会写进去）留下的，先清掉
  await call("db_execute", { connection: "db-op", sql: "delete from audit_log" });
});

test("MySQL：caching_sha2 没 TLS 走 RSA、有 TLS 走明文、老式认证；密码错给清楚的错", async () => {
  const a = await call("db_query", { connection: "db", sql: "select current_user() u, @@version v" });
  assert.ok(!a.error, a.text);
  assert.match(a.text, /ro@%/);
  const b = await call("db_query", { connection: "db-tls", sql: "show session status like 'Ssl_cipher'" });
  assert.match(b.text, /Ssl_cipher\t\S+/, b.text);
  const c = await call("db_query", { connection: "db-legacy", sql: "select current_user()" });
  assert.match(c.text, /legacy@%/, c.text);
  const d = await call("db_query", { connection: "db-badpw", sql: "select 1" });
  assert.ok(d.error);
  assert.match(d.text, /1045|Access denied/);
});

test("db_tables / db_schema / db_status：表、建表语句、现场", async () => {
  const t = await call("db_tables", { connection: "db" });
  assert.match(t.text, /orders\tInnoDB/);
  assert.match(t.text, /订单/);
  const s = await call("db_schema", { connection: "db", tables: ["orders", "nope"] });
  assert.match(s.text, /CREATE TABLE `orders`/);
  assert.match(s.text, /KEY `idx_user`/);
  assert.match(s.text, /-- nope:/);
  const st = await call("db_status", { connection: "db" });
  assert.match(st.text, /## counters[\s\S]*Threads_connected/);
  assert.match(st.text, /## replication\n\(not a replica\)|## replication/);
  const dbs = await call("db_tables", { connection: "db-legacy" });
  assert.match(dbs.text, /Database/, "没绑库的列库");
});

test("db_query：限行、截长格、二进制显示成十六进制；截断后连接照常能用", async () => {
  const r = await call("db_query", { connection: "db", sql: "select id, note, payload from orders order by id", max_rows: 50 });
  assert.match(r.text, /stopped after 50 rows/);
  assert.match(r.text, /…\((\+\d+ chars|cut; \d+ bytes in total)\)/, "5000 个字的格子被截");
  assert.match(r.text, /0xdeadbeef00ff/);
  const again = await call("db_query", { connection: "db", sql: "select count(*) n from orders" });
  assert.match(again.text, /n\n5000/);
});

test("只读四层：闸门拦写；闸门漏的（会写表的函数）只读事务拦；绑了库的不让查别的库", async () => {
  const g = await call("db_query", { connection: "db-rw-as-read", sql: "delete from orders" });
  assert.ok(g.error);
  assert.match(g.text, /DELETE is not a read-only statement/);
  const sneaky = await call("db_query", { connection: "db-rw-as-read", sql: "select sneaky_write()" });
  assert.ok(sneaky.error, sneaky.text);
  assert.match(sneaky.text, /READ ONLY transaction|read only/i);
  const n = await call("db_query", { connection: "db", sql: "select count(*) c from audit_log" });
  assert.match(n.text, /c\n0/, "函数里的写没有落盘");
  const other = await call("db_query", { connection: "db", sql: "select * from other.secrets" });
  assert.ok(other.error);
  assert.match(other.text, /bound to database "app"/);
});

test("限时：到点另开一条 KILL QUERY，服务器上不留着跑", async () => {
  const c = store.byName("db");
  assert.ok(c && c.kind === "mysql");
  const started = Date.now();
  await assert.rejects(
    withMysql(env, c, "read", 2, (s) => s.query("select sleep(20)", { maxRows: 1, maxCell: 100, maxBytes: 1000 })),
    /timed out after 2s/,
  );
  assert.ok(Date.now() - started < 8000);
  // 被 KILL QUERY 打断的语句有时照常回结果（SLEEP 回 1）：过了点才回来的也得算超时
  await assert.rejects(
    withMysql(env, c, "read", 1, async () => {
      await new Promise((r) => setTimeout(r, 1500));
      return "late";
    }),
    /timed out after 1s/,
  );
  await new Promise((r) => setTimeout(r, 500));
  const ps = await call("db_query", { connection: "db", sql: "select count(*) n from information_schema.processlist where info like 'select sleep(20)%'" });
  assert.match(ps.text, /n\n0/, ps.text);
});

test("db_execute：只读连接不让；可操作的用操作账号，多条逐条跑、遇错停", async () => {
  const ro = await call("db_execute", { connection: "db", sql: "insert into audit_log (msg) values ('x')" });
  assert.match(ro.text, /read-only/);
  const ok = await call("db_execute", { connection: "db-op", sql: "insert into audit_log (msg) values ('a'); insert into nope values (1); insert into audit_log (msg) values ('b')" });
  assert.match(ok.text, /OK, 1 rows affected/);
  assert.match(ok.text, /FAILED: MySQL 1146/);
  assert.match(ok.text, /1 statement\(s\) not run/);
  const n = await call("db_query", { connection: "db", sql: "select msg from audit_log" });
  assert.match(n.text, /msg\na\n\(1 row\)/);
  await call("db_execute", { connection: "db-op", sql: "delete from audit_log" });
});

test("测试连接：只读账号没提醒；能写的账号当读账号用要提醒；可操作的把操作账号也列出来", async () => {
  const ro = await probe(env, store.byName("db") as never);
  assert.ok(ro.ok, ro.error);
  assert.equal(ro.warnings.length, 0, ro.warnings.join("\n"));
  const rw = await probe(env, store.byName("db-rw-as-read") as never);
  assert.ok(rw.warnings.some((w) => w.includes("读账号有写权限")));
  const op = await probe(env, store.byName("db-op") as never);
  assert.ok(op.facts.some((f) => f.includes("操作账号 rw@%")), op.facts.join("\n"));
  const bad = await probe(env, store.byName("db-badpw") as never);
  assert.equal(bad.ok, false);
});

test("Redis：现场、SCAN 找键、各种类型的样本，大键只取一段", async () => {
  const info = await call("redis_info", { connection: "cache" });
  assert.ok(!info.error, info.text);
  assert.match(info.text, /used_memory_human/);
  assert.match(info.text, /## keyspace\ndb0:keys=/);
  const scan = await call("redis_scan", { connection: "cache", match: "cache:item:*", limit: 50 });
  const scanned = scan.text.split("\n").filter((l) => l.startsWith("cache:item:")).length;
  assert.ok(scanned >= 50 && scanned <= 70, `limit 50：扫到的都回，最后一轮可能多出几个（${scanned}）`);
  const big = await call("redis_get", { connection: "cache", key: "big:string" });
  assert.match(big.text, /length: 102400 bytes/);
  assert.match(big.text, /first 4KB of 102400/);
  assert.ok(big.text.length < 6000);
  const h = await call("redis_get", { connection: "cache", key: "big:hash", sample: 5 });
  assert.match(h.text, /fields: 10000/);
  assert.ok((h.text.match(/ = v\d+/g) ?? []).length <= 5);
  for (const [key, re] of [["queue:jobs", /length: 5/], ["tags:hot", /members: 3/], ["board", /bob/], ["events", /entries: 2/], ["user:1:name", /张三/], ["nope", /does not exist/]] as const) {
    const r = await call("redis_get", { connection: "cache", key });
    assert.match(r.text, re, `${key}: ${r.text}`);
  }
});

test("Redis 操作：只读连接不让；可操作的用操作用户；拦截表在操作里也拦；ACL 不让的照实说", async () => {
  const ro = await call("redis_command", { connection: "cache", argv: ["SET", "x", "1"] });
  assert.match(ro.text, /read-only/);
  const set = await call("redis_command", { connection: "cache-op", argv: ["SET", "it:tmp", "1", "EX", "60"] });
  assert.match(set.text, /OK/);
  const flush = await call("redis_command", { connection: "cache-op", argv: ["FLUSHALL"] });
  assert.ok(flush.error);
  assert.match(flush.text, /blocked/);
  const del = await call("redis_command", { connection: "cache-op", argv: ["DEL", "it:tmp"] });
  assert.match(del.text, /\(integer\) 1/);
  const probeDefault = await probe(env, store.byName("cache-default") as never);
  assert.ok(probeDefault.warnings.some((w) => w.includes("读用户能写")), probeDefault.warnings.join("\n"));
  const probeRo = await probe(env, store.byName("cache") as never);
  assert.ok(probeRo.ok, probeRo.error);
  assert.equal(probeRo.warnings.length, 0, probeRo.warnings.join("\n"));
  assert.ok(probeRo.facts.some((f) => f.includes("用户 ro")), probeRo.facts.join("\n"));
  assert.ok(probeRo.facts.some((f) => f.includes("被拒（只读）")), "看不了 ACL 的只读用户：实测写被拒");
  const exists = await call("redis_scan", { connection: "cache", match: "__deskmate_probe*" });
  assert.doesNotMatch(exists.text, /__deskmate_probe/, "试写没留下键");
});

for (const box of ["alpine", "debian"]) {
  test(`服务器工具在 ${box} 上：概况、体检、进程、端口、目录、读、搜、找、日志、白名单命令`, async () => {
    for (const name of ["server_info", "server_health", "server_ps", "server_ports"]) {
      const r = await call(name, { connection: box });
      assert.ok(!r.error, `${name}: ${r.text}`);
      assert.ok(r.text.length > 20, `${name} 有内容`);
    }
    const info = await call("server_info", { connection: box });
    assert.match(info.text, /## system[\s\S]*kernel: Linux/);
    const ls = await call("server_ls", { connection: box, path: "/srv/app/logs", sort: "size" });
    assert.match(ls.text, box === "debian" ? /huge\.dat/ : /huge\.dat|app\.log/);
    const tail = await call("server_read", { connection: box, path: "/srv/app/logs/app.log", tail: 3 });
    assert.match(tail.text, /ERROR db timeout/);
    assert.match(tail.text, /\s501\t/, `tail 带真实行号：${tail.text}`);
    const range = await call("server_read", { connection: box, path: "/srv/app/logs/app.log", offset: 10, limit: 2 });
    assert.match(range.text, /\s10\t.*id=10 /);
    assert.doesNotMatch(range.text, /id=12 /);
    const gz = await call("server_read", { connection: box, path: "/srv/app/logs/app.log.1.gz", tail: 1 });
    assert.match(gz.text, /ERROR db timeout/);
    const bin = await call("server_read", { connection: box, path: "/srv/app/logs/core.bin" });
    assert.match(bin.text, /binary file/);
    const evil = await call("server_read", { connection: box, path: "/srv/app/$(echo PWNED)" });
    assert.match(evil.text, /not a file: \/srv\/app\/\$\(echo PWNED\)/);
    const g1 = await call("server_grep", { connection: box, pattern: "ERROR", path: "/srv/app/logs" });
    assert.match(g1.text, /add include/);
    const g2 = await call("server_grep", { connection: box, pattern: "ERROR", path: "/srv/app/logs", include: "*.log" });
    assert.match(g2.text, /app\.log:501:.*ERROR/);
    const q = await call("server_query", { connection: box, argv: ["cat", "/srv/app/conf/nginx.conf"] });
    assert.match(q.text, /listen 80/);
    const j = await call("server_journal", { connection: box, unit: "nginx" });
    assert.ok(!j.error);
    const d = await call("docker_ps", { connection: box });
    assert.match(d.text, /docker is not installed/);
    if (box === "debian") {
      const f = await call("server_find", { connection: box, path: "/srv/app", min_size: "1M", type: "f" });
      assert.match(f.text, /huge\.dat/);
      const big = await call("server_read", { connection: box, path: "/srv/app/logs/huge.dat" });
      assert.match(big.text, /binary file|\[output cut/);
      const ex = await call("server_exec", { connection: box, command: "echo hi; exit 4" });
      assert.match(ex.text, /hi\n\[exit 4\]/);
      const slow = await call("server_exec", { connection: box, command: "sleep 5; echo late", timeout: 1 });
      assert.doesNotMatch(slow.text, /late/);
      assert.match(slow.text, /\[exit 124\]|stopped/);
    }
  });
}

test("调用记录：上面每次调用都记了，参数里没有密码", () => {
  const day = env.audit.days()[0] as string;
  const lines = env.audit.list(day);
  assert.ok(lines.length > 40);
  const all = fs.readFileSync(path.join(dir, "log", `${day}.jsonl`), "utf8");
  for (const pw of ["ropw", "rwpw", "legacypw", "rootpw"]) assert.ok(!all.includes(pw), `记录里出现了 ${pw}`);
});
