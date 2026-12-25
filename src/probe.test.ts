/**
 * 「测试连接」查权限的那部分：对着假的 Redis / MySQL / ssh，不连真的。
 * 这是只读的真边界，宁可多报一条「说不准」，不能把能写的说成只读、把没连上的说成连通。
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { Audit } from "./audit.ts";
import type { Env } from "./kit.ts";
import { aclWrites, NOOP_WRITES, probe, readGrants, serverWarnings, writes } from "./probe.ts";
import { ConnStore } from "./store.ts";
import { fakeMysql, type Reply, resultSet } from "./testing/fake-mysql.ts";
import { bulk, err, fakeRedis, int, list, NIL } from "./testing/fake-redis.ts";
import type { Conn } from "./types.ts";

function envWith(o: Partial<Env>, password: string | null = null) {
  const store = new ConnStore({ write: async () => {} }, { get: async () => password, set: async () => {}, keys: async () => [] });
  const env: Env = {
    store,
    audit: new Audit(fs.mkdtempSync(path.join(os.tmpdir(), "infra-probe-"))),
    ssh: async () => {
      throw new Error("no ssh");
    },
    tunnel: () => {
      throw new Error("no tunnel");
    },
    tcp: async () => {
      throw new Error("no tcp");
    },
    ...o,
  };
  return { env, store };
}

const NOPERM = (cmd: string) => err(`NOPERM this user has no permissions to run the '${cmd.toLowerCase()}' command or its subcommand`);
const WRITE_NAMES = new Set(NOOP_WRITES.map((w) => w[0] as string));

/** 假 Redis：whoami / getuser / 写命令各怎么回 */
function redisLike(o: { whoami?: string | Buffer; getuser?: string | Buffer; write?: (argv: string[]) => string | Buffer; everything?: string }) {
  return fakeRedis((argv) => {
    if (o.everything) return o.everything;
    const cmd = (argv[0] ?? "").toUpperCase();
    if (cmd === "ACL" && argv[1] === "WHOAMI") return o.whoami ?? bulk("ro");
    if (cmd === "ACL" && argv[1] === "GETUSER") return o.getuser ?? NOPERM("acl|getuser");
    if (cmd === "INFO") return bulk("# Server\r\nredis_version:7.2.4\r\n");
    if (cmd === "ROLE") return list(["master"]);
    if (WRITE_NAMES.has(cmd)) return (o.write ?? ((a) => NOPERM(a[0] as string)))(argv);
    return undefined;
  });
}
const getuser = (rules: string) => Buffer.concat([Buffer.from("*4\r\n"), bulk("flags"), list(["on"]), bulk("commands"), bulk(rules)]);

async function probeRedis(redis: ReturnType<typeof fakeRedis>, conn: Record<string, unknown> = {}, password: string | null = null) {
  const { env, store } = envWith({ tcp: redis.tcp }, password);
  const c = await store.save({ kind: "redis", name: "cache", host: "10.0.0.7", ...conn });
  return probe(env, c);
}

test("Redis 要密码而连接没填：是「连不上」，不是黄色的「连通」", async () => {
  // 审查里的原样：每条命令都回 NOAUTH
  const redis = redisLike({ everything: err("NOAUTH Authentication required.") });
  const r = await probeRedis(redis);
  assert.equal(r.ok, false);
  assert.match(r.error ?? "", /requires a password, and none is stored for this connection/);
  assert.deepEqual(r.facts, []);
});

test("Redis：ACL 一条条放行写命令的用户不能判成只读（看得到规则、看不到规则两种）", async () => {
  // 看得到规则：-@all +get +set +del
  const seen = await probeRedis(redisLike({ getuser: getuser("-@all +get +set +del"), write: (a) => (a[0] === "SET" ? NIL : a[0] === "DEL" ? int(0) : NOPERM(a[0] as string)) }));
  assert.equal(seen.ok, true);
  assert.ok(seen.warnings.some((w) => w.includes("读用户能写")), JSON.stringify(seen));
  // 看不到规则：只试 PEXPIRE 会被拒，逐条试才知道 SET 能用
  const blind = await probeRedis(redisLike({ write: (a) => (a[0] === "SET" ? NIL : NOPERM(a[0] as string)) }));
  assert.ok(blind.warnings.some((w) => w.includes("读用户能写")));
  assert.ok(blind.facts.some((f) => f.includes("看不了自己的 ACL") && f.includes("能写")));
  // 规则看着只读、实测却写得进去（规则认不全）：以实测为准
  const lying = await probeRedis(redisLike({ getuser: getuser("+@read +info"), write: () => int(0) }));
  assert.ok(lying.warnings.some((w) => w.includes("读用户能写")));
});

test("Redis：README 推荐的只读用户不报警；从库不报警；只许某些前缀的键、说不准的要报", async () => {
  const readme = "+@read -@dangerous -keys +info +slowlog|get +latency|latest +client|list +memory|usage +select +role";
  const good = await probeRedis(redisLike({ getuser: getuser(readme) }));
  assert.deepEqual(good.warnings, [], good.warnings.join("\n"));
  assert.ok(good.facts.some((f) => f.includes(readme) && f.includes("都被拒（只读）")));
  const blindGood = await probeRedis(redisLike({}));
  assert.deepEqual(blindGood.warnings, []);
  const replica = await probeRedis(redisLike({ write: () => err("READONLY You can't write against a read only replica.") }));
  assert.deepEqual(replica.warnings, []);
  const keyed = await probeRedis(redisLike({ write: () => err("NOPERM this user has no permissions to access one of the keys used as arguments") }));
  assert.ok(keyed.warnings.some((w) => w.includes("说不准")), "键不让碰不等于命令不让用");
  // 老版本没有 ACL：只有「不认识这条命令」才这么说
  const old = await probeRedis(redisLike({ whoami: err("ERR unknown command `ACL`, with args beginning with: `WHOAMI`"), write: () => int(0) }));
  assert.ok(old.facts.some((f) => f.includes("服务器不支持 ACL")));
  assert.ok(old.warnings.length > 0);
  const hidden = await probeRedis(redisLike({ whoami: NOPERM("acl|whoami") }), { user: "ro" }, "pw");
  assert.ok(!hidden.facts.some((f) => f.includes("服务器不支持 ACL")), "没权限看不是「不支持」");
});

test("Redis 试写：只发那几条对不存在的键什么都不改的命令，都落在同一个探测键上", async () => {
  const redis = redisLike({});
  await probeRedis(redis);
  const sent = redis.commands.filter((c) => !["PING", "ACL", "INFO", "ROLE", "QUIT", "AUTH", "SELECT"].includes((c[0] ?? "").toUpperCase()));
  assert.deepEqual(sent, NOOP_WRITES);
  assert.ok(NOOP_WRITES.every((w) => w[1] === "__deskmate_probe_never_exists__"));
  // SET 必须带 XX（只改已有的键）：不带就真建了一个键
  assert.deepEqual(NOOP_WRITES.find((w) => w[0] === "SET"), ["SET", "__deskmate_probe_never_exists__", "1", "XX"]);
  assert.ok(!NOOP_WRITES.some((w) => ["HSET", "LPUSH", "SADD", "ZADD", "INCR", "APPEND", "FLUSHDB"].includes(w[0] as string)));
});

test("ACL 规则怎么读：按先后顺序；认不得的类别和命令算「说不准」，不算只读", () => {
  assert.equal(aclWrites("+@all"), true);
  assert.equal(aclWrites("allcommands"), true);
  assert.equal(aclWrites("-@all +get +set +del"), undefined, "set / del 不在读命令表里：说不准，照样要提醒");
  assert.equal(aclWrites("-@all +get +mget +info"), false);
  assert.equal(aclWrites("+@read -@dangerous -keys +info +slowlog|get +latency|latest +client|list +memory|usage +select +role"), false);
  assert.equal(aclWrites("+@all -@write"), undefined, "管理命令还在");
  assert.equal(aclWrites("+@all -@all +@read"), false);
  assert.equal(aclWrites("-@all +@write"), true);
  assert.equal(aclWrites("+@read +@hash"), undefined);
  assert.equal(aclWrites("+@read +config"), undefined, "整个 CONFIG 含 SET");
  assert.equal(aclWrites("+@read +config|get"), false);
  assert.equal(aclWrites(""), false);
  // 合起来：实测能写就是能写；规则说不准就是说不准
  assert.equal(writes({ rules: "+@read", canWrite: true }), true);
  assert.equal(writes({ rules: "+@read", canWrite: false }), false);
  assert.equal(writes({ rules: "-@all +get +set", canWrite: false }), undefined);
  assert.equal(writes({ rules: undefined, canWrite: undefined }), undefined);
  assert.equal(writes({ rules: undefined, canWrite: false }), false);
});

test("MySQL 的授权：读之外的权限（含 8.0 的动态权限）要报；列级授权、只读的不报；角色认得出", () => {
  const ro = readGrants(["GRANT USAGE ON *.* TO `ro`@`%`", "GRANT PROCESS ON *.* TO `ro`@`%`", "GRANT SELECT, SHOW VIEW ON `app`.* TO `ro`@`%`", "GRANT SELECT (`id`, `name`) ON `app`.`users` TO `ro`@`%`"]);
  assert.deepEqual(ro, { writes: [], roles: [], process: true });
  assert.deepEqual(readGrants(["GRANT SELECT ON `app`.* TO `ro`@`%`"]).process, false);
  assert.deepEqual(readGrants(["GRANT SELECT, INSERT, UPDATE ON `app`.* TO `rw`@`%`"]).writes, ["INSERT", "UPDATE"]);
  assert.deepEqual(readGrants(["GRANT ALL PRIVILEGES ON *.* TO `root`@`%` WITH GRANT OPTION"]), { writes: ["ALL PRIVILEGES", "GRANT OPTION"], roles: [], process: true });
  assert.deepEqual(readGrants(["GRANT SYSTEM_VARIABLES_ADMIN,CONNECTION_ADMIN ON *.* TO `ro`@`%`"]).writes, ["SYSTEM_VARIABLES_ADMIN", "CONNECTION_ADMIN"]);
  assert.deepEqual(readGrants(["GRANT SELECT, FILE ON *.* TO `ro`@`%`"]).writes, ["FILE"]);
  assert.deepEqual(readGrants(["GRANT `app_rw`@`%`,`audit`@`%` TO `ro`@`%`"]).roles, ["`app_rw`@`%`", "`audit`@`%`"]);
});

async function probeMysql(db: ReturnType<typeof fakeMysql>) {
  const { env, store } = envWith({ tcp: db.tcp }, "pw");
  const c = await store.save({ kind: "mysql", name: "db", host: "10.0.0.6", user: "ro" });
  return probe(env, c);
}

test("MySQL 的权限经角色给时：把生效的角色展开再判；展不开、没生效的照实说", async () => {
  const one = (name: string, rows: string[]) => resultSet([{ name }], rows.map((r) => [r]));
  const server = (o: { role: string; using?: string[] | "error" }) =>
    fakeMysql((sql): Reply => {
      if (sql.startsWith("SELECT CURRENT_USER()")) return resultSet([{ name: "u" }, { name: "v" }], [["ro@%", "8.0.36"]]);
      if (sql === "SHOW GRANTS") return one("Grants", ["GRANT USAGE ON *.* TO `ro`@`%`", "GRANT `app_rw`@`%` TO `ro`@`%`"]);
      if (sql === "SELECT CURRENT_ROLE()") return one("r", [o.role]);
      if (sql.startsWith("SHOW GRANTS FOR CURRENT_USER() USING")) return o.using === "error" || !o.using ? { error: [1064, "syntax"] } : one("Grants", o.using);
      return "ok";
    });
  // 角色里有写权限：SHOW GRANTS 那两行看着是只读的
  const rw = server({ role: "`app_rw`@`%`", using: ["GRANT PROCESS ON *.* TO `ro`@`%`", "GRANT SELECT, INSERT, DELETE ON `app`.* TO `ro`@`%`"] });
  const a = await probeMysql(rw);
  assert.equal(a.ok, true, a.error);
  assert.ok(a.warnings.some((w) => w.includes("读之外的权限（INSERT、DELETE）")), a.warnings.join("\n"));
  assert.ok(rw.queries.includes("SHOW GRANTS FOR CURRENT_USER() USING `app_rw`@`%`"));
  // 角色里只有读：不报
  const ro = await probeMysql(server({ role: "`app_ro`@`%`", using: ["GRANT PROCESS ON *.* TO `ro`@`%`", "GRANT SELECT ON `app`.* TO `ro`@`%`"] }));
  assert.deepEqual(ro.warnings, []);
  // 有角色但没生效
  const none = await probeMysql(server({ role: "NONE" }));
  assert.ok(none.warnings.some((w) => w.includes("登录时没有生效")));
  // 展不开
  const broken = await probeMysql(server({ role: "`app_rw`@`%`", using: "error" }));
  assert.ok(broken.warnings.some((w) => w.includes("没能展开角色里的权限")));
});

test("服务器读账号：root、docker / lxd / disk 组、免密 sudo、sudo 组都要提；普通账号不提", () => {
  assert.deepEqual(serverWarnings("uid=1001(deploy) gid=1001(deploy) groups=1001(deploy),4(adm)", "no"), []);
  assert.match(serverWarnings("uid=0(root) gid=0(root) groups=0(root)", "nopasswd").join("\n"), /读账号是 root/);
  const many = serverWarnings("uid=1001(deploy) gid=1001(deploy) groups=1001(deploy),998(docker),110(lxd),6(disk),27(sudo)", "no").join("\n");
  for (const what of ["docker 组", "lxd 组", "disk 组", "sudo / wheel 组"]) assert.ok(many.includes(what), what);
  assert.match(serverWarnings("uid=1001(deploy) gid=1001(deploy) groups=1001(deploy),10(wheel)", "nopasswd").join("\n"), /sudo 不用密码/);
  assert.doesNotMatch(serverWarnings("uid=1001(deploy) groups=10(wheel)", "nopasswd").join("\n"), /知道密码就是 root/, "已经说了免密，不再说一遍要密码的那句");
  // 账号名里带这几个字不算
  assert.deepEqual(serverWarnings("uid=1001(dockeradmin) gid=1001(dockeradmin) groups=1001(dockeradmin)", "no"), []);
});

test("服务器：登录时打印的杂话不影响；检查脚本没跑成（没拿到 id）是连不上，不是连通", async () => {
  const ssh = (out: string, code = 0) =>
    envWith({ ssh: async () => ({ out: Buffer.from(out), truncated: false, code, sshError: "", timedOut: false, ms: 1 }) });
  const run = async (e: ReturnType<typeof ssh>): Promise<Awaited<ReturnType<typeof probe>>> => probe(e.env, (await e.store.save({ kind: "server", name: "web", host: "10.0.0.5" })) as Conn);
  const fine = await run(ssh("Welcome to Ubuntu!\nLast login: yesterday\nid=uid=1001(deploy) gid=1001(deploy) groups=1001(deploy)\nos=Ubuntu 24.04\ndocker=none\njournal=yes\nsudo=no\n"));
  assert.equal(fine.ok, true, fine.error);
  assert.ok(fine.facts[0]?.includes("uid=1001(deploy)"));
  assert.ok(fine.facts.includes("系统：Ubuntu 24.04"));
  assert.deepEqual(fine.warnings, []);
  const csh = await run(ssh("Unmatched '.\n", 1));
  assert.equal(csh.ok, false);
  assert.match(csh.error ?? "", /跑不了检查脚本.*Unmatched/);
  const empty = await run(ssh("", 127));
  assert.equal(empty.ok, false);
});
