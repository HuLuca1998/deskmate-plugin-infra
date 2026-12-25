/**
 * 「测试连接」（adr-032 §4）：连一次，顺带查账号权限给主人看——这是只读的真边界。
 * 结果是给主人看的中文：一行行事实，加上要留意的警告。
 */
import { type Env, openMysql, openRedis, sshTarget } from "./kit.ts";
import { formatReply, type RedisSession, type Reply, RedisError } from "./redis.ts";
import { wrapRemote } from "./shell.ts";
import { explainSsh } from "./ssh.ts";
import type { Role } from "./store.ts";
import type { Conn, MysqlConn, RedisConn, ServerConn } from "./types.ts";

export interface ProbeResult {
  ok: boolean;
  ms: number;
  facts: string[];
  warnings: string[];
  error?: string;
}

/** 只读账号该有的权限就这些；别的（含 8.0 的各种 *_ADMIN 动态权限、以后新加的）一律算「能改东西」 */
const READ_PRIVILEGES = new Set(["USAGE", "SELECT", "SHOW VIEW", "PROCESS", "SHOW DATABASES", "REPLICATION CLIENT", "SLAVE MONITOR", "BINLOG MONITOR", "SHOW_ROUTINE"]);

export interface GrantFindings {
  /** 读之外的权限（去重） */
  writes: string[];
  /** 授给这个账号的角色：SHOW GRANTS 不带 USING 时不展开它们里面的权限 */
  roles: string[];
  process: boolean;
}

/** SHOW GRANTS 的每一行里有什么 */
export function readGrants(grants: string[]): GrantFindings {
  const writes = new Set<string>();
  const roles: string[] = [];
  let process = false;
  for (const g of grants) {
    const m = /^GRANT\s+(.*?)\s+ON\s+/is.exec(g);
    if (!m) {
      // 没有 ON 的是授角色：GRANT `app_rw`@`%` TO `ro`@`%`
      const role = /^GRANT\s+(.+?)\s+TO\s+/is.exec(g)?.[1];
      if (role) roles.push(...role.split(",").map((r) => r.trim()));
      continue;
    }
    // 列级授权 SELECT (a, b) 的括号去掉再按逗号分
    for (const raw of (m[1] as string).replace(/\([^)]*\)/g, "").split(",")) {
      const p = raw.trim().toUpperCase();
      if (!p) continue;
      if (p === "PROCESS" || p === "ALL PRIVILEGES" || p === "ALL") process = true;
      if (!READ_PRIVILEGES.has(p)) writes.add(p);
    }
    if (/WITH GRANT OPTION/i.test(g)) writes.add("GRANT OPTION");
  }
  return { writes: [...writes], roles, process };
}

export async function probe(env: Env, c: Conn): Promise<ProbeResult> {
  const at = Date.now();
  const facts: string[] = [];
  const warnings: string[] = [];
  try {
    if (c.kind === "server") await probeServer(env, c, facts, warnings);
    else if (c.kind === "mysql") await probeMysql(env, c, facts, warnings);
    else await probeRedis(env, c, facts, warnings);
    return { ok: true, ms: Date.now() - at, facts, warnings };
  } catch (e) {
    return { ok: false, ms: Date.now() - at, facts, warnings, error: e instanceof Error ? e.message : String(e) };
  }
}

const SERVER_CHECK = `echo "id=$(id)"
echo "os=$( (. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME") || uname -sr)"
if command -v docker >/dev/null 2>&1; then
  if docker version >/dev/null 2>&1; then echo "docker=direct"; elif sudo -n docker ps -q >/dev/null 2>&1; then echo "docker=sudo"; else echo "docker=denied"; fi
else echo "docker=none"; fi
if command -v journalctl >/dev/null 2>&1; then journalctl -n 1 -q --no-pager >/dev/null 2>&1 && echo "journal=yes" || echo "journal=no"; else echo "journal=none"; fi
sudo -n true >/dev/null 2>&1 && echo "sudo=nopasswd" || echo "sudo=no"`;

/** 读账号的 id 输出里看得出的风险：等同 root 的组、root 本人 */
export function serverWarnings(id: string, sudo: string | undefined): string[] {
  const out: string[] = [];
  const inGroup = (g: string) => new RegExp(`\\(${g}\\)`).test(id);
  if (/\buid=0\b/.test(id)) out.push("读账号是 root：只读全靠插件的闸门，建议换一个普通账号");
  else {
    if (inGroup("docker")) out.push("读账号在 docker 组里：docker 组等于 root，能起特权容器改宿主机。建议移出 docker 组，用 sudoers 只放行 docker ps / logs / inspect / stats（见插件 README）");
    if (inGroup("lxd") || inGroup("lxc")) out.push("读账号在 lxd 组里：和 docker 组一样等于 root（能起特权容器挂宿主机的盘）。建议移出这个组");
    if (inGroup("disk")) out.push("读账号在 disk 组里：能直接读写磁盘设备，绕过文件权限。建议移出这个组");
    if (sudo !== "nopasswd" && (inGroup("sudo") || inGroup("wheel") || inGroup("admin"))) out.push("读账号在 sudo / wheel 组里：知道密码就是 root（插件自己不会用，AI 自带的 shell 可能来问你要密码）。建议换一个不在这个组里的账号");
  }
  if (sudo === "nopasswd") out.push("读账号 sudo 不用密码：AI 自带的 shell 绕开插件就能改任何东西，建议收紧 sudoers");
  return out;
}

async function serverFacts(env: Env, c: ServerConn, role: Role, label: string, facts: string[], warnings: string[]) {
  const t = sshTarget(c, role);
  const r = await env.ssh(t, wrapRemote(SERVER_CHECK, { timeout: 15, maxBytes: 8192 }), { timeoutMs: 30000, maxBytes: 8192, ...(env.signal ? { signal: env.signal } : {}) });
  if (r.code === undefined) throw new Error(explainSsh(r.sshError, t));
  // 只认 名字=值 的行：登录时 profile 打印的东西会混在前面
  const lines = r.out.toString("utf8").split("\n");
  const kv = Object.fromEntries(lines.filter((l) => /^[a-z]+=/.test(l)).map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));
  const id = String(kv.id ?? "");
  // 连上了但检查脚本没跑成（登录 shell 不是 sh 系的、被限制的 shell）：不能算连通
  if (!id) throw new Error(`连上了，但在服务器上跑不了检查脚本（登录 shell 要是 sh / bash 这一类的）。它回的是：${lines.find((l) => l.trim())?.slice(0, 200) ?? "（什么都没回）"}`);
  facts.push(`${label}：${id}`);
  if (kv.os) facts.push(`系统：${kv.os}`);
  facts.push(
    `docker：${{ direct: "能直接用", sudo: "经 sudo 能用", denied: "装了但这个账号用不了", none: "没装" }[kv.docker as string] ?? "不确定"}；journalctl：${{ yes: "能读", no: "读不了（不在 systemd-journal / adm 组）", none: "没有" }[kv.journal as string] ?? "不确定"}`,
  );
  if (role === "read") warnings.push(...serverWarnings(id, kv.sudo));
}

async function probeServer(env: Env, c: ServerConn, facts: string[], warnings: string[]) {
  await serverFacts(env, c, "read", "读账号", facts, warnings);
  if (c.mode === "operate" && (c.opUser || c.opIdentityFile)) await serverFacts(env, c, "op", "操作账号", facts, warnings);
}

async function mysqlGrants(env: Env, c: MysqlConn, role: Role): Promise<{ user: string; version: string; grants: string[]; tls: boolean; verified: boolean; roleNote?: string }> {
  const s = await openMysql(env, c, role);
  try {
    const lim = { maxRows: 50, maxCell: 4000, maxBytes: 64 * 1024 };
    const [who] = await s.query("SELECT CURRENT_USER(), VERSION()", lim);
    const [g] = await s.query("SHOW GRANTS", lim);
    let grants = (g?.rows ?? []).map((r) => String(r[0] ?? ""));
    let roleNote: string | undefined;
    const { roles } = readGrants(grants);
    if (roles.length) {
      // 权限经角色给的：SHOW GRANTS 只列出角色名。把当前生效的角色展开来看；展不开就照实说
      try {
        const active = String((await s.query("SELECT CURRENT_ROLE()", lim))[0]?.rows[0]?.[0] ?? "");
        if (active && active.toUpperCase() !== "NONE") {
          const [x] = await s.query(`SHOW GRANTS FOR CURRENT_USER() USING ${active}`, lim);
          grants = (x?.rows ?? []).map((r) => String(r[0] ?? ""));
        } else roleNote = `这个账号有角色（${roles.join("、")}）但登录时没有生效的；应用里 SET ROLE 之后的权限这里看不到`;
      } catch {
        roleNote = `这个账号带角色（${roles.join("、")}），没能展开角色里的权限：实际权限以角色为准，这里确认不了它只读`;
      }
    }
    return {
      user: String(who?.rows[0]?.[0] ?? ""),
      version: String(who?.rows[0]?.[1] ?? s.serverVersion),
      grants,
      tls: s.encrypted,
      verified: s.verified,
      ...(roleNote ? { roleNote } : {}),
    };
  } finally {
    await s.close();
  }
}

async function probeMysql(env: Env, c: MysqlConn, facts: string[], warnings: string[]) {
  const r = await mysqlGrants(env, c, "read");
  facts.push(`MySQL ${r.version}，读账号 ${r.user}${r.tls ? (r.verified ? "，已加密（证书验证过）" : "，已加密（没验证证书）") : "，未加密"}${c.via ? "，经 SSH 隧道" : ""}`);
  for (const g of r.grants.slice(0, 8)) facts.push(`  ${g}`);
  const found = readGrants(r.grants);
  if (found.writes.length)
    warnings.push(`读账号有读之外的权限（${found.writes.slice(0, 6).join("、")}）：只读靠的是插件的闸门（只读事务 + 语句白名单），建议换成只有 SELECT, SHOW VIEW, PROCESS 的账号`);
  if (r.roleNote) warnings.push(r.roleNote);
  if (!found.process) warnings.push("读账号没有 PROCESS 权限：db_status 只看得到自己的连接");
  if (c.mode === "operate" && c.opUser) {
    const op = await mysqlGrants(env, c, "op");
    facts.push(`操作账号 ${op.user}`);
    for (const g of op.grants.slice(0, 8)) facts.push(`  ${g}`);
  }
  if (c.mode === "operate" && !c.opUser) warnings.push("可操作但没配操作账号：db_execute 会用读账号，能不能写由读账号的权限决定");
}

const rstr = (v: Reply) => (typeof v === "string" ? v : formatReply(v));

interface RedisWho {
  who: string;
  /** ACL 里的命令规则；看不了是 undefined */
  rules: string | undefined;
  /** 在一个不存在的键上实测：能写 true、每条都被拒 false、说不准 undefined */
  canWrite: boolean | undefined;
  version: string;
  role: string;
}

/** 一个肯定不存在的键 */
const PROBE_KEY = "__deskmate_probe_never_exists__";
/**
 * 对一个不存在的键什么也不会改的写命令（SET … XX 只改已有的键、DEL / PEXPIRE / *REM 找不到键就回 0）。
 * 逐条试：ACL 可以一条条放行命令，只试一条 PEXPIRE 看不出 +set +del 这种用户能写。
 */
export const NOOP_WRITES: string[][] = [
  ["SET", PROBE_KEY, "1", "XX"],
  ["DEL", PROBE_KEY],
  ["PEXPIRE", PROBE_KEY, "1"],
  ["LPUSHX", PROBE_KEY, "1"],
  ["HDEL", PROBE_KEY, "f"],
  ["SREM", PROBE_KEY, "m"],
  ["ZREM", PROBE_KEY, "m"],
];

async function tryWrites(r: RedisSession): Promise<boolean | undefined> {
  let refused = 0;
  for (const argv of NOOP_WRITES) {
    const v = await r.call(argv);
    if (!(v instanceof RedisError)) return true;
    // 从库：哪条写命令都不行
    if (/READONLY/i.test(v.message)) return false;
    // 这条命令不让用；「键不让碰」（用户只许某些前缀的键）不算，那种说不准
    if (/NOPERM/i.test(v.message) && !/access.*key/i.test(v.message)) refused++;
  }
  return refused === NOOP_WRITES.length ? false : undefined;
}

/** 这些类别里只有读命令 */
const READ_CATEGORIES = new Set(["@read", "@connection", "@pubsub", "@transaction"]);
/** 逐条放行时认得的读命令（带子命令的写全）；不在里面的一律算「可能能写」 */
const READ_COMMANDS = new Set(
  "get mget strlen getrange substr exists type ttl pttl expiretime pexpiretime scan randomkey dbsize dump object touch hget hmget hgetall hlen hkeys hvals hscan hexists hstrlen hrandfield llen lrange lindex lpos scard smembers sismember smismember sscan srandmember zcard zrange zrangebyscore zrevrange zrevrangebyscore zscore zmscore zscan zrank zrevrank zcount xlen xrange xrevrange xinfo xpending pfcount bitcount bitpos getbit geopos geodist info ping echo select role time lastsave command auth hello quit readonly memory|usage memory|stats memory|doctor slowlog|get slowlog|len latency|latest latency|history latency|doctor client|list client|info client|id client|getname config|get acl|whoami acl|cat cluster|info cluster|nodes cluster|slots cluster|shards cluster|myid cluster|keyslot".split(" "),
);

/** ACL 的命令规则里看得出的：肯定能写 true、肯定只读 false、说不准 undefined */
export function aclWrites(rules: string): boolean | undefined {
  let write = false;
  let maybe = false;
  for (const t of rules.toLowerCase().split(/\s+/).filter(Boolean)) {
    if (t === "+@all" || t === "allcommands") write = true;
    else if (t === "-@all" || t === "nocommands") {
      write = false;
      maybe = false;
    } else if (t === "+@write") write = true;
    else if (t === "-@write") {
      // +@all 之后只收回 @write：改配置、关机这些管理命令还在
      if (write) maybe = true;
      write = false;
    } else if (t.startsWith("+@")) {
      if (!READ_CATEGORIES.has(t.slice(1))) maybe = true;
    } else if (t.startsWith("+")) {
      if (!READ_COMMANDS.has(t.slice(1))) maybe = true;
    }
  }
  return write ? true : maybe ? undefined : false;
}

async function redisAcl(env: Env, c: RedisConn, role: Role): Promise<RedisWho> {
  // 要密码而没填、填错：openRedis 里探的那一下就报出来了，不会走到下面被当成「连通」
  const r = await openRedis(env, c, role);
  try {
    const configured = (role === "op" ? (c.opUser ?? c.user) : c.user) ?? "default";
    const who = await r.call(["ACL", "WHOAMI"]);
    // 只有「不认识这条命令」才是老版本没有 ACL；别的错（没权限看）不是
    const noAcl = who instanceof RedisError && /unknown command|unknown subcommand/i.test(who.message);
    const name = typeof who === "string" ? who : configured;
    const info = await r.call(["INFO", "server"]);
    const version = /redis_version:(\S+)/.exec(rstr(info))?.[1] ?? "?";
    const roleReply = await r.call(["ROLE"]);
    const roleName = Array.isArray(roleReply) ? String(roleReply[0]) : "?";
    let rules: string | undefined;
    if (!noAcl) {
      const user = await r.call(["ACL", "GETUSER", name]);
      if (Array.isArray(user)) {
        const i = user.findIndex((x) => x === "commands");
        rules = i >= 0 ? rstr(user[i + 1] as Reply) : undefined;
      }
    }
    // 看不看得到规则都实测一遍：规则认不全（新类别、模块命令），实测只试了几条，两边合起来看
    const canWrite = await tryWrites(r);
    return { who: noAcl ? `${name}（服务器不支持 ACL）` : name, rules, canWrite, version, role: roleName };
  } finally {
    r.close();
  }
}

/** 读用户能不能写：实测能写、或规则里明摆着能写，就是能；两边都说不能才算只读；其余说不准 */
export function writes(r: { rules: string | undefined; canWrite: boolean | undefined }): boolean | undefined {
  if (r.canWrite === true) return true;
  if (r.rules === undefined) return r.canWrite;
  const byRules = aclWrites(r.rules);
  if (byRules === true) return true;
  return byRules === false ? false : undefined;
}

function rulesLine(r: RedisWho): string {
  const tried = r.canWrite === true ? "能写" : r.canWrite === false ? "都被拒（只读）" : "说不准";
  const probe = `在一个不存在的键上试了几条什么也不改的写命令：${tried}`;
  return r.rules !== undefined ? `${r.rules}；${probe}` : `这个用户看不了自己的 ACL；${probe}`;
}

async function probeRedis(env: Env, c: RedisConn, facts: string[], warnings: string[]) {
  const r = await redisAcl(env, c, "read");
  facts.push(`Redis ${r.version}（${r.role === "slave" ? "从库" : r.role === "master" ? "主库" : r.role}），用户 ${r.who}${c.tls === "verify" ? "，已加密（证书验证过）" : c.tls !== "off" ? "，已加密（没验证证书）" : ""}${c.via ? "，经 SSH 隧道" : ""}`);
  facts.push(`  命令权限：${rulesLine(r)}`);
  if (writes(r) !== false)
    warnings.push("读用户能写（或说不准）：只读靠的是插件只发读命令，建议建一个 +@read -@dangerous -keys 的 ACL 用户（见插件 README），或连从库");
  if (c.mode === "operate" && c.opUser) {
    const op = await redisAcl(env, c, "op");
    facts.push(`操作用户 ${op.who}：${rulesLine(op)}`);
  }
}
