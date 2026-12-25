/**
 * 「测试连接」（adr-032 §4）：连一次，顺带查账号权限给主人看——这是只读的真边界。
 * 结果是给主人看的中文：一行行事实，加上要留意的警告。
 */
import { type Env, openMysql, openRedis, sshTarget } from "./kit.ts";
import { formatReply, type Reply, RedisError } from "./redis.ts";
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

const WRITE_GRANTS = /\b(ALL PRIVILEGES|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|INDEX|REFERENCES|TRIGGER|EXECUTE|CREATE ROUTINE|ALTER ROUTINE|EVENT|LOCK TABLES|FILE|SUPER|GRANT OPTION|SHUTDOWN|RELOAD)\b/i;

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

async function serverFacts(env: Env, c: ServerConn, role: Role, label: string, facts: string[], warnings: string[]) {
  const t = sshTarget(c, role);
  const r = await env.ssh(t, wrapRemote(SERVER_CHECK, { timeout: 15, maxBytes: 8192 }), { timeoutMs: 30000, maxBytes: 8192, ...(env.signal ? { signal: env.signal } : {}) });
  if (r.code === undefined) throw new Error(explainSsh(r.sshError, t));
  const kv = Object.fromEntries(
    r.out
      .toString("utf8")
      .split("\n")
      .map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]),
  );
  const id = String(kv.id ?? "");
  facts.push(`${label}：${id || "（没取到 id）"}`);
  if (kv.os) facts.push(`系统：${kv.os}`);
  facts.push(
    `docker：${{ direct: "能直接用", sudo: "经 sudo 能用", denied: "装了但这个账号用不了", none: "没装" }[kv.docker as string] ?? "不确定"}；journalctl：${{ yes: "能读", no: "读不了（不在 systemd-journal / adm 组）", none: "没有" }[kv.journal as string] ?? "不确定"}`,
  );
  if (role === "read") {
    if (/\buid=0\b/.test(id)) warnings.push("读账号是 root：只读全靠插件的闸门，建议换一个普通账号");
    else if (/\(docker\)/.test(id)) warnings.push("读账号在 docker 组里：docker 组等于 root，能起特权容器改宿主机。建议移出 docker 组，用 sudoers 只放行 docker ps / logs / inspect / stats（见插件 README）");
    if (kv.sudo === "nopasswd") warnings.push("读账号 sudo 不用密码：AI 自带的 shell 绕开插件就能改任何东西，建议收紧 sudoers");
  }
}

async function probeServer(env: Env, c: ServerConn, facts: string[], warnings: string[]) {
  await serverFacts(env, c, "read", "读账号", facts, warnings);
  if (c.mode === "operate" && (c.opUser || c.opIdentityFile)) await serverFacts(env, c, "op", "操作账号", facts, warnings);
}

async function mysqlGrants(env: Env, c: MysqlConn, role: Role): Promise<{ user: string; version: string; grants: string[]; tls: boolean; verified: boolean }> {
  const s = await openMysql(env, c, role);
  try {
    const lim = { maxRows: 50, maxCell: 4000, maxBytes: 64 * 1024 };
    const [who] = await s.query("SELECT CURRENT_USER(), VERSION()", lim);
    const [g] = await s.query("SHOW GRANTS", lim);
    return {
      user: String(who?.rows[0]?.[0] ?? ""),
      version: String(who?.rows[0]?.[1] ?? s.serverVersion),
      grants: (g?.rows ?? []).map((r) => String(r[0] ?? "")),
      tls: s.encrypted,
      verified: s.verified,
    };
  } finally {
    await s.close();
  }
}

async function probeMysql(env: Env, c: MysqlConn, facts: string[], warnings: string[]) {
  const r = await mysqlGrants(env, c, "read");
  facts.push(`MySQL ${r.version}，读账号 ${r.user}${r.tls ? (r.verified ? "，已加密（证书验证过）" : "，已加密（没验证证书）") : "，未加密"}${c.via ? "，经 SSH 隧道" : ""}`);
  for (const g of r.grants.slice(0, 8)) facts.push(`  ${g}`);
  const writes = r.grants.filter((g) => !/^GRANT USAGE ON/i.test(g) && WRITE_GRANTS.test(g.replace(/ ON .*/i, "")));
  if (writes.length) warnings.push("读账号有写权限：只读靠的是插件的闸门（只读事务 + 语句白名单），建议换成只有 SELECT, SHOW VIEW, PROCESS 的账号");
  if (!r.grants.some((g) => /\bPROCESS\b|ALL PRIVILEGES/i.test(g))) warnings.push("读账号没有 PROCESS 权限：db_status 只看得到自己的连接");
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
  /** 看不了 ACL 时实测：能写 true、被拒 false、说不准 undefined */
  canWrite: boolean | undefined;
  version: string;
  role: string;
}

/** 一个肯定不存在的键：在它上面 PEXPIRE，能写就回 0（什么也没改），不能写就 NOPERM / READONLY */
const PROBE_KEY = "__deskmate_probe_never_exists__";

async function redisAcl(env: Env, c: RedisConn, role: Role): Promise<RedisWho> {
  const r = await openRedis(env, c, role);
  try {
    const configured = (role === "op" ? (c.opUser ?? c.user) : c.user) ?? "default";
    const who = await r.call(["ACL", "WHOAMI"]);
    const noAcl = who instanceof RedisError && !/NOPERM/i.test(who.message);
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
    let canWrite: boolean | undefined;
    if (rules === undefined) {
      const w = await r.call(["PEXPIRE", PROBE_KEY, "1"]);
      if (typeof w === "number") canWrite = true;
      else if (w instanceof RedisError && /NOPERM|READONLY/i.test(w.message)) canWrite = false;
    }
    return { who: noAcl ? "default（服务器不支持 ACL）" : name, rules, canWrite, version, role: roleName };
  } finally {
    r.close();
  }
}

function writes(r: RedisWho): boolean | undefined {
  if (r.rules === undefined) return r.canWrite;
  const rules = r.rules.toLowerCase();
  return rules.includes("+@all") || (rules.includes("+@write") && !rules.includes("-@write"));
}

function rulesLine(r: RedisWho): string {
  if (r.rules !== undefined) return r.rules;
  const tried = r.canWrite === true ? "能写" : r.canWrite === false ? "被拒（只读）" : "说不准";
  return `这个用户看不了自己的 ACL；在一个不存在的键上试了一条写命令：${tried}`;
}

async function probeRedis(env: Env, c: RedisConn, facts: string[], warnings: string[]) {
  const r = await redisAcl(env, c, "read");
  facts.push(`Redis ${r.version}（${r.role === "slave" ? "从库" : r.role === "master" ? "主库" : r.role}），用户 ${r.who}${c.via ? "，经 SSH 隧道" : ""}`);
  facts.push(`  命令权限：${rulesLine(r)}`);
  if (writes(r) !== false)
    warnings.push("读用户能写（或说不准）：只读靠的是插件只发读命令，建议建一个 +@read -@dangerous -keys 的 ACL 用户（见插件 README），或连从库");
  if (c.mode === "operate" && c.opUser) {
    const op = await redisAcl(env, c, "op");
    facts.push(`操作用户 ${op.who}：${rulesLine(op)}`);
  }
}
