import { openMysql, openRedis, sshTarget } from "./kit.js";
import { formatReply, RedisError } from "./redis.js";
import { wrapRemote } from "./shell.js";
import { explainSsh } from "./ssh.js";
const READ_PRIVILEGES = new Set([
    "USAGE",
    "SELECT",
    "SHOW VIEW",
    "PROCESS",
    "SHOW DATABASES",
    "REPLICATION CLIENT",
    "SLAVE MONITOR",
    "BINLOG MONITOR",
    "SHOW_ROUTINE"
]);
export function readGrants(grants) {
    const writes = new Set();
    const roles = [];
    let process = false;
    for (const g of grants){
        const m = /^GRANT\s+(.*?)\s+ON\s+/is.exec(g);
        if (!m) {
            const role = /^GRANT\s+(.+?)\s+TO\s+/is.exec(g)?.[1];
            if (role) roles.push(...role.split(",").map((r)=>r.trim()));
            continue;
        }
        for (const raw of m[1].replace(/\([^)]*\)/g, "").split(",")){
            const p = raw.trim().toUpperCase();
            if (!p) continue;
            if (p === "PROCESS" || p === "ALL PRIVILEGES" || p === "ALL") process = true;
            if (!READ_PRIVILEGES.has(p)) writes.add(p);
        }
        if (/WITH GRANT OPTION/i.test(g)) writes.add("GRANT OPTION");
    }
    return {
        writes: [
            ...writes
        ],
        roles,
        process
    };
}
export async function probe(env, c) {
    const at = Date.now();
    const facts = [];
    const warnings = [];
    try {
        if (c.kind === "server") await probeServer(env, c, facts, warnings);
        else if (c.kind === "mysql") await probeMysql(env, c, facts, warnings);
        else await probeRedis(env, c, facts, warnings);
        return {
            ok: true,
            ms: Date.now() - at,
            facts,
            warnings
        };
    } catch (e) {
        return {
            ok: false,
            ms: Date.now() - at,
            facts,
            warnings,
            error: e instanceof Error ? e.message : String(e)
        };
    }
}
const SERVER_CHECK = `echo "id=$(id)"
echo "os=$( (. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME") || uname -sr)"
if command -v docker >/dev/null 2>&1; then
  if docker version >/dev/null 2>&1; then echo "docker=direct"; elif sudo -n docker ps -q >/dev/null 2>&1; then echo "docker=sudo"; else echo "docker=denied"; fi
else echo "docker=none"; fi
if command -v journalctl >/dev/null 2>&1; then journalctl -n 1 -q --no-pager >/dev/null 2>&1 && echo "journal=yes" || echo "journal=no"; else echo "journal=none"; fi
sudo -n true >/dev/null 2>&1 && echo "sudo=nopasswd" || echo "sudo=no"`;
export function serverWarnings(id, sudo) {
    const out = [];
    const inGroup = (g)=>new RegExp(`\\(${g}\\)`).test(id);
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
async function serverFacts(env, c, role, label, facts, warnings) {
    const t = sshTarget(c, role);
    const r = await env.ssh(t, wrapRemote(SERVER_CHECK, {
        timeout: 15,
        maxBytes: 8192
    }), {
        timeoutMs: 30000,
        maxBytes: 8192,
        ...env.signal ? {
            signal: env.signal
        } : {}
    });
    if (r.code === undefined) throw new Error(explainSsh(r.sshError, t));
    const lines = r.out.toString("utf8").split("\n");
    const kv = Object.fromEntries(lines.filter((l)=>/^[a-z]+=/.test(l)).map((l)=>[
            l.slice(0, l.indexOf("=")),
            l.slice(l.indexOf("=") + 1)
        ]));
    const id = String(kv.id ?? "");
    if (!id) throw new Error(`连上了，但在服务器上跑不了检查脚本（登录 shell 要是 sh / bash 这一类的）。它回的是：${lines.find((l)=>l.trim())?.slice(0, 200) ?? "（什么都没回）"}`);
    facts.push(`${label}：${id}`);
    if (kv.os) facts.push(`系统：${kv.os}`);
    facts.push(`docker：${{
        direct: "能直接用",
        sudo: "经 sudo 能用",
        denied: "装了但这个账号用不了",
        none: "没装"
    }[kv.docker] ?? "不确定"}；journalctl：${{
        yes: "能读",
        no: "读不了（不在 systemd-journal / adm 组）",
        none: "没有"
    }[kv.journal] ?? "不确定"}`);
    if (role === "read") warnings.push(...serverWarnings(id, kv.sudo));
}
async function probeServer(env, c, facts, warnings) {
    await serverFacts(env, c, "read", "读账号", facts, warnings);
    if (c.mode === "operate" && (c.opUser || c.opIdentityFile)) await serverFacts(env, c, "op", "操作账号", facts, warnings);
}
async function mysqlGrants(env, c, role) {
    const s = await openMysql(env, c, role);
    try {
        const lim = {
            maxRows: 50,
            maxCell: 4000,
            maxBytes: 64 * 1024
        };
        const [who] = await s.query("SELECT CURRENT_USER(), VERSION()", lim);
        const [g] = await s.query("SHOW GRANTS", lim);
        let grants = (g?.rows ?? []).map((r)=>String(r[0] ?? ""));
        let roleNote;
        const { roles } = readGrants(grants);
        if (roles.length) {
            try {
                const active = String((await s.query("SELECT CURRENT_ROLE()", lim))[0]?.rows[0]?.[0] ?? "");
                if (active && active.toUpperCase() !== "NONE") {
                    const [x] = await s.query(`SHOW GRANTS FOR CURRENT_USER() USING ${active}`, lim);
                    grants = (x?.rows ?? []).map((r)=>String(r[0] ?? ""));
                } else roleNote = `这个账号有角色（${roles.join("、")}）但登录时没有生效的；应用里 SET ROLE 之后的权限这里看不到`;
            } catch  {
                roleNote = `这个账号带角色（${roles.join("、")}），没能展开角色里的权限：实际权限以角色为准，这里确认不了它只读`;
            }
        }
        return {
            user: String(who?.rows[0]?.[0] ?? ""),
            version: String(who?.rows[0]?.[1] ?? s.serverVersion),
            grants,
            tls: s.encrypted,
            verified: s.verified,
            ...roleNote ? {
                roleNote
            } : {}
        };
    } finally{
        await s.close();
    }
}
async function probeMysql(env, c, facts, warnings) {
    const r = await mysqlGrants(env, c, "read");
    facts.push(`MySQL ${r.version}，读账号 ${r.user}${r.tls ? r.verified ? "，已加密（证书验证过）" : "，已加密（没验证证书）" : "，未加密"}${c.via ? "，经 SSH 隧道" : ""}`);
    for (const g of r.grants.slice(0, 8))facts.push(`  ${g}`);
    const found = readGrants(r.grants);
    if (found.writes.length) warnings.push(`读账号有读之外的权限（${found.writes.slice(0, 6).join("、")}）：只读靠的是插件的闸门（只读事务 + 语句白名单），建议换成只有 SELECT, SHOW VIEW, PROCESS 的账号`);
    if (r.roleNote) warnings.push(r.roleNote);
    if (!found.process) warnings.push("读账号没有 PROCESS 权限：db_status 只看得到自己的连接");
    if (c.mode === "operate" && c.opUser) {
        const op = await mysqlGrants(env, c, "op");
        facts.push(`操作账号 ${op.user}`);
        for (const g of op.grants.slice(0, 8))facts.push(`  ${g}`);
    }
    if (c.mode === "operate" && !c.opUser) warnings.push("可操作但没配操作账号：db_execute 会用读账号，能不能写由读账号的权限决定");
}
const rstr = (v)=>typeof v === "string" ? v : formatReply(v);
const PROBE_KEY = "__deskmate_probe_never_exists__";
export const NOOP_WRITES = [
    [
        "SET",
        PROBE_KEY,
        "1",
        "XX"
    ],
    [
        "DEL",
        PROBE_KEY
    ],
    [
        "PEXPIRE",
        PROBE_KEY,
        "1"
    ],
    [
        "LPUSHX",
        PROBE_KEY,
        "1"
    ],
    [
        "HDEL",
        PROBE_KEY,
        "f"
    ],
    [
        "SREM",
        PROBE_KEY,
        "m"
    ],
    [
        "ZREM",
        PROBE_KEY,
        "m"
    ]
];
async function tryWrites(r) {
    let refused = 0;
    for (const argv of NOOP_WRITES){
        const v = await r.call(argv);
        if (!(v instanceof RedisError)) return true;
        if (/READONLY/i.test(v.message)) return false;
        if (/NOPERM/i.test(v.message) && !/access.*key/i.test(v.message)) refused++;
    }
    return refused === NOOP_WRITES.length ? false : undefined;
}
const READ_CATEGORIES = new Set([
    "@read",
    "@connection",
    "@pubsub",
    "@transaction"
]);
const READ_COMMANDS = new Set("get mget strlen getrange substr exists type ttl pttl expiretime pexpiretime scan randomkey dbsize dump object touch hget hmget hgetall hlen hkeys hvals hscan hexists hstrlen hrandfield llen lrange lindex lpos scard smembers sismember smismember sscan srandmember zcard zrange zrangebyscore zrevrange zrevrangebyscore zscore zmscore zscan zrank zrevrank zcount xlen xrange xrevrange xinfo xpending pfcount bitcount bitpos getbit geopos geodist info ping echo select role time lastsave command auth hello quit readonly memory|usage memory|stats memory|doctor slowlog|get slowlog|len latency|latest latency|history latency|doctor client|list client|info client|id client|getname config|get acl|whoami acl|cat cluster|info cluster|nodes cluster|slots cluster|shards cluster|myid cluster|keyslot".split(" "));
export function aclWrites(rules) {
    let write = false;
    let maybe = false;
    for (const t of rules.toLowerCase().split(/\s+/).filter(Boolean)){
        if (t === "+@all" || t === "allcommands") write = true;
        else if (t === "-@all" || t === "nocommands") {
            write = false;
            maybe = false;
        } else if (t === "+@write") write = true;
        else if (t === "-@write") {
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
async function redisAcl(env, c, role) {
    const r = await openRedis(env, c, role);
    try {
        const configured = (role === "op" ? c.opUser ?? c.user : c.user) ?? "default";
        const who = await r.call([
            "ACL",
            "WHOAMI"
        ]);
        const noAcl = who instanceof RedisError && /unknown command|unknown subcommand/i.test(who.message);
        const name = typeof who === "string" ? who : configured;
        const info = await r.call([
            "INFO",
            "server"
        ]);
        const version = /redis_version:(\S+)/.exec(rstr(info))?.[1] ?? "?";
        const roleReply = await r.call([
            "ROLE"
        ]);
        const roleName = Array.isArray(roleReply) ? String(roleReply[0]) : "?";
        let rules;
        if (!noAcl) {
            const user = await r.call([
                "ACL",
                "GETUSER",
                name
            ]);
            if (Array.isArray(user)) {
                const i = user.findIndex((x)=>x === "commands");
                rules = i >= 0 ? rstr(user[i + 1]) : undefined;
            }
        }
        const canWrite = await tryWrites(r);
        return {
            who: noAcl ? `${name}（服务器不支持 ACL）` : name,
            rules,
            canWrite,
            version,
            role: roleName
        };
    } finally{
        r.close();
    }
}
export function writes(r) {
    if (r.canWrite === true) return true;
    if (r.rules === undefined) return r.canWrite;
    const byRules = aclWrites(r.rules);
    if (byRules === true) return true;
    return byRules === false ? false : undefined;
}
function rulesLine(r) {
    const tried = r.canWrite === true ? "能写" : r.canWrite === false ? "都被拒（只读）" : "说不准";
    const probe = `在一个不存在的键上试了几条什么也不改的写命令：${tried}`;
    return r.rules !== undefined ? `${r.rules}；${probe}` : `这个用户看不了自己的 ACL；${probe}`;
}
async function probeRedis(env, c, facts, warnings) {
    const r = await redisAcl(env, c, "read");
    facts.push(`Redis ${r.version}（${r.role === "slave" ? "从库" : r.role === "master" ? "主库" : r.role}），用户 ${r.who}${c.tls === "verify" ? "，已加密（证书验证过）" : c.tls !== "off" ? "，已加密（没验证证书）" : ""}${c.via ? "，经 SSH 隧道" : ""}`);
    facts.push(`  命令权限：${rulesLine(r)}`);
    if (writes(r) !== false) warnings.push("读用户能写（或说不准）：只读靠的是插件只发读命令，建议建一个 +@read -@dangerous -keys 的 ACL 用户（见插件 README），或连从库");
    if (c.mode === "operate" && c.opUser) {
        const op = await redisAcl(env, c, "op");
        facts.push(`操作用户 ${op.who}：${rulesLine(op)}`);
    }
}
