import net from "node:net";
import { HANDSHAKE_TIMEOUT_MS, mysqlConnect } from "./mysql.js";
import { redisConnect } from "./redis.js";
import { sshRun, sshTunnel, tcpConnect } from "./ssh.js";
import { InputError } from "./types.js";
export function addressOf(c, all) {
    if (c.kind === "server") return `${c.user ? `${c.user}@` : ""}${c.host}${c.port ? `:${c.port}` : ""}`;
    const via = c.via ? all.find((x)=>x.id === c.via)?.name : undefined;
    const where = `${c.host}:${c.port}${c.kind === "mysql" ? c.database ? `/${c.database}` : "" : `/${c.db}`}`;
    return via ? `${where} via ${via}` : where;
}
const SECRET_KEY = /pass(word|phrase)?|secret|token/i;
export function redact(args) {
    return Object.fromEntries(Object.entries(args).map(([k, v])=>[
            k,
            SECRET_KEY.test(k) && v !== undefined && v !== null && v !== "" ? "***" : v
        ]));
}
export const OUT = {
    default: 32 * 1024,
    max: 64 * 1024
};
const rec = (v)=>typeof v === "object" && v !== null && !Array.isArray(v) ? v : undefined;
export function originOf(call) {
    const r = rec(call.origin);
    const s = (v)=>typeof v === "string" && v ? v : undefined;
    const resources = Array.isArray(r?.resources) ? r.resources.filter((x)=>typeof x === "string") : [];
    const session = s(r?.session);
    const project = s(r?.project);
    return {
        ...session ? {
            session
        } : {},
        ...project ? {
            project
        } : {},
        resources
    };
}
export const NO_CONNECTIONS = "No connections are enabled for this project. The owner chooses them in the project's settings (Resources section); connections not checked there are invisible here.";
export function visible(env, o) {
    const ids = new Set(o.resources);
    return env.store.list().filter((c)=>ids.has(c.id)).sort((a, b)=>a.name.localeCompare(b.name));
}
export function pick(env, o, name, kinds) {
    const list = visible(env, o);
    if (list.length === 0) throw new InputError(NO_CONNECTIONS);
    const want = list.filter((c)=>kinds.includes(c.kind));
    const names = want.map((c)=>c.name).join(", ") || "(none)";
    if (typeof name !== "string" || !name) {
        if (want.length === 1) return check(want[0]);
        throw new InputError(`Say which connection ("connection"). Available: ${names}`);
    }
    const c = want.find((x)=>x.name === name);
    if (!c) throw new InputError(`No connection named "${name}" here. Available: ${names}`);
    return check(c);
}
function check(c) {
    if (c.disabled) throw new InputError(`Connection "${c.name}" is disabled by the owner.`);
    return c;
}
export class Refused extends InputError {
    conn;
    constructor(message, conn){
        super(message);
        this.conn = conn;
    }
}
export function needOperate(c) {
    if (c.mode !== "operate") throw new InputError(`Connection "${c.name}" is read-only. Use the read tools, or ask the owner to switch it to operate mode in the Servers & Data page.`);
}
export function clip(text, max, hint = "narrow the request (tail / offset / grep / filters)") {
    if (text.length <= max) return {
        text,
        truncated: false
    };
    return {
        text: `${text.slice(0, max)}\n… [truncated at ${Math.round(max / 1024)}KB; ${hint}]`,
        truncated: true
    };
}
export function table(cols, rows) {
    const cellOf = (v)=>v === null || v === undefined ? "NULL" : String(v).replace(/[\t\r\n]+/g, " ");
    return [
        cols.join("\t"),
        ...rows.map((r)=>r.map(cellOf).join("\t"))
    ].join("\n");
}
export const int = (v, def, min, max)=>{
    const n = typeof v === "string" && v.trim() ? Number(v) : v;
    if (typeof n !== "number" || !Number.isFinite(n)) return def;
    return Math.min(max, Math.max(min, Math.floor(n)));
};
export const optStr = (v, max = 1000, label = "value")=>{
    if (typeof v !== "string" || !v.trim()) return undefined;
    if (v.length > max) throw new InputError(`"${label}" is too long (max ${max})`);
    return v;
};
export const reqPath = (v, label, max = 1024)=>{
    const p = reqStr(v, label, max);
    return p.startsWith("-") ? `./${p}` : p;
};
export const reqStr = (v, label, max = 4096)=>{
    if (typeof v !== "string" || !v.trim()) throw new InputError(`"${label}" is required`);
    if (v.length > max) throw new InputError(`"${label}" is too long (max ${max})`);
    return v;
};
export function sshTarget(c, role) {
    const op = role === "op";
    const user = op ? c.opUser ?? c.user : c.user;
    const identityFile = op ? c.opIdentityFile ?? c.identityFile : c.identityFile;
    return {
        host: c.host,
        ...c.port ? {
            port: c.port
        } : {},
        ...user ? {
            user
        } : {},
        ...identityFile ? {
            identityFile
        } : {}
    };
}
export async function linkTo(env, c) {
    if (!c.via) return stopOnAbort(env, await env.tcp(c.host, c.port));
    const via = env.store.get(c.via);
    if (!via || via.kind !== "server") throw new InputError(`Connection "${c.name}" goes through a server that no longer exists.`);
    return stopOnAbort(env, env.tunnel(sshTarget(via, "read"), c.host, c.port));
}
function stopOnAbort(env, link) {
    const signal = env.signal;
    if (!signal) return link;
    const stop = ()=>link.stream.destroy();
    if (signal.aborted) stop();
    else {
        signal.addEventListener("abort", stop, {
            once: true
        });
        link.stream.once("close", ()=>signal.removeEventListener("abort", stop));
    }
    return link;
}
const handshakeMs = (c)=>c.via ? HANDSHAKE_TIMEOUT_MS + 10000 : HANDSHAKE_TIMEOUT_MS;
const serverName = (host)=>net.isIP(host) ? {} : {
        servername: host
    };
async function withReason(link, p) {
    try {
        return await p;
    } catch (e) {
        const why = await link.reason();
        throw why ? new Error(why) : e;
    }
}
export async function openMysql(env, c, role) {
    const op = role === "op" && !!c.opUser;
    const link = await linkTo(env, c);
    return withReason(link, mysqlConnect({
        stream: link.stream,
        user: op ? c.opUser : c.user,
        password: await env.store.password(c.id, op ? "op" : "read"),
        ...c.database ? {
            database: c.database
        } : {},
        tls: c.tls,
        ...serverName(c.host),
        timeoutMs: handshakeMs(c)
    }));
}
export async function openRedis(env, c, role) {
    const op = role === "op" && !!c.opUser;
    const link = await linkTo(env, c);
    const user = op ? c.opUser : c.user;
    return withReason(link, redisConnect({
        stream: link.stream,
        ...user ? {
            user
        } : {},
        password: await env.store.password(c.id, op ? "op" : "read"),
        db: c.db,
        tls: c.tls !== "off",
        ...serverName(c.host),
        timeoutMs: handshakeMs(c)
    }));
}
export function tool(env, spec, work) {
    return {
        ...spec,
        async run (args, call) {
            const o = originOf(call);
            const at = Date.now();
            let conn;
            let summary = "";
            try {
                const r = await work(args, o);
                conn = r.conn;
                summary = r.summary ?? "";
                const head = conn ? `[${conn.name} · ${Date.now() - at}ms${r.truncated ? " · truncated" : ""}]\n` : "";
                const text = head + r.text;
                log(env, spec.name, args, o, at, {
                    ok: true,
                    conn,
                    summary,
                    text,
                    truncated: !!r.truncated
                });
                return {
                    content: [
                        {
                            type: "text",
                            text
                        }
                    ]
                };
            } catch (e) {
                const msg = e instanceof Error ? e.message : String(e);
                const named = typeof args.connection === "string" ? env.store.byName(args.connection) : undefined;
                const c = e instanceof Refused && e.conn ? e.conn : named && o.resources.includes(named.id) ? named : undefined;
                log(env, spec.name, args, o, at, {
                    ok: false,
                    conn: c,
                    summary,
                    text: msg,
                    truncated: false
                });
                return {
                    content: [
                        {
                            type: "text",
                            text: `Error: ${msg}`
                        }
                    ],
                    isError: true
                };
            }
        }
    };
}
function log(env, tool, args, o, at, r) {
    env.audit.write({
        id: env.audit.newId(at),
        at,
        tool,
        ...r.conn ? {
            conn: r.conn.id,
            connName: r.conn.name
        } : {},
        ...o.session ? {
            session: o.session
        } : {},
        ...o.project ? {
            project: o.project
        } : {},
        summary: (r.summary || summarize(args)).slice(0, 300),
        args: redact(args),
        ok: r.ok,
        ...r.ok ? {} : {
            error: r.text.slice(0, 500)
        },
        ms: Date.now() - at,
        size: r.text.length,
        truncated: r.truncated,
        output: r.text
    });
}
function summarize(args) {
    for (const k of [
        "command",
        "sql",
        "argv",
        "path",
        "pattern",
        "key",
        "match",
        "container",
        "unit",
        "tables"
    ]){
        const v = args[k];
        if (typeof v === "string" && v) return v;
        if (Array.isArray(v)) return v.map(String).join(" ");
    }
    return "";
}
