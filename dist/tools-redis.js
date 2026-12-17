import { clip, int, needOperate, OUT, openRedis, optStr, pick, reqStr, tool } from "./kit.js";
import { blockedCommand, formatReply, RedisError } from "./redis.js";
import { InputError } from "./types.js";
const CONN = {
    type: "string",
    description: "Redis connection name (see infra_list). Optional if the project has only one Redis."
};
async function withRedis(env, c, role, seconds, fn) {
    const r = await openRedis(env, c, role);
    let timedOut = false;
    const timer = setTimeout(()=>{
        timedOut = true;
        r.destroy();
    }, seconds * 1000);
    try {
        return await fn(r);
    } catch (e) {
        if (timedOut) throw new Error(`timed out after ${seconds}s`);
        throw e;
    } finally{
        clearTimeout(timer);
        r.close();
    }
}
async function soft(r, argv) {
    return r.call(argv);
}
const str = (v)=>typeof v === "string" ? v : v === null ? "" : formatReply(v);
const num = (v)=>typeof v === "number" ? v : undefined;
const SECTIONS = [
    "server",
    "clients",
    "memory",
    "persistence",
    "stats",
    "replication",
    "cpu",
    "keyspace",
    "errorstats"
];
const INFO_KEEP = {
    server: /^(redis_version|redis_mode|os|uptime_in_days|hz|maxclients|config_file)$/,
    clients: /^(connected_clients|blocked_clients|maxclients|client_recent_max_input_buffer|client_recent_max_output_buffer|rejected_connections)$/,
    memory: /^(used_memory_human|used_memory_rss_human|used_memory_peak_human|maxmemory_human|maxmemory_policy|mem_fragmentation_ratio|evicted_keys)$/
};
function pickInfo(raw) {
    const out = [];
    let section = "";
    for (const line of raw.split(/\r?\n/)){
        const m = /^# (\w+)/.exec(line);
        if (m) {
            section = m[1].toLowerCase();
            out.push(`## ${section}`);
            continue;
        }
        if (!line.trim()) continue;
        const key = line.split(":")[0];
        const keep = INFO_KEEP[section];
        if (!keep || keep.test(key)) out.push(line);
    }
    return out.join("\n");
}
export function redisTools(env) {
    const redis = (o, name)=>pick(env, o, name, [
            "redis"
        ]);
    return [
        tool(env, {
            name: "redis_info",
            title: "Redis 现场",
            description: "Redis state: INFO sections (default server, clients, memory, stats, replication, keyspace; key lines only for the first three), the slow log, latency events and a sample of connected clients.",
            effect: "read",
            inputSchema: {
                type: "object",
                properties: {
                    connection: CONN,
                    sections: {
                        type: "array",
                        items: {
                            type: "string",
                            enum: SECTIONS
                        },
                        maxItems: SECTIONS.length
                    },
                    slowlog: {
                        type: "integer",
                        minimum: 0,
                        maximum: 50,
                        description: "Slow log entries, default 10"
                    }
                }
            }
        }, async (a, o)=>{
            const c = redis(o, a.connection);
            const want = Array.isArray(a.sections) ? a.sections.filter((s)=>typeof s === "string" && SECTIONS.includes(s)) : [];
            const sections = want.length ? want : [
                "server",
                "clients",
                "memory",
                "stats",
                "replication",
                "keyspace"
            ];
            const n = int(a.slowlog, 10, 0, 50);
            const text = await withRedis(env, c, "read", 20, async (r)=>{
                const parts = [];
                for (const s of sections){
                    const v = await soft(r, [
                        "INFO",
                        s
                    ]);
                    parts.push(v instanceof RedisError ? `## ${s}\n(unavailable: ${v.message})` : pickInfo(str(v)));
                }
                if (n) {
                    const v = await soft(r, [
                        "SLOWLOG",
                        "GET",
                        String(n)
                    ]);
                    parts.push(`## slowlog (latest ${n})\n${v instanceof RedisError ? `(unavailable: ${v.message})` : formatSlowlog(v)}`);
                }
                const lat = await soft(r, [
                    "LATENCY",
                    "LATEST"
                ]);
                parts.push(`## latency events\n${lat instanceof RedisError ? `(unavailable: ${lat.message})` : formatReply(lat)}`);
                const cl = await soft(r, [
                    "CLIENT",
                    "LIST"
                ]);
                if (!(cl instanceof RedisError)) {
                    const lines = str(cl).split("\n").filter(Boolean);
                    parts.push(`## clients (${lines.length}, first 30)\n${lines.slice(0, 30).map((l)=>l.replace(/ (fd|sub|psub|ssub|multi|qbuf|qbuf-free|argv-mem|multi-mem|obl|oll|omem|tot-mem|events|redir|resp|lib-name|lib-ver|rbs|rbp|io-thread)=\S*/g, "")).join("\n")}`);
                }
                return parts.join("\n\n");
            });
            return {
                conn: c,
                ...clip(text, OUT.default),
                summary: sections.join(",")
            };
        }),
        tool(env, {
            name: "redis_scan",
            title: "找键",
            description: "Find keys with SCAN (never KEYS) by MATCH glob and optional TYPE. Walks a bounded number of SCAN rounds and returns up to 200 keys; if the walk did not finish it says so, narrow MATCH.",
            effect: "read",
            inputSchema: {
                type: "object",
                properties: {
                    connection: CONN,
                    match: {
                        type: "string",
                        description: "Glob, e.g. session:*  Default *"
                    },
                    type: {
                        type: "string",
                        enum: [
                            "string",
                            "list",
                            "set",
                            "zset",
                            "hash",
                            "stream"
                        ]
                    },
                    limit: {
                        type: "integer",
                        minimum: 1,
                        maximum: 200,
                        description: "Default 100"
                    }
                }
            }
        }, async (a, o)=>{
            const c = redis(o, a.connection);
            const match = optStr(a.match, 500) ?? "*";
            const limit = int(a.limit, 100, 1, 200);
            const type = typeof a.type === "string" ? a.type : undefined;
            const { keys, done, rounds } = await withRedis(env, c, "read", 20, async (r)=>{
                const found = new Set();
                let cursor = "0";
                let rounds = 0;
                do {
                    const argv = [
                        "SCAN",
                        cursor,
                        "MATCH",
                        match,
                        "COUNT",
                        "1000",
                        ...type ? [
                            "TYPE",
                            type
                        ] : []
                    ];
                    const v = await r.must(argv);
                    if (!Array.isArray(v)) throw new Error("unexpected SCAN reply");
                    cursor = String(v[0]);
                    for (const k of v[1] ?? [])if (typeof k === "string") found.add(k);
                    rounds++;
                }while (cursor !== "0" && found.size < limit && rounds < 50)
                return {
                    keys: [
                        ...found
                    ].slice(0, limit),
                    done: cursor === "0",
                    rounds
                };
            });
            const tail = done ? `(${keys.length} keys; scan complete)` : `(${keys.length} keys shown; scan stopped after ${rounds} rounds and there may be more. Narrow MATCH.)`;
            return {
                conn: c,
                text: `${keys.join("\n")}\n${tail}`,
                summary: `${match}${type ? ` (${type})` : ""}`
            };
        }),
        tool(env, {
            name: "redis_get",
            title: "看一个键",
            description: "Inspect one key: type, TTL, length, memory usage, and a bounded sample of its content (first 4KB of a string; first N fields / items / members / stream entries). Never fetches a big key whole.",
            effect: "read",
            inputSchema: {
                type: "object",
                properties: {
                    connection: CONN,
                    key: {
                        type: "string"
                    },
                    sample: {
                        type: "integer",
                        minimum: 1,
                        maximum: 200,
                        description: "Items to sample from collections, default 20"
                    }
                },
                required: [
                    "key"
                ]
            }
        }, async (a, o)=>{
            const c = redis(o, a.connection);
            const key = reqStr(a.key, "key", 1024);
            const n = int(a.sample, 20, 1, 200);
            const text = await withRedis(env, c, "read", 20, async (r)=>{
                const type = str(await r.must([
                    "TYPE",
                    key
                ]));
                if (type === "none") return "(key does not exist)";
                const ttl = num(await r.must([
                    "PTTL",
                    key
                ]));
                const mem = await soft(r, [
                    "MEMORY",
                    "USAGE",
                    key,
                    "SAMPLES",
                    "5"
                ]);
                const lines = [
                    `type: ${type}`,
                    `ttl: ${ttl === -1 ? "none" : ttl === undefined ? "?" : `${(ttl / 1000).toFixed(1)}s`}`
                ];
                if (typeof mem === "number") lines.push(`memory: ${mem} bytes`);
                const len = async (cmd)=>num(await r.must([
                        cmd,
                        key
                    ]));
                let body = "";
                if (type === "string") {
                    const total = await len("STRLEN");
                    lines.push(`length: ${total} bytes`);
                    const v = str(await r.must([
                        "GETRANGE",
                        key,
                        "0",
                        "4095"
                    ]));
                    body = v + ((total ?? 0) > 4096 ? `\n… (first 4KB of ${total} bytes)` : "");
                } else if (type === "hash") {
                    lines.push(`fields: ${await len("HLEN")}`);
                    body = pairs(await r.must([
                        "HSCAN",
                        key,
                        "0",
                        "COUNT",
                        String(n)
                    ]), n);
                } else if (type === "list") {
                    lines.push(`length: ${await len("LLEN")}`);
                    body = formatReply(await r.must([
                        "LRANGE",
                        key,
                        "0",
                        String(n - 1)
                    ]));
                } else if (type === "set") {
                    lines.push(`members: ${await len("SCARD")}`);
                    const v = await r.must([
                        "SSCAN",
                        key,
                        "0",
                        "COUNT",
                        String(n)
                    ]);
                    body = Array.isArray(v) ? formatReply((v[1] ?? []).slice(0, n)) : "";
                } else if (type === "zset") {
                    lines.push(`members: ${await len("ZCARD")}`);
                    body = formatReply(await r.must([
                        "ZRANGE",
                        key,
                        "0",
                        String(n - 1),
                        "WITHSCORES"
                    ]));
                } else if (type === "stream") {
                    lines.push(`entries: ${await len("XLEN")}`);
                    body = formatReply(await r.must([
                        "XREVRANGE",
                        key,
                        "+",
                        "-",
                        "COUNT",
                        String(n)
                    ]));
                }
                return `${lines.join("\n")}\n---\n${body}`;
            });
            return {
                conn: c,
                ...clip(text, OUT.default),
                summary: key
            };
        }),
        tool(env, {
            name: "redis_command",
            title: "Redis 命令",
            description: "OPERATE: run one Redis command given as argv on an operate-mode connection, e.g. [\"DEL\",\"cache:user:42\"] or [\"EXPIRE\",\"k\",\"60\"]. The owner approves the call. FLUSHALL/FLUSHDB/SHUTDOWN/DEBUG/REPLICAOF/MODULE, CONFIG SET, ACL SETUSER, CLIENT KILL and blocking or subscribing commands are always refused.",
            effect: "outward",
            inputSchema: {
                type: "object",
                properties: {
                    connection: CONN,
                    argv: {
                        type: "array",
                        items: {
                            type: "string"
                        },
                        minItems: 1,
                        maxItems: 1000
                    }
                },
                required: [
                    "argv"
                ]
            }
        }, async (a, o)=>{
            const c = redis(o, a.connection);
            needOperate(c);
            const argv = Array.isArray(a.argv) ? a.argv : [];
            if (!argv.length || !argv.every((x)=>typeof x === "string")) throw new InputError("argv must be a non-empty array of strings");
            const why = blockedCommand(argv);
            if (why) throw new InputError(why);
            const v = await withRedis(env, c, "op", 30, (r)=>r.call(argv));
            if (v instanceof RedisError) throw new Error(v.message);
            return {
                conn: c,
                ...clip(formatReply(v), OUT.default),
                summary: argv.join(" ").slice(0, 300)
            };
        })
    ];
}
function pairs(v, n) {
    if (!Array.isArray(v)) return "";
    const flat = v[1] ?? [];
    const out = [];
    for(let i = 0; i + 1 < flat.length && out.length < n; i += 2){
        const val = str(flat[i + 1]);
        out.push(`${str(flat[i])} = ${val.length > 500 ? `${val.slice(0, 500)}…` : val}`);
    }
    return out.join("\n");
}
function formatSlowlog(v) {
    if (!Array.isArray(v) || !v.length) return "(empty)";
    return v.map((e)=>{
        if (!Array.isArray(e)) return "";
        const [id, at, us, args] = e;
        const cmd = Array.isArray(args) ? args.map((x)=>str(x)).join(" ").slice(0, 200) : "";
        return `#${id} ${new Date(Number(at) * 1000).toISOString()} ${us}us ${cmd}`;
    }).join("\n");
}
