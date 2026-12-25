import { clip, int, needOperate, OUT, openRedis, optStr, pick, reqStr, tool } from "./kit.js";
import { blockedCommand, formatReply, maskRedisReply, RedisError } from "./redis.js";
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
    try {
        return await r.call(argv);
    } catch (e) {
        return new RedisError(e instanceof Error ? e.message : String(e));
    }
}
const oneLine = (k)=>/[\x00-\x1f\x7f]/.test(k) ? JSON.stringify(k) : k;
const KEY_TYPES = [
    "string",
    "list",
    "set",
    "zset",
    "hash",
    "stream"
];
export function scanCount(need, found, scanned) {
    const density = scanned > 0 ? found / scanned : 1;
    return Math.min(1000, Math.max(10, Math.ceil(need / Math.max(density, need / 1000))));
}
const MAX_CLIENTS_LISTED = 2000;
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
                const connected = Number(/connected_clients:(\d+)/.exec(str(await soft(r, [
                    "INFO",
                    "clients"
                ])))?.[1] ?? 0);
                if (connected > MAX_CLIENTS_LISTED) parts.push(`## clients\n(${connected} connected; the list is not fetched above ${MAX_CLIENTS_LISTED})`);
                else {
                    const cl = await soft(r, [
                        "CLIENT",
                        "LIST"
                    ]);
                    if (cl instanceof RedisError) parts.push(`## clients\n(unavailable: ${cl.message})`);
                    else {
                        const lines = str(cl).split("\n").filter(Boolean);
                        parts.push(`## clients (${lines.length}, first 30)\n${lines.slice(0, 30).map((l)=>l.replace(/ (fd|sub|psub|ssub|multi|qbuf|qbuf-free|argv-mem|multi-mem|obl|oll|omem|tot-mem|events|redir|resp|lib-name|lib-ver|rbs|rbp|io-thread)=\S*/g, "")).join("\n")}`);
                    }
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
            description: "Find keys with SCAN (never KEYS) by MATCH glob and optional TYPE. Walks a bounded number of SCAN rounds and returns about `limit` keys (a few more when the last round overshoots). If the walk did not finish it returns a cursor: call again with it to continue (narrowing MATCH does not make one call scan further, Redis filters after scanning).",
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
                        enum: KEY_TYPES
                    },
                    limit: {
                        type: "integer",
                        minimum: 1,
                        maximum: 200,
                        description: "Stop once about this many keys are found. Default 100"
                    },
                    cursor: {
                        type: "string",
                        description: "Continue a scan that did not finish: the cursor from the previous result. Default 0 (start)"
                    }
                }
            }
        }, async (a, o)=>{
            const c = redis(o, a.connection);
            const match = optStr(a.match, 500, "match") ?? "*";
            const limit = int(a.limit, 100, 1, 200);
            const type = optStr(a.type, 20, "type");
            if (type !== undefined && !KEY_TYPES.includes(type)) throw new InputError(`"type" must be one of ${KEY_TYPES.join(", ")}`);
            const start = a.cursor === undefined || a.cursor === "" ? "0" : String(a.cursor);
            if (!/^\d{1,20}$/.test(start)) throw new InputError('"cursor" must be the number returned by a previous redis_scan');
            const { keys, cursor, rounds } = await withRedis(env, c, "read", 20, async (r)=>{
                const found = new Set();
                let cursor = start;
                let rounds = 0;
                let scanned = 0;
                do {
                    const count = scanCount(limit - found.size, found.size, scanned);
                    scanned += count;
                    const argv = [
                        "SCAN",
                        cursor,
                        "MATCH",
                        match,
                        "COUNT",
                        String(count),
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
                    ],
                    cursor,
                    rounds
                };
            });
            const tail = cursor === "0" ? `(${keys.length} keys; scan complete)` : `(${keys.length} keys so far; the scan is NOT finished after ${rounds} rounds, so "no such key" cannot be concluded yet. Call again with cursor "${cursor}" to continue.)`;
            return {
                conn: c,
                ...clip(`${keys.map(oneLine).join("\n")}\n${tail}`, OUT.max, "use a smaller limit or a narrower MATCH"),
                truncated: cursor !== "0",
                summary: `${match}${type ? ` (${type})` : ""}${start === "0" ? "" : ` @${start}`}`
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
                const sample = async ()=>{
                    if (type === "string") {
                        const total = await len("STRLEN");
                        lines.push(`length: ${total} bytes`);
                        const v = str(await r.must([
                            "GETRANGE",
                            key,
                            "0",
                            "4095"
                        ]));
                        return v + ((total ?? 0) > 4096 ? `\n… (first 4KB of ${total} bytes)` : "");
                    }
                    if (type === "hash") {
                        lines.push(`fields: ${await len("HLEN")}`);
                        return pairs(await r.must([
                            "HSCAN",
                            key,
                            "0",
                            "COUNT",
                            String(n)
                        ]), n);
                    }
                    if (type === "list") {
                        lines.push(`length: ${await len("LLEN")}`);
                        return formatReply(await r.must([
                            "LRANGE",
                            key,
                            "0",
                            String(n - 1)
                        ]));
                    }
                    if (type === "set") {
                        lines.push(`members: ${await len("SCARD")}`);
                        const v = await r.must([
                            "SSCAN",
                            key,
                            "0",
                            "COUNT",
                            String(n)
                        ]);
                        return Array.isArray(v) ? formatReply((v[1] ?? []).slice(0, n)) : "";
                    }
                    if (type === "zset") {
                        lines.push(`members: ${await len("ZCARD")}`);
                        return formatReply(await r.must([
                            "ZRANGE",
                            key,
                            "0",
                            String(n - 1),
                            "WITHSCORES"
                        ]));
                    }
                    if (type === "stream") {
                        lines.push(`entries: ${await len("XLEN")}`);
                        return formatReply(await r.must([
                            "XREVRANGE",
                            key,
                            "+",
                            "-",
                            "COUNT",
                            String(n)
                        ]));
                    }
                    return "";
                };
                let body;
                try {
                    body = await sample();
                } catch (e) {
                    body = `(sample unavailable: ${e instanceof Error ? e.message : String(e)}. Try a smaller "sample".)`;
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
            description: "OPERATE: run one Redis command given as argv on an operate-mode connection, e.g. [\"DEL\",\"cache:user:42\"] or [\"EXPIRE\",\"k\",\"60\"]. The owner approves the call. Always refused: FLUSHALL/FLUSHDB/SHUTDOWN/DEBUG/REPLICAOF/MODULE/SAVE/BGSAVE/RESTORE/KEYS, EVAL and FCALL, MULTI/EXEC, CONFIG SET, ACL SETUSER, anything but the read subcommands of CLIENT / CLUSTER / SENTINEL, and blocking or subscribing commands. Passwords in CONFIG GET / ACL replies are hidden.",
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
            if (!argv.length || argv.length > 1000 || !argv.every((x)=>typeof x === "string")) throw new InputError("argv must be a non-empty array of strings (max 1000 items)");
            if (argv.reduce((n, x)=>n + x.length, 0) > 1024 * 1024) throw new InputError("argv is too large (max 1MB in total)");
            const why = blockedCommand(argv);
            if (why) throw new InputError(why);
            const v = await withRedis(env, c, "op", 30, (r)=>r.call(argv));
            if (v instanceof RedisError) throw new Error(v.message);
            return {
                conn: c,
                ...clip(formatReply(maskRedisReply(argv, v)), OUT.default),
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
