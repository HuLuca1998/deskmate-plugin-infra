import tls from "node:tls";
export class RedisError extends Error {
}
const MAX_REPLY = 8 * 1024 * 1024;
class Incomplete extends Error {
}
const INCOMPLETE = new Incomplete();
function parse(buf, pos) {
    const nl = buf.indexOf("\r\n", pos);
    if (nl < 0) throw INCOMPLETE;
    const type = String.fromCharCode(buf[pos] ?? 0);
    const line = buf.toString("utf8", pos + 1, nl);
    const next = nl + 2;
    if (type === "+") return {
        value: line,
        end: next
    };
    if (type === "-") return {
        value: new RedisError(line),
        end: next
    };
    if (type === ":") return {
        value: Number(line),
        end: next
    };
    if (type === "$") {
        const n = Number(line);
        if (n < 0) return {
            value: null,
            end: next
        };
        if (buf.length < next + n + 2) throw INCOMPLETE;
        return {
            value: buf.toString("utf8", next, next + n),
            end: next + n + 2
        };
    }
    if (type === "*") {
        const n = Number(line);
        if (n < 0) return {
            value: null,
            end: next
        };
        const out = [];
        let at = next;
        for(let i = 0; i < n; i++){
            const r = parse(buf, at);
            out.push(r.value);
            at = r.end;
        }
        return {
            value: out,
            end: at
        };
    }
    throw new Error(`bad RESP type byte ${JSON.stringify(type)}`);
}
export function encode(argv) {
    const parts = [
        Buffer.from(`*${argv.length}\r\n`)
    ];
    for (const a of argv){
        const b = Buffer.from(a, "utf8");
        parts.push(Buffer.from(`$${b.length}\r\n`), b, Buffer.from("\r\n"));
    }
    return Buffer.concat(parts);
}
export class RedisSession {
    stream;
    buf = Buffer.alloc(0);
    wait;
    failure;
    constructor(stream){
        this.stream = stream;
        stream.on("data", (d)=>{
            this.buf = this.buf.length ? Buffer.concat([
                this.buf,
                d
            ]) : d;
            if (this.buf.length > MAX_REPLY) {
                this.fail(new Error(`reply larger than ${MAX_REPLY / 1024 / 1024}MB; narrow the command`));
                this.destroy();
                return;
            }
            this.pump();
        });
        const closed = ()=>this.fail(new Error("connection closed by the server"));
        stream.on("end", closed);
        stream.on("close", closed);
        stream.on("error", (e)=>this.fail(e));
    }
    fail(e) {
        if (!this.failure) this.failure = e;
        const w = this.wait;
        this.wait = undefined;
        w?.fail(e);
    }
    pump() {
        if (!this.wait) return;
        let r;
        try {
            r = parse(this.buf, 0);
        } catch (e) {
            if (e === INCOMPLETE) return;
            this.fail(e);
            return;
        }
        this.buf = this.buf.subarray(r.end);
        const w = this.wait;
        this.wait = undefined;
        w.ok(r.value);
    }
    call(argv) {
        if (this.failure) return Promise.reject(this.failure);
        const p = new Promise((ok, fail)=>{
            this.wait = {
                ok,
                fail
            };
        });
        this.stream.write(encode(argv));
        this.pump();
        return p;
    }
    async must(argv) {
        const r = await this.call(argv);
        if (r instanceof RedisError) throw r;
        return r;
    }
    close() {
        this.stream.end(encode([
            "QUIT"
        ]));
        this.destroy();
    }
    destroy() {
        this.stream.destroy();
    }
}
export async function redisConnect(o) {
    let stream = o.stream;
    if (o.tls) {
        const s = tls.connect({
            socket: stream,
            rejectUnauthorized: false,
            ...o.servername ? {
                servername: o.servername
            } : {}
        });
        await new Promise((ok, fail)=>{
            s.once("secureConnect", ()=>ok());
            s.once("error", fail);
        });
        stream = s;
    }
    const r = new RedisSession(stream);
    try {
        if (o.password || o.user) {
            const auth = await r.call(o.user ? [
                "AUTH",
                o.user,
                o.password
            ] : [
                "AUTH",
                o.password
            ]);
            if (auth instanceof RedisError) throw new Error(`Redis authentication failed: ${auth.message}`);
        }
        if (o.db) await r.must([
            "SELECT",
            String(o.db)
        ]);
        return r;
    } catch (e) {
        r.destroy();
        throw e;
    }
}
export function formatReply(r, indent = "") {
    if (r === null) return `${indent}(nil)`;
    if (r instanceof RedisError) return `${indent}(error) ${r.message}`;
    if (typeof r === "number") return `${indent}(integer) ${r}`;
    if (typeof r === "string") return `${indent}${r}`;
    if (r.length === 0) return `${indent}(empty array)`;
    return r.map((v, i)=>Array.isArray(v) ? `${indent}${i + 1})\n${formatReply(v, `${indent}   `)}` : `${indent}${i + 1}) ${formatReply(v)}`).join("\n");
}
const BLOCKED = new Set([
    "FLUSHALL",
    "FLUSHDB",
    "SHUTDOWN",
    "DEBUG",
    "REPLICAOF",
    "SLAVEOF",
    "FAILOVER",
    "MODULE",
    "MONITOR",
    "SUBSCRIBE",
    "PSUBSCRIBE",
    "SSUBSCRIBE",
    "SYNC",
    "PSYNC",
    "BLPOP",
    "BRPOP",
    "BLMOVE",
    "BRPOPLPUSH",
    "BZPOPMIN",
    "BZPOPMAX",
    "BLMPOP",
    "BZMPOP",
    "WAIT",
    "WAITAOF",
    "QUIT",
    "RESET",
    "HELLO",
    "AUTH",
    "SELECT",
    "EVAL",
    "EVAL_RO",
    "EVALSHA",
    "EVALSHA_RO",
    "FCALL",
    "FCALL_RO",
    "SWAPDB",
    "MIGRATE",
    "KEYS"
]);
const BLOCKED_SUB = {
    CONFIG: [
        "SET",
        "REWRITE",
        "RESETSTAT"
    ],
    ACL: [
        "SETUSER",
        "DELUSER",
        "SAVE",
        "LOAD"
    ],
    CLUSTER: [
        "RESET",
        "FAILOVER",
        "FORGET",
        "FLUSHSLOTS",
        "DELSLOTS",
        "SETSLOT"
    ],
    CLIENT: [
        "KILL",
        "PAUSE",
        "NO-EVICT"
    ],
    SCRIPT: [
        "FLUSH",
        "LOAD",
        "KILL"
    ],
    FUNCTION: [
        "FLUSH",
        "DELETE",
        "RESTORE",
        "LOAD"
    ]
};
export function blockedCommand(argv) {
    const cmd = (argv[0] ?? "").toUpperCase();
    if (BLOCKED.has(cmd)) return `${cmd} is blocked by the plugin even in operate mode`;
    if (cmd === "XREAD" || cmd === "XREADGROUP") {
        if (argv.some((a)=>a.toUpperCase() === "BLOCK")) return `${cmd} BLOCK waits forever; drop BLOCK`;
    }
    const sub = (argv[1] ?? "").toUpperCase();
    if (BLOCKED_SUB[cmd]?.includes(sub)) return `${cmd} ${sub} is blocked by the plugin even in operate mode`;
    return undefined;
}
