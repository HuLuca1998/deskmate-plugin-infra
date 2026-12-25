import { isUtf8 } from "node:buffer";
import tls from "node:tls";
export class RedisError extends Error {
}
export const MAX_REPLY = 8 * 1024 * 1024;
export const REDIS_HANDSHAKE_TIMEOUT_MS = 10000;
function count(buf, from, to) {
    const text = buf.toString("latin1", from, to);
    if (!/^-?\d{1,15}$/.test(text)) throw new Error(`bad RESP length ${JSON.stringify(text.slice(0, 20))} (is this really Redis?)`);
    const n = Number(text);
    if (n > MAX_REPLY) throw new Error(`reply larger than ${MAX_REPLY / 1024 / 1024}MB; narrow the command`);
    return n;
}
export function scanReply(buf, len, scan) {
    while(scan.need > 0){
        const nl = buf.indexOf("\r\n", scan.at);
        if (nl < 0 || nl + 2 > len) return false;
        const type = buf[scan.at];
        if (type === 0x24) {
            const n = count(buf, scan.at + 1, nl);
            const end = n < 0 ? nl + 2 : nl + 2 + n + 2;
            if (end > len) return false;
            scan.at = end;
        } else if (type === 0x2a) {
            const n = count(buf, scan.at + 1, nl);
            if (n > 0) scan.need += n;
            scan.at = nl + 2;
        } else if (type === 0x2b || type === 0x2d || type === 0x3a) scan.at = nl + 2;
        else throw new Error(`bad RESP type byte ${JSON.stringify(String.fromCharCode(type ?? 0))} (is this really Redis?)`);
        scan.need--;
    }
    return true;
}
function halfChar(b) {
    for(let k = 1; k <= 3 && k <= b.length; k++){
        const c = b[b.length - k];
        if ((c & 0xc0) === 0x80) continue;
        const needs = c >= 0xf0 ? 4 : c >= 0xe0 ? 3 : c >= 0xc2 ? 2 : 0;
        return needs > k ? k : 0;
    }
    return 0;
}
function text(buf, from, to) {
    const b = buf.subarray(from, to);
    if (isUtf8(b)) return b.toString("utf8");
    const cut = halfChar(b);
    if (cut > 0 && isUtf8(b.subarray(0, b.length - cut))) return b.toString("utf8", 0, b.length - cut);
    return `(binary, ${b.length} bytes) 0x${b.subarray(0, 64).toString("hex")}${b.length > 64 ? "…" : ""}`;
}
export function parseReply(buf, pos) {
    const nl = buf.indexOf("\r\n", pos);
    if (nl < 0) throw new Error("incomplete RESP reply");
    const type = buf[pos];
    const next = nl + 2;
    if (type === 0x2b) return {
        value: buf.toString("utf8", pos + 1, nl),
        end: next
    };
    if (type === 0x2d) return {
        value: new RedisError(buf.toString("utf8", pos + 1, nl)),
        end: next
    };
    if (type === 0x3a) {
        const line = buf.toString("latin1", pos + 1, nl);
        const n = Number(line);
        return {
            value: Number.isSafeInteger(n) ? n : line,
            end: next
        };
    }
    if (type === 0x24) {
        const n = count(buf, pos + 1, nl);
        if (n < 0) return {
            value: null,
            end: next
        };
        return {
            value: text(buf, next, next + n),
            end: next + n + 2
        };
    }
    if (type === 0x2a) {
        const n = count(buf, pos + 1, nl);
        if (n < 0) return {
            value: null,
            end: next
        };
        const out = [];
        let at = next;
        for(let i = 0; i < n; i++){
            const r = parseReply(buf, at);
            out.push(r.value);
            at = r.end;
        }
        return {
            value: out,
            end: at
        };
    }
    throw new Error(`bad RESP type byte ${JSON.stringify(String.fromCharCode(type ?? 0))}`);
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
    buf = Buffer.allocUnsafe(4096);
    len = 0;
    scan = {
        at: 0,
        need: 1
    };
    wait;
    failure;
    constructor(stream){
        this.stream = stream;
        stream.on("data", (d)=>{
            if (this.len + d.length > MAX_REPLY) {
                this.fail(new Error(`reply larger than ${MAX_REPLY / 1024 / 1024}MB; narrow the command`));
                this.destroy();
                return;
            }
            if (this.len + d.length > this.buf.length) {
                const grown = Buffer.allocUnsafe(Math.max(this.buf.length * 2, this.len + d.length));
                this.buf.copy(grown, 0, 0, this.len);
                this.buf = grown;
            }
            d.copy(this.buf, this.len);
            this.len += d.length;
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
        let value;
        try {
            if (!scanReply(this.buf, this.len, this.scan)) return;
            value = parseReply(this.buf, 0).value;
        } catch (e) {
            this.fail(e);
            this.destroy();
            return;
        }
        const end = this.scan.at;
        this.buf.copy(this.buf, 0, end, this.len);
        this.len -= end;
        this.scan = {
            at: 0,
            need: 1
        };
        const w = this.wait;
        this.wait = undefined;
        w.ok(value);
    }
    call(argv) {
        if (this.failure) return Promise.reject(this.failure);
        if (this.wait) return Promise.reject(new Error("another Redis command is still waiting for its reply on this connection"));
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
        if (this.stream.destroyed) return;
        this.fail(new Error("connection closed"));
        this.stream.end(encode([
            "QUIT"
        ]));
        const hard = setTimeout(()=>this.stream.destroy(), 300);
        hard.unref();
        this.stream.once("close", ()=>clearTimeout(hard));
    }
    destroy() {
        this.stream.destroy();
    }
}
export async function redisConnect(o) {
    const ms = o.timeoutMs ?? REDIS_HANDSHAKE_TIMEOUT_MS;
    let timer;
    let current = o.stream;
    const late = new Promise((_ok, fail)=>{
        timer = setTimeout(()=>fail(new Error(`the port answered, but Redis did not reply within ${Math.round(ms / 100) / 10}s. Is it really Redis on that port, and does it expect TLS (or not)?`)), ms);
    });
    const hello = async ()=>{
        if (o.tls) {
            const s = tls.connect({
                socket: o.stream,
                rejectUnauthorized: false,
                ...o.servername ? {
                    servername: o.servername
                } : {}
            });
            current = s;
            const gone = ()=>s.destroy(new Error("connection closed during the TLS handshake"));
            o.stream.once("close", gone);
            await new Promise((ok, fail)=>{
                s.once("secureConnect", ()=>ok());
                s.once("error", fail);
            });
            o.stream.off("close", gone);
        }
        const r = new RedisSession(current);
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
        const pong = await r.call([
            "PING"
        ]);
        if (pong instanceof RedisError && /^(NOAUTH|WRONGPASS)/i.test(pong.message)) throw new Error(`this Redis requires a password${o.password ? " and the stored one was not accepted" : ", and none is stored for this connection"}: ${pong.message}`);
        if (o.db) await r.must([
            "SELECT",
            String(o.db)
        ]);
        return r;
    };
    try {
        return await Promise.race([
            hello(),
            late
        ]);
    } catch (e) {
        current.destroy();
        o.stream.destroy();
        throw e;
    } finally{
        clearTimeout(timer);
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
    "KEYS",
    "SAVE",
    "BGSAVE",
    "BGREWRITEAOF",
    "REPLCONF",
    "PFDEBUG",
    "PFSELFTEST",
    "RESTORE",
    "RESTORE-ASKING",
    "MULTI",
    "EXEC",
    "DISCARD",
    "WATCH",
    "UNWATCH",
    "FT.DROPINDEX",
    "FT.DROP"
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
    SCRIPT: [
        "FLUSH",
        "LOAD",
        "KILL",
        "DEBUG"
    ],
    FUNCTION: [
        "FLUSH",
        "DELETE",
        "RESTORE",
        "LOAD",
        "KILL"
    ],
    SLOWLOG: [
        "RESET"
    ],
    LATENCY: [
        "RESET"
    ],
    MEMORY: [
        "PURGE"
    ]
};
const ALLOWED_SUB = {
    CLUSTER: [
        "INFO",
        "NODES",
        "SLOTS",
        "SHARDS",
        "MYID",
        "MYSHARDID",
        "KEYSLOT",
        "COUNTKEYSINSLOT",
        "GETKEYSINSLOT",
        "COUNT-FAILURE-REPORTS",
        "LINKS",
        "REPLICAS",
        "SLAVES",
        "HELP"
    ],
    CLIENT: [
        "LIST",
        "INFO",
        "ID",
        "GETNAME",
        "GETREDIR",
        "TRACKINGINFO",
        "HELP"
    ],
    SENTINEL: [
        "MASTERS",
        "MASTER",
        "REPLICAS",
        "SLAVES",
        "SENTINELS",
        "GET-MASTER-ADDR-BY-NAME",
        "CKQUORUM",
        "MYID",
        "HELP"
    ]
};
const MAX_OFFSET_BYTES = 64 * 1024 * 1024;
export function blockedCommand(argv) {
    const cmd = (argv[0] ?? "").toUpperCase();
    const sub = (argv[1] ?? "").toUpperCase();
    const no = (what)=>`${what} is blocked by the plugin even in operate mode`;
    if (BLOCKED.has(cmd)) return no(cmd);
    if (cmd === "XREAD" || cmd === "XREADGROUP") {
        if (argv.some((a)=>a.toUpperCase() === "BLOCK")) return `${cmd} BLOCK waits forever; drop BLOCK`;
    }
    if (BLOCKED_SUB[cmd]?.includes(sub)) return no(`${cmd} ${sub}`);
    if (Object.hasOwn(ALLOWED_SUB, cmd) && !ALLOWED_SUB[cmd]?.includes(sub)) return `${no(`${cmd} ${sub}`.trim())}; only ${cmd} ${ALLOWED_SUB[cmd]?.join(" / ")} are allowed`;
    if (cmd === "ACL" && sub === "LOG" && (argv[2] ?? "").toUpperCase() === "RESET") return no("ACL LOG RESET");
    if (cmd === "SETRANGE" || cmd === "SETBIT") {
        const offset = Number(argv[2]);
        const limit = cmd === "SETBIT" ? MAX_OFFSET_BYTES * 8 : MAX_OFFSET_BYTES;
        if (!Number.isFinite(offset) || offset > limit) return `${cmd} with an offset over ${MAX_OFFSET_BYTES / 1048576}MB is blocked (it allocates that much memory in one go)`;
    }
    return undefined;
}
const SECRET_CONFIG = /pass|auth/i;
const HASH = /#?\b[0-9a-f]{64}\b/gi;
export function maskRedisReply(argv, r) {
    const cmd = (argv[0] ?? "").toUpperCase();
    const sub = (argv[1] ?? "").toUpperCase();
    if (cmd === "CONFIG" && sub === "GET" && Array.isArray(r)) return r.map((v, i)=>i % 2 === 1 && typeof v === "string" && v !== "" && typeof r[i - 1] === "string" && SECRET_CONFIG.test(r[i - 1]) ? "(hidden)" : v);
    if (cmd === "ACL") {
        const mask = (v)=>typeof v === "string" ? v.replace(HASH, "#(hidden)") : Array.isArray(v) ? v.map(mask) : v;
        return mask(r);
    }
    return r;
}
