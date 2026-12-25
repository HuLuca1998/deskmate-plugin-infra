import crypto from "node:crypto";
import tls from "node:tls";
import { CAP, Cur, lenencInt, MAX_PACKET, MysqlError, PacketIO, readError } from "./mysql-wire.js";
export { MysqlError } from "./mysql-wire.js";
const MORE_RESULTS = 0x0008;
const CHARSET = 45;
const BINARY_CHARSET = 63;
export const HANDSHAKE_TIMEOUT_MS = 10000;
const MAX_AUTH_SWITCHES = 3;
const sha = (alg, ...parts)=>{
    const h = crypto.createHash(alg);
    for (const p of parts)h.update(p);
    return h.digest();
};
const xor = (a, b)=>Buffer.from(a.map((v, i)=>v ^ (b[i % b.length] ?? 0)));
export function clearPasswordAllowed(secure, verified) {
    return secure && verified;
}
export function scramble(plugin, password, nonce, secure, verified = false) {
    if (!password) return Buffer.alloc(0);
    const pw = Buffer.from(password, "utf8");
    if (plugin === "mysql_native_password") {
        const a = sha("sha1", pw);
        return xor(a, sha("sha1", nonce, sha("sha1", a)));
    }
    if (plugin === "caching_sha2_password") {
        const a = sha("sha256", pw);
        return xor(a, sha("sha256", sha("sha256", a), nonce));
    }
    if (plugin === "mysql_clear_password") {
        if (!secure) throw new Error("mysql_clear_password needs TLS; set the connection to encrypt");
        if (!verified) throw new Error("the server asked for the password in clear text (mysql_clear_password), but its TLS certificate could not be verified, so it was not sent. Use a certificate from a trusted CA, or an account with a normal password plugin.");
        return Buffer.concat([
            pw,
            Buffer.from([
                0
            ])
        ]);
    }
    throw new Error(`unsupported MySQL auth plugin: ${plugin}`);
}
const BLOBISH = new Set([
    0x0f,
    0x10,
    0xf9,
    0xfa,
    0xfb,
    0xfc,
    0xfd,
    0xfe,
    0xff
]);
export function cell(v, col, maxCell) {
    if (v === null) return null;
    if (col.binary) {
        const n = Math.max(1, Math.floor(maxCell / 2) - 1);
        const hex = v.subarray(0, n).toString("hex");
        return v.length > n ? `0x${hex}…(${v.length} bytes)` : `0x${hex}`;
    }
    if (v.length > maxCell * 4) return `${v.subarray(0, maxCell * 4).toString("utf8").slice(0, maxCell)}…(cut; ${v.length} bytes in total)`;
    const s = v.toString("utf8");
    return s.length > maxCell ? `${s.slice(0, maxCell)}…(+${s.length - maxCell} chars)` : s;
}
export class MysqlSession {
    connectionId;
    serverVersion;
    encrypted;
    io;
    broken = false;
    constructor(io, connectionId, serverVersion, encrypted){
        this.io = io;
        this.connectionId = connectionId;
        this.serverVersion = serverVersion;
        this.encrypted = encrypted;
    }
    async query(sql, limits) {
        if (this.broken) throw new Error("connection already closed");
        this.io.seq = 0;
        this.io.write(Buffer.concat([
            Buffer.from([
                0x03
            ]),
            Buffer.from(sql, "utf8")
        ]));
        try {
            return await this.results(limits);
        } catch (e) {
            if (!(e instanceof MysqlError)) this.destroy();
            throw e;
        }
    }
    async results(limits) {
        const sets = [];
        let budget = limits.maxBytes;
        for(;;){
            const first = await this.io.read();
            const h = first[0];
            if (h === 0xff) throw readError(first);
            if (h === 0x00) {
                const c = new Cur(first);
                c.u8();
                const affectedRows = c.lenenc();
                const insertId = c.lenenc();
                const status = c.u16();
                const warnings = c.u16();
                const info = c.done ? "" : c.rest().toString("utf8");
                sets.push({
                    columns: [],
                    rows: [],
                    truncated: false,
                    affectedRows,
                    insertId,
                    warnings,
                    ...info ? {
                        info
                    } : {}
                });
                if (status & MORE_RESULTS) continue;
                return sets;
            }
            if (h === 0xfb) throw new Error("server asked for LOCAL INFILE; refused");
            const count = new Cur(first).lenenc();
            const columns = [];
            for(let i = 0; i < count; i++){
                const c = new Cur(await this.io.read());
                for(let k = 0; k < 4; k++)c.lenencBytes();
                const name = (c.lenencBytes() ?? Buffer.alloc(0)).toString("utf8");
                c.lenencBytes();
                c.lenenc();
                const charset = c.u16();
                c.u32();
                const type = c.u8();
                columns.push({
                    name,
                    type,
                    binary: charset === BINARY_CHARSET && BLOBISH.has(type)
                });
            }
            await this.io.read();
            const set = {
                columns,
                rows: [],
                truncated: false
            };
            sets.push(set);
            for(;;){
                const p = await this.io.read();
                if (p[0] === 0xfe && p.length < 9) {
                    const status = p.length >= 5 ? p.readUInt16LE(3) : 0;
                    if (status & MORE_RESULTS) break;
                    return sets;
                }
                if (p[0] === 0xff) throw readError(p);
                if (set.rows.length >= limits.maxRows || budget <= 0) {
                    set.truncated = true;
                    this.destroy();
                    return sets;
                }
                const c = new Cur(p);
                const row = columns.map((col)=>cell(c.lenencBytes(), col, limits.maxCell));
                for (const v of row)budget -= (v?.length ?? 4) + 1;
                set.rows.push(row);
            }
        }
    }
    async close() {
        if (this.broken) return;
        this.broken = true;
        const raw = this.io.raw;
        this.io.fail(new Error("connection closed"));
        this.io.detach();
        raw.on("error", ()=>{});
        const hard = setTimeout(()=>raw.destroy(), 300);
        hard.unref();
        raw.once("close", ()=>clearTimeout(hard));
        try {
            this.io.seq = 0;
            this.io.write(Buffer.from([
                0x01
            ]));
            raw.end();
        } catch  {
            raw.destroy();
        }
    }
    destroy() {
        this.broken = true;
        this.io.fail(new Error("connection closed"));
        this.io.detach();
        this.io.raw.destroy();
    }
}
export async function mysqlConnect(o) {
    const io = new PacketIO(o.stream);
    const ms = o.timeoutMs ?? HANDSHAKE_TIMEOUT_MS;
    let timer;
    const late = new Promise((_ok, fail)=>{
        timer = setTimeout(()=>fail(new Error(`the port answered, but there was no MySQL handshake within ${Math.round(ms / 100) / 10}s. Is it really MySQL on that port (not HTTP or Redis), and is a firewall letting the packets through?`)), ms);
    });
    try {
        return await Promise.race([
            handshake(io, o),
            late
        ]);
    } catch (e) {
        io.detach();
        io.raw.destroy();
        o.stream.destroy();
        throw e;
    } finally{
        clearTimeout(timer);
    }
}
async function handshake(io, o) {
    const hello = await io.read();
    if (hello[0] === 0xff) throw readError(hello);
    const c = new Cur(hello);
    const proto = c.u8();
    if (proto !== 10) throw new Error(`unsupported MySQL protocol ${proto} (is this really a MySQL server?)`);
    const serverVersion = c.nul().toString();
    const connectionId = c.u32();
    const part1 = c.bytes(8);
    c.u8();
    let caps = c.u16();
    let part2 = Buffer.alloc(0);
    let plugin = "mysql_native_password";
    if (!c.done) {
        c.u8();
        c.u16();
        caps |= c.u16() << 16;
        const authLen = c.u8();
        c.atMost(10);
        if (caps & CAP.SECURE_CONNECTION) part2 = c.atMost(Math.max(13, authLen - 8));
        if (caps & CAP.PLUGIN_AUTH) plugin = c.nul().toString() || plugin;
    }
    let nonce = Buffer.concat([
        part1,
        part2
    ]).subarray(0, 20);
    let flags = CAP.LONG_PASSWORD | CAP.LONG_FLAG | CAP.PROTOCOL_41 | CAP.TRANSACTIONS | CAP.SECURE_CONNECTION | CAP.MULTI_RESULTS | CAP.PLUGIN_AUTH | CAP.PLUGIN_AUTH_LENENC;
    if (o.database) flags |= CAP.CONNECT_WITH_DB;
    const serverTls = (caps & CAP.SSL) !== 0;
    if (o.tls === "require" && !serverTls) throw new Error("the server does not support TLS, but the connection requires it");
    let secure = false;
    let verified = false;
    if (o.tls !== "off" && serverTls) {
        flags |= CAP.SSL;
        const req = Buffer.alloc(32);
        req.writeUInt32LE(flags >>> 0, 0);
        req.writeUInt32LE(MAX_PACKET, 4);
        req[8] = CHARSET;
        io.write(req);
        const seq = io.seq;
        io.detach();
        const sock = tls.connect({
            socket: o.stream,
            rejectUnauthorized: false,
            ...o.servername ? {
                servername: o.servername
            } : {}
        });
        const gone = ()=>sock.destroy(new Error("connection closed during the TLS handshake"));
        o.stream.once("close", gone);
        await new Promise((ok, fail)=>{
            sock.once("secureConnect", ()=>ok());
            sock.once("error", fail);
        });
        o.stream.off("close", gone);
        io.attach(sock);
        io.seq = seq;
        secure = true;
        verified = sock.authorized;
    }
    const auth = scramble(plugin, o.password, nonce, secure, verified);
    const head = Buffer.alloc(32);
    head.writeUInt32LE(flags >>> 0, 0);
    head.writeUInt32LE(MAX_PACKET, 4);
    head[8] = CHARSET;
    io.write(Buffer.concat([
        head,
        Buffer.from(o.user, "utf8"),
        Buffer.from([
            0
        ]),
        lenencInt(auth.length),
        auth,
        ...o.database ? [
            Buffer.from(o.database, "utf8"),
            Buffer.from([
                0
            ])
        ] : [],
        Buffer.from(plugin),
        Buffer.from([
            0
        ])
    ]));
    let switches = 0;
    for(;;){
        const p = await io.read();
        const h = p[0];
        if (h === 0x00) return new MysqlSession(io, connectionId, serverVersion, secure);
        if (h === 0xff) throw readError(p);
        if (h === 0xfe) {
            if (++switches > MAX_AUTH_SWITCHES) throw new Error("the server keeps asking to switch the authentication plugin; giving up");
            const s = new Cur(p);
            s.u8();
            plugin = s.nul().toString();
            const data = s.rest();
            nonce = data[data.length - 1] === 0 ? data.subarray(0, -1) : data;
            io.write(scramble(plugin, o.password, nonce, secure, verified));
            continue;
        }
        if (h === 0x01 && plugin === "caching_sha2_password") {
            if (p[1] === 0x03) continue;
            if (p[1] === 0x04) {
                if (clearPasswordAllowed(secure, verified)) io.write(Buffer.concat([
                    Buffer.from(o.password, "utf8"),
                    Buffer.from([
                        0
                    ])
                ]));
                else {
                    io.write(Buffer.from([
                        0x02
                    ]));
                    const key = await io.read();
                    if (key[0] !== 0x01) throw new Error("server did not send its RSA public key");
                    const plain = xor(Buffer.concat([
                        Buffer.from(o.password, "utf8"),
                        Buffer.from([
                            0
                        ])
                    ]), nonce);
                    io.write(crypto.publicEncrypt({
                        key: key.subarray(1).toString(),
                        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING
                    }, plain));
                }
                continue;
            }
        }
        throw new Error(`unexpected packet during authentication (0x${(h ?? 0).toString(16)})`);
    }
}
