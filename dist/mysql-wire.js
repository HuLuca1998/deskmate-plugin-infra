export const CAP = {
    LONG_PASSWORD: 0x1,
    LONG_FLAG: 0x4,
    CONNECT_WITH_DB: 0x8,
    PROTOCOL_41: 0x200,
    SSL: 0x800,
    TRANSACTIONS: 0x2000,
    SECURE_CONNECTION: 0x8000,
    MULTI_RESULTS: 0x20000,
    PLUGIN_AUTH: 0x80000,
    PLUGIN_AUTH_LENENC: 0x200000
};
export const MAX_PACKET = 0xffffff;
export const MAX_ROW_PACKET = 8 * 1024 * 1024;
export class MysqlError extends Error {
    code;
    state;
    constructor(code, state, message){
        super(message);
        this.code = code;
        this.state = state;
    }
}
export class MalformedPacket extends Error {
    constructor(){
        super("malformed MySQL packet: it is shorter than its own fields say (is this really a MySQL server?)");
    }
}
export class Cur {
    pos = 0;
    b;
    constructor(b){
        this.b = b;
    }
    need(n) {
        if (n < 0 || this.pos + n > this.b.length) throw new MalformedPacket();
    }
    u8() {
        this.need(1);
        return this.b[this.pos++];
    }
    u16() {
        this.need(2);
        const v = this.b.readUInt16LE(this.pos);
        this.pos += 2;
        return v;
    }
    u32() {
        this.need(4);
        const v = this.b.readUInt32LE(this.pos);
        this.pos += 4;
        return v;
    }
    bytes(n) {
        this.need(n);
        const v = this.b.subarray(this.pos, this.pos + n);
        this.pos += n;
        return v;
    }
    atMost(n) {
        const v = this.b.subarray(this.pos, this.pos + Math.max(0, n));
        this.pos += v.length;
        return v;
    }
    nul() {
        let end = this.b.indexOf(0, this.pos);
        if (end < 0) end = this.b.length;
        const v = this.b.subarray(this.pos, end);
        this.pos = Math.min(end + 1, this.b.length);
        return v;
    }
    lenenc() {
        const f = this.u8();
        if (f < 0xfb) return f;
        if (f === 0xfb) return -1;
        if (f === 0xfc) return this.u16();
        if (f === 0xfd) {
            this.need(3);
            const v = this.b.readUIntLE(this.pos, 3);
            this.pos += 3;
            return v;
        }
        this.need(8);
        const v = this.b.readBigUInt64LE(this.pos);
        this.pos += 8;
        return v > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(v);
    }
    lenencBytes() {
        const n = this.lenenc();
        return n < 0 ? null : this.bytes(n);
    }
    rest() {
        return this.b.subarray(this.pos);
    }
    get done() {
        return this.pos >= this.b.length;
    }
}
export function lenencInt(n) {
    if (n < 0xfb) return Buffer.from([
        n
    ]);
    if (n < 0x10000) return Buffer.from([
        0xfc,
        n & 0xff,
        n >> 8
    ]);
    const b = Buffer.alloc(4);
    b[0] = 0xfd;
    b.writeUIntLE(n, 1, 3);
    return b;
}
export class PacketIO {
    chunks = [];
    size = 0;
    want = 4;
    wait;
    failure;
    stream;
    seq = 0;
    onData = (d)=>{
        if (!d.length) return;
        this.chunks.push(d);
        this.size += d.length;
        if (this.size >= this.want) this.pump();
    };
    onEnd = ()=>this.fail(new Error("connection closed by the server"));
    onError = (e)=>this.fail(e);
    constructor(stream){
        this.stream = stream;
        this.attach(stream);
    }
    attach(stream) {
        this.stream = stream;
        stream.on("data", this.onData);
        stream.on("end", this.onEnd);
        stream.on("close", this.onEnd);
        stream.on("error", this.onError);
    }
    detach() {
        this.stream.off("data", this.onData);
        this.stream.off("end", this.onEnd);
        this.stream.off("close", this.onEnd);
        this.stream.off("error", this.onError);
    }
    get raw() {
        return this.stream;
    }
    fail(e) {
        if (!this.failure) this.failure = e;
        const w = this.wait;
        this.wait = undefined;
        w?.fail(e);
    }
    head() {
        if (this.size < 4) return undefined;
        const first = this.chunks[0];
        return first.length >= 4 ? first : Buffer.concat(this.chunks.slice(0, 4)).subarray(0, 4);
    }
    take() {
        const h = this.head();
        if (!h) {
            this.want = 4;
            return undefined;
        }
        const len = h.readUIntLE(0, 3);
        if (len > MAX_ROW_PACKET) {
            this.fail(new Error(`the server sent a single row or packet of ${len >= MAX_PACKET ? "16MB or more" : `${(len / 1048576).toFixed(1)}MB`} (limit ${MAX_ROW_PACKET / 1048576}MB); do not select big columns whole: use LEFT(col, n) or LENGTH(col)`));
            this.chunks = [];
            this.size = 0;
            this.stream.destroy();
            return undefined;
        }
        if (this.size < 4 + len) {
            this.want = 4 + len;
            return undefined;
        }
        const all = this.chunks.length === 1 ? this.chunks[0] : Buffer.concat(this.chunks, this.size);
        this.seq = all[3] + 1 & 0xff;
        const rest = all.subarray(4 + len);
        this.chunks = rest.length ? [
            rest
        ] : [];
        this.size = rest.length;
        this.want = 4;
        return all.subarray(4, 4 + len);
    }
    pump() {
        if (!this.wait) return;
        const p = this.take();
        if (!p) return;
        const w = this.wait;
        this.wait = undefined;
        w.ok(p);
    }
    read() {
        const p = this.take();
        if (p) return Promise.resolve(p);
        if (this.failure) return Promise.reject(this.failure);
        return new Promise((ok, fail)=>{
            this.wait = {
                ok,
                fail
            };
        });
    }
    write(payload) {
        let off = 0;
        for(;;){
            const len = Math.min(MAX_PACKET, payload.length - off);
            const head = Buffer.alloc(4);
            head.writeUIntLE(len, 0, 3);
            head[3] = this.seq;
            this.seq = this.seq + 1 & 0xff;
            this.stream.write(Buffer.concat([
                head,
                payload.subarray(off, off + len)
            ]));
            off += len;
            if (len < MAX_PACKET) break;
        }
    }
}
export function readError(p) {
    const c = new Cur(p);
    c.u8();
    const code = c.u16();
    let state = "HY000";
    if (p[c.pos] === 0x23) {
        c.u8();
        state = c.atMost(5).toString();
    }
    return new MysqlError(code, state, `MySQL ${code} (${state}): ${c.rest().toString("utf8")}`);
}
