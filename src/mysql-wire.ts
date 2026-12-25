/**
 * MySQL 协议最底下那层（adr-032 §3）：包的收发、读包体的游标、长度编码整数、ERR 包。
 * 对面发来的每个字节都当不可信：长度不够、长度离谱都报错，不越界、不把一个大包整个吞进内存。
 */
import type { Duplex } from "node:stream";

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
  PLUGIN_AUTH_LENENC: 0x200000,
};
export const MAX_PACKET = 0xffffff;
/**
 * 一个包（一行、一个列定义）最多收这么大。回给 AI 的每格只留 2KB，可包是先整个收下才解析的：
 * 一格 64MB 的 LONGBLOB 不拦的话就整个进内存。超了就断开，让 AI 用 LEFT() / LENGTH() 去看。
 */
export const MAX_ROW_PACKET = 8 * 1024 * 1024;

export class MysqlError extends Error {
  readonly code: number;
  readonly state: string;
  constructor(code: number, state: string, message: string) {
    super(message);
    this.code = code;
    this.state = state;
  }
}

/** 包的内容和它自己说的长度对不上 */
export class MalformedPacket extends Error {
  constructor() {
    super("malformed MySQL packet: it is shorter than its own fields say (is this really a MySQL server?)");
  }
}

/** 读包体用的游标；读过头抛 MalformedPacket */
export class Cur {
  pos = 0;
  readonly b: Buffer;
  constructor(b: Buffer) {
    this.b = b;
  }
  private need(n: number) {
    if (n < 0 || this.pos + n > this.b.length) throw new MalformedPacket();
  }
  u8() {
    this.need(1);
    return this.b[this.pos++] as number;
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
  bytes(n: number) {
    this.need(n);
    const v = this.b.subarray(this.pos, this.pos + n);
    this.pos += n;
    return v;
  }
  /** 最多 n 个字节：不够就有多少给多少（握手包尾巴的长度各家服务器不一样） */
  atMost(n: number) {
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
  /** 长度编码整数；行里 0xfb 是 NULL，回 -1 */
  lenenc(): number {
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
    // 超过 2^53 的只会是 affectedRows / insertId 的显示；当长度用的话下面 bytes() 会因为不够而报错
    return v > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(v);
  }
  lenencBytes(): Buffer | null {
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

export function lenencInt(n: number): Buffer {
  if (n < 0xfb) return Buffer.from([n]);
  if (n < 0x10000) return Buffer.from([0xfc, n & 0xff, n >> 8]);
  const b = Buffer.alloc(4);
  b[0] = 0xfd;
  b.writeUIntLE(n, 1, 3);
  return b;
}

/**
 * 包的收发：3 字节长度 + 1 字节序号。收到的块先攒着，够一个整包才拼一次——
 * 每来一块就把攒的全部重新拼一遍的话，一个几 MB 的包要拷出几个 GB 来，期间事件循环卡死、超时的计时器都不走。
 */
export class PacketIO {
  private chunks: Buffer[] = [];
  private size = 0;
  /** 攒到多少字节才值得再看一眼（包头 4 字节，或包头 + 这个包的长度） */
  private want = 4;
  private wait: { ok: (b: Buffer) => void; fail: (e: Error) => void } | undefined;
  private failure: Error | undefined;
  private stream: Duplex;
  seq = 0;
  private readonly onData = (d: Buffer) => {
    if (!d.length) return;
    this.chunks.push(d);
    this.size += d.length;
    if (this.size >= this.want) this.pump();
  };
  private readonly onEnd = () => this.fail(new Error("connection closed by the server"));
  private readonly onError = (e: Error) => this.fail(e);

  constructor(stream: Duplex) {
    this.stream = stream;
    this.attach(stream);
  }

  attach(stream: Duplex) {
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

  fail(e: Error) {
    if (!this.failure) this.failure = e;
    const w = this.wait;
    this.wait = undefined;
    w?.fail(e);
  }

  /** 攒的块里的头 4 个字节（包头），不为了看它把所有块拼起来 */
  private head(): Buffer | undefined {
    if (this.size < 4) return undefined;
    const first = this.chunks[0] as Buffer;
    return first.length >= 4 ? first : Buffer.concat(this.chunks.slice(0, 4)).subarray(0, 4);
  }

  /** 拿一个完整的包；不够就等。太大的（含 16MB 的续包）直接断开 */
  private take(): Buffer | undefined {
    const h = this.head();
    if (!h) {
      this.want = 4;
      return undefined;
    }
    const len = h.readUIntLE(0, 3);
    if (len > MAX_ROW_PACKET) {
      this.fail(
        new Error(`the server sent a single row or packet of ${len >= MAX_PACKET ? "16MB or more" : `${(len / 1048576).toFixed(1)}MB`} (limit ${MAX_ROW_PACKET / 1048576}MB); do not select big columns whole: use LEFT(col, n) or LENGTH(col)`),
      );
      this.chunks = [];
      this.size = 0;
      this.stream.destroy();
      return undefined;
    }
    if (this.size < 4 + len) {
      this.want = 4 + len;
      return undefined;
    }
    const all = this.chunks.length === 1 ? (this.chunks[0] as Buffer) : Buffer.concat(this.chunks, this.size);
    this.seq = ((all[3] as number) + 1) & 0xff;
    const rest = all.subarray(4 + len);
    this.chunks = rest.length ? [rest] : [];
    this.size = rest.length;
    this.want = 4;
    return all.subarray(4, 4 + len);
  }

  private pump() {
    if (!this.wait) return;
    const p = this.take();
    if (!p) return;
    const w = this.wait;
    this.wait = undefined;
    w.ok(p);
  }

  read(): Promise<Buffer> {
    const p = this.take();
    if (p) return Promise.resolve(p);
    if (this.failure) return Promise.reject(this.failure);
    return new Promise((ok, fail) => {
      this.wait = { ok, fail };
    });
  }

  write(payload: Buffer) {
    let off = 0;
    for (;;) {
      const len = Math.min(MAX_PACKET, payload.length - off);
      const head = Buffer.alloc(4);
      head.writeUIntLE(len, 0, 3);
      head[3] = this.seq;
      this.seq = (this.seq + 1) & 0xff;
      this.stream.write(Buffer.concat([head, payload.subarray(off, off + len)]));
      off += len;
      if (len < MAX_PACKET) break;
    }
  }
}

export function readError(p: Buffer): MysqlError {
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
