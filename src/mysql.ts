/**
 * 自己写的 MySQL 客户端（插件零依赖，adr-032 §3）：只做查问题用得着的那一截协议——
 * 握手 v10、mysql_native_password / caching_sha2_password（含没有 TLS 时的 RSA 完整认证）/ 明文（只在 TLS 上）、
 * TLS 升级、COM_QUERY 文本结果集（可多个结果集）、COM_QUIT。不开 CLIENT_MULTI_STATEMENTS、不开 LOCAL INFILE：
 * 一次只发一条语句，服务器也读不了本机文件。
 * 底下是任意 Duplex：直连的 net.Socket，或 ssh -W 的隧道。
 */
import crypto from "node:crypto";
import type { Duplex } from "node:stream";
import tls from "node:tls";
import type { Tls } from "./types.ts";

const CAP = {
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
const MORE_RESULTS = 0x0008;
const MAX_PACKET = 0xffffff;
/** utf8mb4_general_ci：5.5 起都认 */
const CHARSET = 45;
const BINARY_CHARSET = 63;

export class MysqlError extends Error {
  readonly code: number;
  readonly state: string;
  constructor(code: number, state: string, message: string) {
    super(message);
    this.code = code;
    this.state = state;
  }
}

/** 读包体用的游标 */
class Cur {
  pos = 0;
  readonly b: Buffer;
  constructor(b: Buffer) {
    this.b = b;
  }
  u8() {
    return this.b[this.pos++] ?? 0;
  }
  u16() {
    const v = this.b.readUInt16LE(this.pos);
    this.pos += 2;
    return v;
  }
  u32() {
    const v = this.b.readUInt32LE(this.pos);
    this.pos += 4;
    return v;
  }
  bytes(n: number) {
    const v = this.b.subarray(this.pos, this.pos + n);
    this.pos += n;
    return v;
  }
  nul() {
    let end = this.b.indexOf(0, this.pos);
    if (end < 0) end = this.b.length;
    const v = this.b.subarray(this.pos, end);
    this.pos = end + 1;
    return v;
  }
  /** 长度编码整数；行里 0xfb 是 NULL，回 -1 */
  lenenc(): number {
    const f = this.u8();
    if (f < 0xfb) return f;
    if (f === 0xfb) return -1;
    if (f === 0xfc) return this.u16();
    if (f === 0xfd) {
      const v = this.b.readUIntLE(this.pos, 3);
      this.pos += 3;
      return v;
    }
    const v = Number(this.b.readBigUInt64LE(this.pos));
    this.pos += 8;
    return v;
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

function lenencInt(n: number): Buffer {
  if (n < 0xfb) return Buffer.from([n]);
  if (n < 0x10000) return Buffer.from([0xfc, n & 0xff, n >> 8]);
  const b = Buffer.alloc(4);
  b[0] = 0xfd;
  b.writeUIntLE(n, 1, 3);
  return b;
}

/** 包的收发：3 字节长度 + 1 字节序号；≥16MB 的包拆开再拼回来 */
class PacketIO {
  private buf: Buffer = Buffer.alloc(0);
  private wait: { ok: (b: Buffer) => void; fail: (e: Error) => void } | undefined;
  private failure: Error | undefined;
  private stream: Duplex;
  seq = 0;
  private readonly onData = (d: Buffer) => {
    this.buf = this.buf.length ? Buffer.concat([this.buf, d]) : d;
    this.pump();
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

  /** 拼好一个完整的包（跨 16MB 的也拼起来）；不够就等 */
  private take(): Buffer | undefined {
    const parts: Buffer[] = [];
    let off = 0;
    for (;;) {
      if (this.buf.length < off + 4) return undefined;
      const len = this.buf.readUIntLE(off, 3);
      if (this.buf.length < off + 4 + len) return undefined;
      parts.push(this.buf.subarray(off + 4, off + 4 + len));
      this.seq = ((this.buf[off + 3] ?? 0) + 1) & 0xff;
      off += 4 + len;
      if (len < MAX_PACKET) break;
    }
    this.buf = this.buf.subarray(off);
    return parts.length === 1 ? (parts[0] as Buffer) : Buffer.concat(parts);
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

function readError(p: Buffer): MysqlError {
  const c = new Cur(p);
  c.u8();
  const code = c.u16();
  let state = "HY000";
  if (p[c.pos] === 0x23) {
    c.u8();
    state = c.bytes(5).toString();
  }
  return new MysqlError(code, state, `MySQL ${code} (${state}): ${c.rest().toString("utf8")}`);
}

const sha = (alg: string, ...parts: Buffer[]) => {
  const h = crypto.createHash(alg);
  for (const p of parts) h.update(p);
  return h.digest();
};
const xor = (a: Buffer, b: Buffer) => Buffer.from(a.map((v, i) => v ^ (b[i % b.length] ?? 0)));

/** 按认证插件算第一份回答 */
/**
 * secure：连接加密了。verified：服务器的证书还验过了（系统信任的 CA 签的、名字对得上）。
 * 加密但没验证书时对面可能是中间人：它只要回一个「换成 mysql_clear_password」的包，密码就明文交过去了，
 * 所以明文密码只在验过证书时给（mysql 命令行同样要显式开 --enable-cleartext-plugin 才肯）。
 */
/**
 * caching_sha2 的完整认证能不能直接发明文密码：只有连接加密了、证书也验过才行。
 * 这里的 TLS 默认不验证书（自签证书很常见），只握上手不代表对面是那台服务器：顶替了地址的机器出一张自签证书、
 * 回一句「要完整认证」就能拿到明文。没验过就走服务器公钥加密那条路，和没开 TLS 时一样。
 */
export function clearPasswordAllowed(secure: boolean, verified: boolean): boolean {
  return secure && verified;
}

export function scramble(plugin: string, password: string, nonce: Buffer, secure: boolean, verified = false): Buffer {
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
    if (!verified)
      throw new Error(
        "the server asked for the password in clear text (mysql_clear_password), but its TLS certificate could not be verified, so it was not sent. Use a certificate from a trusted CA, or an account with a normal password plugin.",
      );
    return Buffer.concat([pw, Buffer.from([0])]);
  }
  throw new Error(`unsupported MySQL auth plugin: ${plugin}`);
}

export interface Column {
  name: string;
  type: number;
  binary: boolean;
}

export interface Limits {
  maxRows: number;
  maxCell: number;
  maxBytes: number;
}

export interface ResultSet {
  columns: Column[];
  rows: (string | null)[][];
  /** 行数或字节读满了，后面的没读 */
  truncated: boolean;
  affectedRows?: number;
  insertId?: number;
  warnings?: number;
  info?: string;
}

export interface ConnectOptions {
  stream: Duplex;
  user: string;
  password: string;
  database?: string;
  tls: Tls;
  servername?: string;
}

const BLOBISH = new Set([0x0f, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe]);

function cell(v: Buffer | null, col: Column, maxCell: number): string | null {
  if (v === null) return null;
  if (col.binary) {
    const n = Math.max(1, Math.floor(maxCell / 2) - 1);
    const hex = v.subarray(0, n).toString("hex");
    return v.length > n ? `0x${hex}…(${v.length} bytes)` : `0x${hex}`;
  }
  const s = v.toString("utf8");
  return s.length > maxCell ? `${s.slice(0, maxCell)}…(+${s.length - maxCell} chars)` : s;
}

export class MysqlSession {
  readonly connectionId: number;
  readonly serverVersion: string;
  readonly encrypted: boolean;
  private readonly io: PacketIO;
  private broken = false;

  constructor(io: PacketIO, connectionId: number, serverVersion: string, encrypted: boolean) {
    this.io = io;
    this.connectionId = connectionId;
    this.serverVersion = serverVersion;
    this.encrypted = encrypted;
  }

  /** 发一条语句，读完它的全部结果集；读满限额就丢掉这条连接（调用方另起一条 KILL QUERY） */
  async query(sql: string, limits: Limits): Promise<ResultSet[]> {
    if (this.broken) throw new Error("connection already closed");
    this.io.seq = 0;
    this.io.write(Buffer.concat([Buffer.from([0x03]), Buffer.from(sql, "utf8")]));
    const sets: ResultSet[] = [];
    let budget = limits.maxBytes;
    for (;;) {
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
        sets.push({ columns: [], rows: [], truncated: false, affectedRows, insertId, warnings, ...(info ? { info } : {}) });
        if (status & MORE_RESULTS) continue;
        return sets;
      }
      if (h === 0xfb) throw new Error("server asked for LOCAL INFILE; refused");
      const count = new Cur(first).lenenc();
      const columns: Column[] = [];
      for (let i = 0; i < count; i++) {
        const c = new Cur(await this.io.read());
        for (let k = 0; k < 4; k++) c.lenencBytes(); // catalog schema table org_table
        const name = (c.lenencBytes() ?? Buffer.alloc(0)).toString("utf8");
        c.lenencBytes(); // org_name
        c.lenenc();
        const charset = c.u16();
        c.u32();
        const type = c.u8();
        columns.push({ name, type, binary: charset === BINARY_CHARSET && BLOBISH.has(type) });
      }
      await this.io.read(); // 列定义后的 EOF
      const set: ResultSet = { columns, rows: [], truncated: false };
      sets.push(set);
      for (;;) {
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
        const row = columns.map((col) => cell(c.lenencBytes(), col, limits.maxCell));
        for (const v of row) budget -= (v?.length ?? 4) + 1;
        set.rows.push(row);
      }
    }
  }

  async close() {
    if (this.broken) return;
    try {
      this.io.seq = 0;
      this.io.write(Buffer.from([0x01]));
    } catch {}
    this.destroy();
  }

  destroy() {
    this.broken = true;
    // 正在等的读要醒过来：先报错，再摘监听
    this.io.fail(new Error("connection closed"));
    this.io.detach();
    this.io.raw.destroy();
  }
}

/** 握手 + 认证；失败时把底下的流也关掉 */
export async function mysqlConnect(o: ConnectOptions): Promise<MysqlSession> {
  const io = new PacketIO(o.stream);
  try {
    return await handshake(io, o);
  } catch (e) {
    io.detach();
    io.raw.destroy();
    throw e;
  }
}

async function handshake(io: PacketIO, o: ConnectOptions): Promise<MysqlSession> {
  const hello = await io.read();
  if (hello[0] === 0xff) throw readError(hello);
  const c = new Cur(hello);
  const proto = c.u8();
  if (proto !== 10) throw new Error(`unsupported MySQL protocol ${proto}`);
  const serverVersion = c.nul().toString();
  const connectionId = c.u32();
  const part1 = c.bytes(8);
  c.u8();
  let caps = c.u16();
  let part2: Buffer = Buffer.alloc(0);
  let plugin = "mysql_native_password";
  if (!c.done) {
    c.u8();
    c.u16();
    caps |= c.u16() << 16;
    const authLen = c.u8();
    c.bytes(10);
    if (caps & CAP.SECURE_CONNECTION) part2 = c.bytes(Math.max(13, authLen - 8));
    if (caps & CAP.PLUGIN_AUTH) plugin = c.nul().toString() || plugin;
  }
  let nonce: Buffer = Buffer.concat([part1, part2]).subarray(0, 20);

  let flags =
    CAP.LONG_PASSWORD | CAP.LONG_FLAG | CAP.PROTOCOL_41 | CAP.TRANSACTIONS | CAP.SECURE_CONNECTION |
    CAP.MULTI_RESULTS | CAP.PLUGIN_AUTH | CAP.PLUGIN_AUTH_LENENC;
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
    // MySQL 自动生成的证书是自签的：和 mysql 客户端的 --ssl-mode=REQUIRED 一样只加密、不验证 CA
    const sock = tls.connect({ socket: o.stream, rejectUnauthorized: false, ...(o.servername ? { servername: o.servername } : {}) });
    await new Promise<void>((ok, fail) => {
      sock.once("secureConnect", () => ok());
      sock.once("error", fail);
    });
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
  io.write(
    Buffer.concat([
      head,
      Buffer.from(o.user, "utf8"),
      Buffer.from([0]),
      lenencInt(auth.length),
      auth,
      ...(o.database ? [Buffer.from(o.database, "utf8"), Buffer.from([0])] : []),
      Buffer.from(plugin),
      Buffer.from([0]),
    ]),
  );

  for (;;) {
    const p = await io.read();
    const h = p[0];
    if (h === 0x00) return new MysqlSession(io, connectionId, serverVersion, secure);
    if (h === 0xff) throw readError(p);
    if (h === 0xfe) {
      // 换认证插件：带新的 nonce
      const s = new Cur(p);
      s.u8();
      plugin = s.nul().toString();
      const data = s.rest();
      nonce = data[data.length - 1] === 0 ? data.subarray(0, -1) : data;
      io.write(scramble(plugin, o.password, nonce, secure, verified));
      continue;
    }
    if (h === 0x01 && plugin === "caching_sha2_password") {
      if (p[1] === 0x03) continue; // 快速认证过了，下一个包是 OK
      if (p[1] === 0x04) {
        if (clearPasswordAllowed(secure, verified))
          io.write(Buffer.concat([Buffer.from(o.password, "utf8"), Buffer.from([0])]));
        else {
          io.write(Buffer.from([0x02]));
          const key = await io.read();
          if (key[0] !== 0x01) throw new Error("server did not send its RSA public key");
          const plain = xor(Buffer.concat([Buffer.from(o.password, "utf8"), Buffer.from([0])]), nonce);
          io.write(
            crypto.publicEncrypt(
              { key: key.subarray(1).toString(), padding: crypto.constants.RSA_PKCS1_OAEP_PADDING },
              plain,
            ),
          );
        }
        continue;
      }
    }
    throw new Error(`unexpected packet during authentication (0x${(h ?? 0).toString(16)})`);
  }
}
