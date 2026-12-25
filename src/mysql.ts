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
import { CAP, Cur, lenencInt, MAX_PACKET, MysqlError, PacketIO, readError } from "./mysql-wire.ts";
import type { Tls } from "./types.ts";

export { MysqlError } from "./mysql-wire.ts";

const MORE_RESULTS = 0x0008;
/** utf8mb4_general_ci：5.5 起都认 */
const CHARSET = 45;
const BINARY_CHARSET = 63;
/** 连上端口后，握手 + 认证最多等这么久（对面接了 TCP 却不按 MySQL 协议说话时，不然会一直挂到宿主把命令掐掉） */
export const HANDSHAKE_TIMEOUT_MS = 10000;
/** 认证途中服务器最多让换几次插件：正常是 0 或 1 次 */
const MAX_AUTH_SWITCHES = 3;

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
  /** 握手 + 认证的时限（毫秒），默认 HANDSHAKE_TIMEOUT_MS */
  timeoutMs?: number;
}

/** 这些类型在二进制字符集下是原始字节，显示成十六进制：各种 BLOB、VARCHAR / CHAR(BINARY)、BIT、GEOMETRY */
const BLOBISH = new Set([0x0f, 0x10, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff]);

export function cell(v: Buffer | null, col: Column, maxCell: number): string | null {
  if (v === null) return null;
  if (col.binary) {
    const n = Math.max(1, Math.floor(maxCell / 2) - 1);
    const hex = v.subarray(0, n).toString("hex");
    return v.length > n ? `0x${hex}…(${v.length} bytes)` : `0x${hex}`;
  }
  // 很大的格子只解开头那一截：整格转成字符串再截，一格几 MB 就白拷几 MB
  if (v.length > maxCell * 4) return `${v.subarray(0, maxCell * 4).toString("utf8").slice(0, maxCell)}…(cut; ${v.length} bytes in total)`;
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
    try {
      return await this.results(limits);
    } catch (e) {
      // 服务器回的错（语法、权限）之后连接照常能用；别的错（包残缺、连接断了）之后读到哪儿了说不清，这条连接不能再用
      if (!(e instanceof MysqlError)) this.destroy();
      throw e;
    }
  }

  private async results(limits: Limits): Promise<ResultSet[]> {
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

  /**
   * 好好告别：发 COM_QUIT、把写端关掉，等对面关；300 毫秒没关再硬断。
   * 写完就硬断的话 QUIT 多半没发出去（TLS、ssh 隧道上尤其），服务器每次都记一笔 Aborted_clients。
   */
  async close() {
    if (this.broken) return;
    this.broken = true;
    const raw = this.io.raw;
    this.io.fail(new Error("connection closed"));
    this.io.detach();
    // 告别途中的错没人要听，但不能没人接（没人接的 error 会让进程崩）
    raw.on("error", () => {});
    const hard = setTimeout(() => raw.destroy(), 300);
    hard.unref();
    raw.once("close", () => clearTimeout(hard));
    try {
      this.io.seq = 0;
      this.io.write(Buffer.from([0x01]));
      raw.end();
    } catch {
      raw.destroy();
    }
  }

  destroy() {
    this.broken = true;
    // 正在等的读要醒过来：先报错，再摘监听
    this.io.fail(new Error("connection closed"));
    this.io.detach();
    this.io.raw.destroy();
  }
}

/** 握手 + 认证，整个过程有时限；失败时把底下的流也关掉 */
export async function mysqlConnect(o: ConnectOptions): Promise<MysqlSession> {
  const io = new PacketIO(o.stream);
  const ms = o.timeoutMs ?? HANDSHAKE_TIMEOUT_MS;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<never>((_ok, fail) => {
    timer = setTimeout(
      () => fail(new Error(`the port answered, but there was no MySQL handshake within ${Math.round(ms / 100) / 10}s. Is it really MySQL on that port (not HTTP or Redis), and is a firewall letting the packets through?`)),
      ms,
    );
  });
  try {
    return await Promise.race([handshake(io, o), late]);
  } catch (e) {
    io.detach();
    io.raw.destroy();
    o.stream.destroy();
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

async function handshake(io: PacketIO, o: ConnectOptions): Promise<MysqlSession> {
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
  let part2: Buffer = Buffer.alloc(0);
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
    // 这一段 io 不在听：流要是先断了，得有人把等着的握手叫醒
    const gone = () => sock.destroy(new Error("connection closed during the TLS handshake"));
    o.stream.once("close", gone);
    await new Promise<void>((ok, fail) => {
      sock.once("secureConnect", () => ok());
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

  let switches = 0;
  for (;;) {
    const p = await io.read();
    const h = p[0];
    if (h === 0x00) return new MysqlSession(io, connectionId, serverVersion, secure);
    if (h === 0xff) throw readError(p);
    if (h === 0xfe) {
      // 换认证插件：带新的 nonce。正常最多一次；一直让换的不是正经服务器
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
