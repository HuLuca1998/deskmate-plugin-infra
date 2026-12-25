/**
 * 测试用的假 MySQL：一对内存里的流，服务器这头按包读写。不开端口、不连任何真库。
 * Wire 是最底下的（自己写握手的每一步）；fakeMysql 是一台「像样的」服务器（什么密码都收，每条语句交给回调）。
 */
import { type Duplex, duplexPair } from "node:stream";
import tls from "node:tls";
import { CAP } from "../mysql-wire.ts";
import type { Link } from "../ssh.ts";

export const SERVER_CAPS =
  CAP.LONG_PASSWORD | CAP.LONG_FLAG | CAP.CONNECT_WITH_DB | CAP.PROTOCOL_41 | CAP.TRANSACTIONS | CAP.SECURE_CONNECTION | CAP.MULTI_RESULTS | CAP.PLUGIN_AUTH | CAP.PLUGIN_AUTH_LENENC;

export function packet(seq: number, payload: Buffer): Buffer {
  const head = Buffer.alloc(4);
  head.writeUIntLE(payload.length, 0, 3);
  head[3] = seq & 0xff;
  return Buffer.concat([head, payload]);
}

export function lenenc(b: Buffer | string | null): Buffer {
  if (b === null) return Buffer.from([0xfb]);
  const v = typeof b === "string" ? Buffer.from(b, "utf8") : b;
  if (v.length < 0xfb) return Buffer.concat([Buffer.from([v.length]), v]);
  if (v.length < 0x10000) return Buffer.concat([Buffer.from([0xfc, v.length & 0xff, v.length >> 8]), v]);
  const h = Buffer.alloc(4);
  h[0] = 0xfd;
  h.writeUIntLE(v.length, 1, 3);
  return Buffer.concat([h, v]);
}

export const NONCE = Buffer.from("abcdefghijklmnopqrst");

export function greeting(o: { plugin?: string; caps?: number; id?: number; version?: string; nonce?: Buffer } = {}): Buffer {
  const caps = o.caps ?? SERVER_CAPS;
  const nonce = o.nonce ?? NONCE;
  const lo = Buffer.alloc(2);
  lo.writeUInt16LE(caps & 0xffff);
  const hi = Buffer.alloc(2);
  hi.writeUInt16LE((caps >>> 16) & 0xffff);
  const id = Buffer.alloc(4);
  id.writeUInt32LE(o.id ?? 42);
  return Buffer.concat([
    Buffer.from([10]),
    Buffer.from(`${o.version ?? "8.0.36-fake"}\0`),
    id,
    nonce.subarray(0, 8),
    Buffer.from([0]),
    lo,
    Buffer.from([45, 2, 0]),
    hi,
    Buffer.from([21]),
    Buffer.alloc(10),
    nonce.subarray(8, 20),
    Buffer.from([0]),
    Buffer.from(`${o.plugin ?? "mysql_native_password"}\0`),
  ]);
}

export const ok = (affected = 0, more = false) => Buffer.from([0, affected, 0, more ? 0x0a : 0x02, 0, 0, 0]);
export const eof = (more = false) => Buffer.from([0xfe, 0, 0, more ? 0x0a : 0x02, 0]);
export function errPacket(code: number, message: string): Buffer {
  const c = Buffer.alloc(2);
  c.writeUInt16LE(code);
  return Buffer.concat([Buffer.from([0xff]), c, Buffer.from("#42000"), Buffer.from(message)]);
}
export const authSwitch = (plugin: string, nonce = NONCE) => Buffer.concat([Buffer.from([0xfe]), Buffer.from(`${plugin}\0`), nonce, Buffer.from([0])]);

export interface Col {
  name: string;
  /** 默认 0xfd（VARCHAR） */
  type?: number;
  /** 默认 45（utf8mb4）；63 是二进制 */
  charset?: number;
}

function colDef(c: Col): Buffer {
  const cs = Buffer.alloc(2);
  cs.writeUInt16LE(c.charset ?? 45);
  return Buffer.concat([lenenc("def"), lenenc("db"), lenenc("t"), lenenc("t"), lenenc(c.name), lenenc(c.name), Buffer.from([0x0c]), cs, Buffer.alloc(4), Buffer.from([c.type ?? 0xfd]), Buffer.alloc(5)]);
}

/** 一个结果集的全部包体：列数、列定义、EOF、行、EOF */
export function resultSet(cols: Col[], rows: (string | Buffer | null)[][], more = false): Buffer[] {
  return [Buffer.from([cols.length]), ...cols.map(colDef), eof(), ...rows.map((r) => Buffer.concat(r.map(lenenc))), eof(more)];
}

/** 服务器这一头：按包读写 */
export class Wire {
  stream: Duplex;
  private buf: Buffer = Buffer.alloc(0);
  private waiting: ((v: { seq: number; payload: Buffer } | undefined) => void) | undefined;
  private ended = false;
  private readonly onData = (d: Buffer) => {
    this.buf = Buffer.concat([this.buf, d]);
    this.pump();
  };
  private readonly onClose = () => {
    this.ended = true;
    this.pump();
  };

  constructor(stream: Duplex) {
    this.stream = stream;
    this.listen();
  }

  private listen() {
    this.stream.on("data", this.onData);
    this.stream.on("end", this.onClose);
    this.stream.on("close", this.onClose);
    this.stream.on("error", () => {});
  }

  private take(): { seq: number; payload: Buffer } | undefined {
    if (this.buf.length < 4) return undefined;
    const len = this.buf.readUIntLE(0, 3);
    if (this.buf.length < 4 + len) return undefined;
    const p = { seq: this.buf[3] as number, payload: this.buf.subarray(4, 4 + len) };
    this.buf = this.buf.subarray(4 + len);
    return p;
  }

  private pump() {
    if (!this.waiting) return;
    const p = this.take();
    if (!p && !this.ended) return;
    const w = this.waiting;
    this.waiting = undefined;
    w(p);
  }

  /** 下一个包；对面关了回 undefined */
  read(): Promise<{ seq: number; payload: Buffer } | undefined> {
    const p = this.take();
    if (p) return Promise.resolve(p);
    if (this.ended) return Promise.resolve(undefined);
    return new Promise((r) => {
      this.waiting = r;
    });
  }

  /** 从 seq 起连着发几个包；回下一个序号 */
  send(seq: number, ...payloads: Buffer[]): number {
    let n = seq;
    this.stream.write(Buffer.concat(payloads.map((p) => packet(n++, p))));
    return n;
  }

  /** 收到 SSLRequest 之后升级成 TLS（服务器这头） */
  startTls(key: string, cert: string): Promise<void> {
    this.stream.off("data", this.onData);
    this.stream.off("end", this.onClose);
    this.stream.off("close", this.onClose);
    const secure = new tls.TLSSocket(this.stream, { isServer: true, secureContext: tls.createSecureContext({ key, cert }) });
    this.stream = secure;
    this.listen();
    return new Promise((r) => secure.once("secure", () => r()));
  }
}

export function pair(): { client: Duplex; server: Wire } {
  const [client, server] = duplexPair();
  return { client, server: new Wire(server) };
}

export type Reply = Buffer[] | "ok" | { error: [number, string] } | { hang: true } | { delay: number; then: Buffer[] };

export interface FakeMysql {
  /** 给 Env.tcp 用：每次调用是一条新连接 */
  tcp: () => Promise<Link>;
  /** 收到过的全部语句（按到达的先后，各条连接混在一起） */
  queries: string[];
  connections: number;
  /** 收到 COM_QUIT 的次数 */
  quits: number;
}

/**
 * 一台像样的假 MySQL：握手（什么密码都收），之后每条 COM_QUERY 交给 onQuery，它回要发的包体。
 * hang：这条语句不回（等对面超时）；delay：过一会儿再回。
 */
export function fakeMysql(onQuery: (sql: string, conn: number) => Reply, o: { version?: string } = {}): FakeMysql {
  const state: FakeMysql = {
    queries: [],
    connections: 0,
    quits: 0,
    tcp: async () => {
      const { client, server } = pair();
      const id = ++state.connections;
      void serve(server, id);
      return { stream: client, reason: async () => undefined };
    },
  };
  async function serve(w: Wire, id: number) {
    w.send(0, greeting({ id, ...(o.version ? { version: o.version } : {}) }));
    const login = await w.read();
    if (!login) return;
    w.send(login.seq + 1, ok());
    for (;;) {
      const p = await w.read();
      if (!p) return;
      if (p.payload[0] === 0x01) {
        state.quits++;
        w.stream.end();
        return;
      }
      if (p.payload[0] !== 0x03) continue;
      const sql = p.payload.subarray(1).toString("utf8");
      state.queries.push(sql);
      const r = onQuery(sql, id);
      if (r === "ok") w.send(p.seq + 1, ok());
      else if (Array.isArray(r)) w.send(p.seq + 1, ...r);
      else if ("error" in r) w.send(p.seq + 1, errPacket(r.error[0], r.error[1]));
      else if ("delay" in r) {
        const seq = p.seq + 1;
        setTimeout(() => w.stream.destroyed || w.send(seq, ...r.then), r.delay).unref();
      }
    }
  }
  return state;
}
