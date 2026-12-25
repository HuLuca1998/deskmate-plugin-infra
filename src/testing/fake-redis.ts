/** 测试用的假 Redis：内存里的一对流，服务器这头把收到的命令交给回调，回调回要发的 RESP 原文 */
import { type Duplex, duplexPair } from "node:stream";
import type { Link } from "../ssh.ts";

export const OK = "+OK\r\n";
export const PONG = "+PONG\r\n";
export const NIL = "$-1\r\n";
export const int = (n: number | string) => `:${n}\r\n`;
export const err = (m: string) => `-${m}\r\n`;
export const bulk = (s: string | Buffer) => {
  const b = typeof s === "string" ? Buffer.from(s) : s;
  return Buffer.concat([Buffer.from(`$${b.length}\r\n`), b, Buffer.from("\r\n")]);
};
export const arr = (items: (string | Buffer)[]) => Buffer.concat([Buffer.from(`*${items.length}\r\n`), ...items.map((i) => (typeof i === "string" ? Buffer.from(i) : i))]);
/** 一组字符串的数组 */
export const list = (items: string[]) => arr(items.map((i) => bulk(i)));

/** 服务器这头：把客户端发来的命令（RESP 数组）一条条读出来 */
export function serveRedis(stream: Duplex, handler: (argv: string[]) => string | Buffer | undefined): void {
  let buf: Buffer = Buffer.alloc(0);
  stream.on("error", () => {});
  stream.on("data", (d: Buffer) => {
    buf = Buffer.concat([buf, d]);
    for (;;) {
      const m = /^\*(\d+)\r\n/.exec(buf.toString("latin1", 0, 32));
      if (!m) return;
      let at = m[0].length;
      const argv: string[] = [];
      for (let i = 0; i < Number(m[1]); i++) {
        const nl = buf.indexOf("\r\n", at);
        if (nl < 0) return;
        const n = Number(buf.toString("latin1", at + 1, nl));
        if (buf.length < nl + 2 + n + 2) return;
        argv.push(buf.toString("utf8", nl + 2, nl + 2 + n));
        at = nl + 2 + n + 2;
      }
      buf = buf.subarray(at);
      const reply = handler(argv);
      if (reply !== undefined && !stream.destroyed) stream.write(reply);
    }
  });
}

export interface FakeRedis {
  tcp: () => Promise<Link>;
  /** 收到过的全部命令 */
  commands: string[][];
  connections: number;
}

/** 一台假 Redis：PING / AUTH / SELECT / QUIT 有默认的回法，别的交给 handler（回 undefined 就是不回） */
export function fakeRedis(handler: (argv: string[]) => string | Buffer | undefined): FakeRedis {
  const state: FakeRedis = {
    commands: [],
    connections: 0,
    tcp: async () => {
      const [client, server] = duplexPair();
      state.connections++;
      serveRedis(server, (argv) => {
        state.commands.push(argv);
        const own = handler(argv);
        if (own !== undefined) return own;
        const cmd = (argv[0] ?? "").toUpperCase();
        if (cmd === "PING") return PONG;
        if (cmd === "AUTH" || cmd === "SELECT" || cmd === "QUIT") return OK;
        return undefined;
      });
      return { stream: client, reason: async () => undefined };
    },
  };
  return state;
}
