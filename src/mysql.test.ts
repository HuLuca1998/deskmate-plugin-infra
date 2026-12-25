/**
 * MySQL 协议这一层的单测：对面是内存里的一台假服务器（src/testing/fake-mysql.ts），不连任何真库。
 * 握手和认证的每条路、分包、长度编码、残缺和超大的包、超时、TLS 没验证书时不交明文密码。
 */
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { duplexPair } from "node:stream";
import test from "node:test";
import { cell, mysqlConnect, scramble } from "./mysql.ts";
import { CAP, Cur, lenencInt, MAX_ROW_PACKET, MalformedPacket, MysqlError, PacketIO } from "./mysql-wire.ts";
import { testCerts } from "./testing/certs.ts";
import { authSwitch, errPacket, eof, greeting, lenenc, NONCE, ok, packet, pair, resultSet, SERVER_CAPS, type Wire } from "./testing/fake-mysql.ts";

const LIMITS = { maxRows: 100, maxCell: 2048, maxBytes: 64 * 1024 };
const tick = (ms = 20) => new Promise((r) => setTimeout(r, ms));
/** 该很快有结果的等待：等不到就报错，不让整个测试挂着 */
const within = <T>(p: Promise<T>, ms = 3000): Promise<T> =>
  Promise.race([
    p,
    new Promise<never>((_ok, fail) => {
      const t = setTimeout(() => fail(new Error(`still pending after ${ms}ms`)), ms);
      t.unref();
    }),
  ]);

/** 假服务器走完最普通的握手（native 密码），回登录包 */
async function accept(server: Wire, g: Parameters<typeof greeting>[0] = {}) {
  server.send(0, greeting(g));
  const login = await server.read();
  assert.ok(login);
  server.send(login.seq + 1, ok());
  return login;
}

test("握手：登录包里不开多语句、不开 LOCAL INFILE；账号、库名、认证应答都对", async () => {
  const { client, server } = pair();
  const srv = accept(server, { id: 77, version: "8.0.36-test" });
  const s = await mysqlConnect({ stream: client, user: "ro", password: "pw", database: "app", tls: "off" });
  const login = await srv;
  assert.equal(s.connectionId, 77);
  assert.equal(s.serverVersion, "8.0.36-test");
  assert.equal(s.encrypted, false);
  const flags = login.payload.readUInt32LE(0);
  assert.equal(flags & 0x10000, 0, "CLIENT_MULTI_STATEMENTS 不能开：一次只许一条语句");
  assert.equal(flags & 0x80, 0, "CLIENT_LOCAL_FILES 不能开：服务器读不了本机文件");
  assert.notEqual(flags & CAP.CONNECT_WITH_DB, 0);
  const c = new Cur(login.payload.subarray(32));
  assert.equal(c.nul().toString(), "ro");
  assert.deepEqual(c.lenencBytes(), scramble("mysql_native_password", "pw", NONCE, false));
  assert.equal(c.nul().toString(), "app");
  assert.equal(c.nul().toString(), "mysql_native_password");
});

test("结果集：NULL、三种长度写法、多个结果集、二进制和 BIT / GEOMETRY 显示成十六进制、长格子截断", async () => {
  const { client, server } = pair();
  void accept(server);
  const s = await mysqlConnect({ stream: client, user: "u", password: "", tls: "off" });
  const long = "x".repeat(300);
  const huge = "y".repeat(70000);
  const q = s.query("select 1", { ...LIMITS, maxBytes: 1e6 });
  const p = await server.read();
  assert.equal(p?.payload.subarray(1).toString(), "select 1");
  let seq = (p?.seq ?? 0) + 1;
  seq = server.send(
    seq,
    ...resultSet(
      [{ name: "a" }, { name: "b" }, { name: "blob", type: 0xfc, charset: 63 }, { name: "bit", type: 0x10, charset: 63 }, { name: "geo", type: 0xff, charset: 63 }],
      [
        ["1", null, Buffer.from([0xde, 0xad]), Buffer.from([1]), Buffer.from([0, 0, 1])],
        [long, huge, null, null, null],
      ],
      true,
    ),
  );
  server.send(seq, ...resultSet([{ name: "n" }], [["7"]]));
  const sets = await q;
  assert.equal(sets.length, 2);
  assert.deepEqual(sets[0]?.columns.map((c) => c.name), ["a", "b", "blob", "bit", "geo"]);
  assert.deepEqual(sets[0]?.rows[0], ["1", null, "0xdead", "0x01", "0x000001"]);
  assert.equal(sets[0]?.rows[1]?.[0], long);
  assert.equal(sets[0]?.rows[1]?.[1], `${"y".repeat(2048)}…(cut; 70000 bytes in total)`);
  assert.deepEqual(sets[1]?.rows, [["7"]]);
  // 不太长的格子照旧按字数说截了多少
  assert.equal(cell(Buffer.from("长".repeat(2100)), { name: "x", type: 0xfd, binary: false }, 2048), `${"长".repeat(2048)}…(+52 chars)`);
  assert.equal(cell(Buffer.from("ab"), { name: "x", type: 0xfd, binary: false }, 2048), "ab");
});

test("分包：一个字节一个字节到、几个包挤在一块到，读出来都一样", async () => {
  for (const mode of ["bytes", "one-chunk"] as const) {
    const { client, server } = pair();
    void accept(server);
    const s = await mysqlConnect({ stream: client, user: "u", password: "", tls: "off" });
    const q = s.query("select *", LIMITS);
    const p = await server.read();
    let seq = (p?.seq ?? 0) + 1;
    const all = Buffer.concat(resultSet([{ name: "a" }, { name: "b" }], [["r1", "x".repeat(400)], ["r2", null], ["r3", "z"]]).map((b) => packet(seq++, b)));
    if (mode === "one-chunk") server.stream.write(all);
    else for (const byte of all) server.stream.write(Buffer.from([byte]));
    const [set] = await q;
    assert.deepEqual(set?.rows.map((r) => r[0]), ["r1", "r2", "r3"], mode);
    assert.equal(set?.rows[0]?.[1]?.length, 400);
  }
});

test("大包按块攒、够了才拼一次：拷贝量和包一样大，不是平方级", async () => {
  const [a, b] = duplexPair();
  const io = new PacketIO(a);
  const size = 4 * 1024 * 1024;
  const whole = packet(1, Buffer.alloc(size, 7));
  const realConcat = Buffer.concat;
  let copied = 0;
  Buffer.concat = ((list: Uint8Array[], total?: number) => {
    const out = realConcat(list, total);
    copied += out.length;
    return out;
  }) as typeof Buffer.concat;
  try {
    const got = io.read();
    for (let off = 0; off < whole.length; off += 16 * 1024) {
      b.write(whole.subarray(off, off + 16 * 1024));
      await new Promise((r) => setImmediate(r));
    }
    const p = await got;
    assert.equal(p.length, size);
    assert.equal(p[size - 1], 7);
  } finally {
    Buffer.concat = realConcat;
  }
  // 256 块：每来一块就重拼的话要拷 500MB 以上；现在只拼一次
  assert.ok(copied <= size * 2, `拷了 ${(copied / 1048576).toFixed(1)}MB`);
});

test("超大的包：超过 8MB（或 16MB 的续包）直接断开并说清楚，不整个吞进内存", async () => {
  for (const len of [MAX_ROW_PACKET + 1, 0xffffff]) {
    const { client, server } = pair();
    void accept(server);
    const s = await mysqlConnect({ stream: client, user: "u", password: "", tls: "off" });
    const q = s.query("select big", LIMITS);
    const p = await server.read();
    let seq = (p?.seq ?? 0) + 1;
    seq = server.send(seq, Buffer.from([1]), resultSet([{ name: "big" }], [])[1] as Buffer, eof());
    // 只发包头和头几个字节：还没收全就该拒绝
    const head = Buffer.alloc(4);
    head.writeUIntLE(len, 0, 3);
    head[3] = seq;
    server.stream.write(Buffer.concat([head, Buffer.alloc(1000, 1)]));
    await assert.rejects(within(q), /single row or packet of .*MB.*LEFT\(col, n\)/);
    await tick();
    assert.equal(client.destroyed, true);
    await assert.rejects(s.query("select 1", LIMITS), /connection already closed/);
  }
});

test("残缺的包：报「malformed」而不是数组越界；之后这条连接不再用", async () => {
  assert.throws(() => new Cur(Buffer.from([1])).u16(), MalformedPacket);
  assert.throws(() => new Cur(Buffer.from([0xfc, 1])).lenenc(), MalformedPacket);
  assert.throws(() => new Cur(Buffer.from([0xfd, 1, 2])).lenenc(), MalformedPacket);
  assert.throws(() => new Cur(Buffer.from([0xfe, 1, 2, 3])).lenenc(), MalformedPacket);
  assert.throws(() => new Cur(Buffer.from([5, 1, 2])).lenencBytes(), MalformedPacket);
  assert.throws(() => new Cur(Buffer.alloc(0)).u8(), MalformedPacket);
  assert.equal(new Cur(Buffer.from([0xfb])).lenencBytes(), null);
  assert.equal(new Cur(Buffer.concat([Buffer.from([0xfd]), Buffer.from([0x70, 0x11, 0x01])])).lenenc(), 70000);
  assert.deepEqual(lenencInt(250), Buffer.from([250]));
  assert.deepEqual(lenencInt(300), Buffer.from([0xfc, 0x2c, 0x01]));
  const { client, server } = pair();
  void accept(server);
  const s = await mysqlConnect({ stream: client, user: "u", password: "", tls: "off" });
  const q = s.query("select 1", LIMITS);
  const p = await server.read();
  // 说有 2 列，第一个列定义只有半截
  server.send((p?.seq ?? 0) + 1, Buffer.from([2]), Buffer.from([3, 0x64, 0x65]));
  await assert.rejects(within(q), /malformed MySQL packet/);
  await assert.rejects(s.query("select 2", LIMITS), /connection already closed/);
  assert.equal(client.destroyed, true);
});

test("服务器回的错：带错误码和状态；这条连接接着能用。要 LOCAL INFILE 的拒绝", async () => {
  const { client, server } = pair();
  void accept(server);
  const s = await mysqlConnect({ stream: client, user: "u", password: "", tls: "off" });
  const q1 = s.query("select nope", LIMITS);
  const p1 = await server.read();
  server.send((p1?.seq ?? 0) + 1, errPacket(1146, "Table 'app.nope' doesn't exist"));
  await assert.rejects(q1, (e: unknown) => e instanceof MysqlError && e.code === 1146 && e.state === "42000" && /MySQL 1146 \(42000\): Table 'app\.nope'/.test(e.message));
  const q2 = s.query("update t set a=1", LIMITS);
  const p2 = await server.read();
  server.send((p2?.seq ?? 0) + 1, ok(3));
  assert.equal((await q2)[0]?.affectedRows, 3);
  const q3 = s.query("select 1", LIMITS);
  const p3 = await server.read();
  server.send((p3?.seq ?? 0) + 1, Buffer.concat([Buffer.from([0xfb]), Buffer.from("/etc/passwd")]));
  await assert.rejects(within(q3), /LOCAL INFILE; refused/);
});

test("读满行数就停：标截断、断开这条连接", async () => {
  const { client, server } = pair();
  void accept(server);
  const s = await mysqlConnect({ stream: client, user: "u", password: "", tls: "off" });
  const q = s.query("select *", { ...LIMITS, maxRows: 2 });
  const p = await server.read();
  server.send((p?.seq ?? 0) + 1, ...resultSet([{ name: "a" }], [["1"], ["2"], ["3"], ["4"]]));
  const [set] = await q;
  assert.equal(set?.rows.length, 2);
  assert.equal(set?.truncated, true);
  await tick();
  assert.equal(client.destroyed, true);
});

test("换认证插件：照新的挑战重算；要明文密码而没有 TLS 的不给；一直让换的不奉陪", async () => {
  // caching_sha2 → 服务器说换成 native，带新的挑战
  {
    const { client, server } = pair();
    const fresh = Buffer.from("TSRQPONMLKJIHGFEDCBA");
    const srv = (async () => {
      server.send(0, greeting({ plugin: "caching_sha2_password" }));
      const login = await server.read();
      assert.ok(login);
      server.send(login.seq + 1, authSwitch("mysql_native_password", fresh));
      const answer = await server.read();
      assert.ok(answer);
      server.send(answer.seq + 1, ok());
      return answer.payload;
    })();
    await mysqlConnect({ stream: client, user: "u", password: "pw", tls: "off" });
    assert.deepEqual(await srv, scramble("mysql_native_password", "pw", fresh, false));
  }
  // 没有 TLS，服务器点名要 mysql_clear_password：拒绝，线上一个密码字节都没有
  {
    const { client, server } = pair();
    const seen: Buffer[] = [];
    void (async () => {
      server.send(0, greeting());
      const login = await server.read();
      assert.ok(login);
      seen.push(login.payload);
      server.send(login.seq + 1, authSwitch("mysql_clear_password"));
      for (let p = await server.read(); p; p = await server.read()) seen.push(p.payload);
    })();
    await assert.rejects(mysqlConnect({ stream: client, user: "u", password: "hunter2-secret", tls: "off" }), /mysql_clear_password needs TLS/);
    await tick();
    assert.ok(!Buffer.concat(seen).includes("hunter2-secret"), "明文密码上了线");
    assert.equal(client.destroyed, true);
  }
  // 一直让换
  {
    const { client, server } = pair();
    void (async () => {
      server.send(0, greeting());
      // 让换 10 次就不再理它：客户端要是没有上限，等在这里（而不是两头空转把计时器饿死）
      let rounds = 0;
      for (let p = await server.read(); p && rounds++ < 10; p = await server.read()) server.send(p.seq + 1, authSwitch("mysql_native_password"));
    })();
    await assert.rejects(within(mysqlConnect({ stream: client, user: "u", password: "pw", tls: "off" })), /keeps asking to switch/);
  }
});

test("caching_sha2 完整认证、没有 TLS：密码用服务器的公钥加密后发，不发明文", async () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const { client, server } = pair();
  const seen: Buffer[] = [];
  const srv = (async () => {
    server.send(0, greeting({ plugin: "caching_sha2_password" }));
    const login = await server.read();
    assert.ok(login);
    seen.push(login.payload);
    let seq = server.send(login.seq + 1, Buffer.from([0x01, 0x04]));
    const ask = await server.read();
    assert.ok(ask);
    seen.push(ask.payload);
    assert.deepEqual(ask.payload, Buffer.from([0x02]), "要的是服务器公钥");
    seq = server.send(ask.seq + 1, Buffer.concat([Buffer.from([0x01]), Buffer.from(publicKey.export({ type: "spki", format: "pem" }) as string)]));
    const enc = await server.read();
    assert.ok(enc);
    seen.push(enc.payload);
    server.send(enc.seq + 1, ok());
    const plain = crypto.privateDecrypt({ key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING }, enc.payload);
    return Buffer.from(plain.map((v, i) => v ^ (NONCE[i % NONCE.length] as number))).toString();
  })();
  await mysqlConnect({ stream: client, user: "u", password: "hunter2-secret", tls: "off" });
  assert.equal(await srv, "hunter2-secret\0", "服务器解得出密码");
  assert.ok(!Buffer.concat(seen).includes("hunter2-secret"), "明文密码上了线");
});

test("TLS 握上了但证书没验（自签）：服务器要明文密码不给；完整认证走公钥，不发明文", async (t) => {
  const certs = testCerts();
  if (!certs) return t.skip("这台机器没有 openssl 命令，生成不了测试证书");
  const { publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  /** 假服务器：声明支持 TLS，收到 SSLRequest 就升级；之后的包体都记下来 */
  const start = (after: (server: Wire, loginSeq: number, seen: Buffer[]) => Promise<void>, plugin = "mysql_native_password") => {
    const { client, server } = pair();
    const seen: Buffer[] = [];
    void (async () => {
      server.send(0, greeting({ plugin, caps: SERVER_CAPS | CAP.SSL }));
      const req = await server.read();
      assert.equal(req?.payload.length, 32, "先来的是 32 字节的 SSLRequest");
      await server.startTls(certs.selfKey, certs.selfCert);
      const login = await server.read();
      assert.ok(login);
      seen.push(login.payload);
      await after(server, login.seq, seen);
    })();
    return { client, seen };
  };
  // 审查里的那条路：顶替了地址的机器出一张自签证书、回一个「换成 mysql_clear_password」
  const a = start(async (server, seq, seen) => {
    server.send(seq + 1, authSwitch("mysql_clear_password"));
    for (let p = await server.read(); p; p = await server.read()) seen.push(p.payload);
  });
  await assert.rejects(mysqlConnect({ stream: a.client, user: "u", password: "hunter2-secret", tls: "require", servername: "db.test" }), /certificate could not be verified, so it was not sent/);
  await tick();
  assert.ok(!Buffer.concat(a.seen).includes("hunter2-secret"), "明文密码交给了没验过的对面");
  // caching_sha2 说要完整认证：没验过证书就当没有 TLS，要公钥
  const b = start(async (server, seq, seen) => {
    server.send(seq + 1, Buffer.from([0x01, 0x04]));
    const ask = await server.read();
    assert.ok(ask);
    seen.push(ask.payload);
    assert.deepEqual(ask.payload, Buffer.from([0x02]), "没验过证书：要公钥，不直接发明文");
    server.send(ask.seq + 1, Buffer.concat([Buffer.from([0x01]), Buffer.from(publicKey.export({ type: "spki", format: "pem" }) as string)]));
    const enc = await server.read();
    assert.ok(enc);
    seen.push(enc.payload);
    server.send(enc.seq + 1, ok());
  }, "caching_sha2_password");
  const s = await mysqlConnect({ stream: b.client, user: "u", password: "hunter2-secret", tls: "require", servername: "db.test" });
  assert.equal(s.encrypted, true);
  assert.ok(!Buffer.concat(b.seen).includes("hunter2-secret"));
  // 服务器不支持 TLS、连接却要求加密：不往下走
  const { client, server } = pair();
  server.send(0, greeting());
  await assert.rejects(mysqlConnect({ stream: client, user: "u", password: "pw", tls: "require" }), /does not support TLS/);
});

test("握手有时限：对面接了连接不说话、说到一半不说了、TLS 握到一半不动了，都在时限内报错并断开", async () => {
  // 一句话都不说（端口上是别的服务）
  {
    const { client } = pair();
    const at = Date.now();
    await assert.rejects(within(mysqlConnect({ stream: client, user: "u", password: "pw", tls: "off", timeoutMs: 120 })), /no MySQL handshake within 0\.1s\. Is it really MySQL/);
    assert.ok(Date.now() - at < 2000);
    assert.equal(client.destroyed, true);
  }
  // 打了招呼、收了登录包就不回了
  {
    const { client, server } = pair();
    server.send(0, greeting());
    await assert.rejects(within(mysqlConnect({ stream: client, user: "u", password: "pw", tls: "off", timeoutMs: 120 })), /no MySQL handshake within/);
    assert.equal(client.destroyed, true);
  }
  // 说支持 TLS，收到 SSLRequest 之后一动不动
  {
    const { client, server } = pair();
    server.send(0, greeting({ caps: SERVER_CAPS | CAP.SSL }));
    await assert.rejects(within(mysqlConnect({ stream: client, user: "u", password: "pw", tls: "prefer", timeoutMs: 150 })), /no MySQL handshake within/);
    assert.equal(client.destroyed, true);
  }
  // 对面直接关了
  {
    const { client, server } = pair();
    setTimeout(() => server.stream.end(), 20);
    await assert.rejects(mysqlConnect({ stream: client, user: "u", password: "pw", tls: "off", timeoutMs: 2000 }), /connection closed by the server/);
  }
  // 不是 MySQL：回的是 HTTP
  {
    const { client, server } = pair();
    server.stream.write("HTTP/1.1 400 Bad Request\r\n\r\n");
    await assert.rejects(mysqlConnect({ stream: client, user: "u", password: "pw", tls: "off", timeoutMs: 300 }), /unsupported MySQL protocol|no MySQL handshake|malformed/);
  }
});

test("关连接：先发 COM_QUIT 再关（不让服务器记一笔 Aborted_clients）；对面不关的 300 毫秒后硬断", async () => {
  const { client, server } = pair();
  void accept(server);
  const s = await mysqlConnect({ stream: client, user: "u", password: "", tls: "off" });
  await s.close();
  const quit = await server.read();
  assert.deepEqual(quit?.payload, Buffer.from([0x01]), "服务器收到了 COM_QUIT");
  assert.equal(await server.read(), undefined, "然后是对面关了写端");
  await tick(400);
  assert.equal(client.destroyed, true);
  await assert.rejects(s.query("select 1", LIMITS), /connection already closed/);
  await s.close();
});

test("长度编码的行：lenenc 帮手和客户端读的是同一种写法", () => {
  for (const n of [0, 1, 250, 251, 65535, 65536, 70000]) {
    const c = new Cur(lenenc(Buffer.alloc(n, 1)));
    assert.equal(c.lenencBytes()?.length, n, String(n));
    assert.equal(c.done, true);
  }
});
