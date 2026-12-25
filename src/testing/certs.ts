/**
 * 测试用的证书：现用现生成（系统的 openssl 命令），不往仓库里放私钥。
 * 一张测试 CA，和它签的服务器证书（给出的名字 / IP 写在 SAN 里）；另有一张谁也没签的自签证书。
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export interface Certs {
  ca: string;
  /** CA 签的，SAN 是 names */
  key: string;
  cert: string;
  /** 自签的（CA 不认） */
  selfKey: string;
  selfCert: string;
}

let cached: Certs | undefined | null;

/** 没有 openssl 命令时回 undefined（测试跳过并说明） */
export function testCerts(names: string[] = ["db.test"], ips: string[] = ["127.0.0.1"]): Certs | undefined {
  if (cached !== undefined) return cached ?? undefined;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "infra-certs-"));
  const run = (...args: string[]) => execFileSync("openssl", args, { cwd: dir, stdio: ["ignore", "pipe", "pipe"] });
  const ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"];
  try {
    fs.writeFileSync(path.join(dir, "ca.cnf"), "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=deskmate-infra-test-ca\n[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n");
    run("req", "-x509", "-new", "-config", "ca.cnf", ...ec, "-keyout", "ca.key", "-out", "ca.pem", "-days", "2");
    const san = [...names.map((n) => `DNS:${n}`), ...ips.map((i) => `IP:${i}`)].join(",");
    fs.writeFileSync(path.join(dir, "ext.cnf"), `subjectAltName=${san}\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n`);
    run("req", "-new", ...ec, "-keyout", "srv.key", "-out", "srv.csr", "-subj", `/CN=${names[0] ?? "db.test"}`);
    run("x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "srv.pem", "-days", "2", "-extfile", "ext.cnf");
    fs.writeFileSync(path.join(dir, "self.cnf"), `[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=${names[0] ?? "db.test"}\n[v3]\nsubjectAltName=${san}\n`);
    run("req", "-x509", "-new", "-config", "self.cnf", ...ec, "-keyout", "self.key", "-out", "self.pem", "-days", "2");
    const read = (f: string) => fs.readFileSync(path.join(dir, f), "utf8");
    cached = { ca: read("ca.pem"), key: read("srv.key"), cert: read("srv.pem"), selfKey: read("self.key"), selfCert: read("self.pem") };
  } catch {
    cached = null;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  return cached ?? undefined;
}
