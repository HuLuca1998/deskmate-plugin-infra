/**
 * TLS 怎么握（MySQL、Redis 共用）。分两种：
 * - prefer / require：只加密，不验证证书。自建的库证书多是自签的，和 mysql 客户端的 --ssl-mode=REQUIRED 一个意思；
 *   对面是不是那台服务器并不确定，所以这种连接上不发明文密码。
 * - verify：还要验证书——本机信任的 CA 签的、证书上的名字对得上连接里填的主机。验不过就停在这里，什么都不发。
 */
import net from "node:net";
import type { Duplex } from "node:stream";
import tls from "node:tls";
import type { Tls } from "./types.ts";

export function tlsOptions(mode: Tls, host: string | undefined): tls.ConnectionOptions {
  const verify = mode === "verify";
  return {
    rejectUnauthorized: verify,
    // SNI 只能是域名，IP 不给
    ...(host && !net.isIP(host) ? { servername: host } : {}),
    // 名字照连接里填的主机来对（填的是 IP 就对证书里的 IP）。不写这一项的话，没有 SNI 时 Node 拿哪个名字去对并不可靠
    ...(verify ? { checkServerIdentity: (_name: string, cert: tls.PeerCertificate) => tls.checkServerIdentity(host ?? "", cert) } : {}),
  };
}

/** verify 这一档验不过时，说清楚是哪一样不对、下一步怎么办（给 AI 和主人看，英文） */
function explain(e: unknown, host: string | undefined): unknown {
  const code = (e as NodeJS.ErrnoException | undefined)?.code ?? "";
  const message = e instanceof Error ? e.message : String(e);
  if (!/CERT|SIGNED|ALTNAME|VERIFY|ISSUER/i.test(`${code} ${message}`)) return e;
  const why = code === "ERR_TLS_CERT_ALTNAME_INVALID" ? `is not issued for "${host ?? ""}"` : "is not signed by a CA this computer trusts, or has expired";
  return new Error(
    `TLS certificate check failed (${code || message}): this connection is set to verify the certificate, and the server's certificate ${why}. Nothing was sent to it. Use a certificate from a trusted CA that names this host, or set the connection's TLS to "require" (encrypts without verifying).`,
  );
}

/** 在已有的流上握 TLS。verified：证书验过了——只有 verify 这一档才会是真 */
export async function tlsUpgrade(stream: Duplex, mode: Tls, host: string | undefined): Promise<{ sock: tls.TLSSocket; verified: boolean }> {
  const sock = tls.connect({ socket: stream, ...tlsOptions(mode, host) });
  // 这一段没人在听底下的流：它要是先断了，得把等着的握手叫醒
  const gone = () => sock.destroy(new Error("connection closed during the TLS handshake"));
  stream.once("close", gone);
  try {
    await new Promise<void>((ok, fail) => {
      sock.once("secureConnect", () => ok());
      sock.once("error", fail);
    });
  } catch (e) {
    throw mode === "verify" ? explain(e, host) : e;
  } finally {
    stream.off("close", gone);
  }
  return { sock, verified: mode === "verify" && sock.authorized };
}
