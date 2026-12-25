import net from "node:net";
import tls from "node:tls";
export function tlsOptions(mode, host) {
    const verify = mode === "verify";
    return {
        rejectUnauthorized: verify,
        ...host && !net.isIP(host) ? {
            servername: host
        } : {},
        ...verify ? {
            checkServerIdentity: (_name, cert)=>tls.checkServerIdentity(host ?? "", cert)
        } : {}
    };
}
function explain(e, host) {
    const code = e?.code ?? "";
    const message = e instanceof Error ? e.message : String(e);
    if (!/CERT|SIGNED|ALTNAME|VERIFY|ISSUER/i.test(`${code} ${message}`)) return e;
    const why = code === "ERR_TLS_CERT_ALTNAME_INVALID" ? `is not issued for "${host ?? ""}"` : "is not signed by a CA this computer trusts, or has expired";
    return new Error(`TLS certificate check failed (${code || message}): this connection is set to verify the certificate, and the server's certificate ${why}. Nothing was sent to it. Use a certificate from a trusted CA that names this host, or set the connection's TLS to "require" (encrypts without verifying).`);
}
export async function tlsUpgrade(stream, mode, host) {
    const sock = tls.connect({
        socket: stream,
        ...tlsOptions(mode, host)
    });
    const gone = ()=>sock.destroy(new Error("connection closed during the TLS handshake"));
    stream.once("close", gone);
    try {
        await new Promise((ok, fail)=>{
            sock.once("secureConnect", ()=>ok());
            sock.once("error", fail);
        });
    } catch (e) {
        throw mode === "verify" ? explain(e, host) : e;
    } finally{
        stream.off("close", gone);
    }
    return {
        sock,
        verified: mode === "verify" && sock.authorized
    };
}
