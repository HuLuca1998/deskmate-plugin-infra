import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { Duplex } from "node:stream";
import { readExit, shellQuote } from "./shell.js";
export const validHost = (h)=>/^[\p{L}\p{N}._:@[\]-]+$/u.test(h) && !h.startsWith("-");
export const validSshUser = (u)=>/^[\p{L}\p{N}._+\\-]+$/u.test(u) && !u.startsWith("-");
export function ensurePrivateDir(dir) {
    const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
    try {
        fs.mkdirSync(dir, {
            mode: 0o700
        });
    } catch (e) {
        if (e.code !== "EEXIST") throw e;
    }
    const st = fs.lstatSync(dir);
    if (st.isSymbolicLink() || !st.isDirectory()) throw new Error(`${dir} is not a real directory (a symlink or file is in its place); remove it`);
    if (uid !== undefined && st.uid !== uid) throw new Error(`${dir} is not owned by you`);
    if ((st.mode & 0o777) !== 0o700) fs.chmodSync(dir, 0o700);
    return dir;
}
function controlDir() {
    const uid = typeof process.getuid === "function" ? process.getuid() : 0;
    return ensurePrivateDir(path.join(os.platform() === "win32" ? os.tmpdir() : "/tmp", `dm-infra-${uid}`));
}
export function sshArgs(t, extra = []) {
    if (!t.host || !validHost(t.host)) throw new Error("bad host");
    if (t.user && !validSshUser(t.user)) throw new Error("bad user");
    const a = [
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=2",
        "-o",
        "ControlMaster=auto",
        "-o",
        `ControlPath=${path.join(controlDir(), "%C")}`,
        "-o",
        "ControlPersist=60",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
        "-o",
        "PermitLocalCommand=no",
        "-T"
    ];
    if (t.port) a.push("-p", String(t.port));
    if (t.user) a.push("-l", t.user);
    if (t.identityFile) a.push("-i", t.identityFile.replace(/^~(?=\/)/, os.homedir()), "-o", "IdentitiesOnly=yes");
    return [
        ...a,
        ...extra,
        "--",
        t.host
    ];
}
export function explainSsh(stderr, t, aliases = sshConfigHosts()) {
    const s = stderr.trim();
    const port = t.port && t.port !== 22 ? `-p ${t.port} ` : "";
    const host = shellQuote(t.host);
    if (/Host key verification failed|No .* host key is known/i.test(s)) return aliases.includes(t.host) ? `主机指纹不在 known_hosts 里（插件不会自动信任新主机）。${t.host} 是 ~/.ssh/config 里的别名：在终端里跑一次 ssh ${host}，核对指纹后输 yes` : `主机指纹不在 known_hosts 里（插件不会自动信任新主机）。在终端核对后补录：ssh-keyscan ${port}${host} >> ~/.ssh/known_hosts`;
    if (/REMOTE HOST IDENTIFICATION HAS CHANGED/i.test(s)) return "主机指纹变了：可能重装过，也可能被中间人冒充。确认无误后在终端里用 ssh-keygen -R 删掉旧的再补录";
    if (/Permission denied/i.test(s)) return "认证失败：检查账号和私钥（插件不会问密码；带口令的私钥先 ssh-add 进 agent）";
    if (/Could not resolve hostname/i.test(s)) return `解析不了主机名 ${t.host}`;
    if (/Connection refused/i.test(s)) return "连接被拒绝：端口不对，或 sshd 没在跑";
    if (/timed out/i.test(s)) return "连接超时：网络不通，或要先连 VPN / 跳板机";
    if (/Connection closed by|Connection reset|kex_exchange_identification/i.test(s)) return `连上了但对方马上断开：端口上可能不是 sshd、被防火墙或本机代理拦了（代理给的 198.18.x 这类地址连不到内网），或 sshd 不接受这台电脑。ssh 原话：${lastLine(s)}`;
    const who = shellQuote(t.user ? `${t.user}@${t.host}` : t.host);
    return s ? `ssh 失败：${lastLine(s)}` : `ssh 没连上，也没说原因。在终端里跑 ssh -v ${port}${who} 看卡在哪一步`;
}
const lastLine = (s)=>s.split("\n").filter((l)=>l.trim()).pop()?.trim().slice(0, 300) ?? "";
function stopper(child, graceMs = 2000) {
    let asked = false;
    return ()=>{
        if (asked) return;
        asked = true;
        child.kill("SIGTERM");
        const hard = setTimeout(()=>child.kill("SIGKILL"), graceMs);
        hard.unref();
        child.once("close", ()=>clearTimeout(hard));
    };
}
export function sshRun(t, command, o) {
    const started = Date.now();
    return new Promise((resolve, reject)=>{
        let child;
        try {
            child = spawn("ssh", [
                ...sshArgs(t),
                command
            ], {
                stdio: [
                    "ignore",
                    "pipe",
                    "pipe"
                ]
            });
        } catch (e) {
            reject(e);
            return;
        }
        const chunks = [];
        let size = 0;
        let truncated = false;
        let err = "";
        let timedOut = false;
        const stop = stopper(child, o.killGraceMs);
        const giveUp = ()=>{
            timedOut = true;
            stop();
        };
        const timer = setTimeout(giveUp, o.timeoutMs);
        if (o.signal?.aborted) giveUp();
        else o.signal?.addEventListener("abort", giveUp, {
            once: true
        });
        child.stdout?.on("data", (d)=>{
            if (truncated) return;
            const room = o.maxBytes - size;
            if (d.length > room) {
                chunks.push(d.subarray(0, Math.max(0, room)));
                size = o.maxBytes;
                truncated = true;
                stop();
                return;
            }
            chunks.push(d);
            size += d.length;
        });
        child.stderr?.on("data", (d)=>{
            if (err.length < 16384) err += d.toString("utf8");
        });
        child.on("error", (e)=>{
            clearTimeout(timer);
            o.signal?.removeEventListener("abort", giveUp);
            reject(new Error(e.message.includes("ENOENT") ? "本机找不到 ssh 命令" : e.message));
        });
        child.once("exit", ()=>{
            const drain = setTimeout(()=>{
                child.stdout?.destroy();
                child.stderr?.destroy();
            }, 500);
            drain.unref();
            child.once("close", ()=>clearTimeout(drain));
        });
        child.on("close", (status)=>{
            clearTimeout(timer);
            o.signal?.removeEventListener("abort", giveUp);
            const { code, rest } = readExit(err);
            resolve({
                out: Buffer.concat(chunks),
                truncated,
                code: code ?? (status === 255 || timedOut || truncated ? undefined : status ?? undefined),
                sshError: rest,
                timedOut,
                ms: Date.now() - started
            });
        });
    });
}
export const tunnelSpec = (host, port)=>host.includes(":") && !host.startsWith("[") ? `[${host}]:${port}` : `${host}:${port}`;
export function sshTunnel(t, host, port) {
    if (!validHost(host)) throw new Error("bad host");
    const child = spawn("ssh", sshArgs(t, [
        "-W",
        tunnelSpec(host, port)
    ]), {
        stdio: [
            "pipe",
            "pipe",
            "pipe"
        ]
    });
    let err = "";
    let exited = false;
    const exit = new Promise((ok)=>child.on("close", ()=>{
            exited = true;
            ok();
        }));
    child.on("error", (e)=>{
        err = e.message.includes("ENOENT") ? "本机找不到 ssh 命令" : e.message;
    });
    child.stderr?.on("data", (d)=>{
        if (err.length < 8192) err += d.toString("utf8");
    });
    const stream = Duplex.from({
        readable: child.stdout,
        writable: child.stdin
    });
    stream.on("close", stopper(child));
    return {
        stream,
        async reason () {
            if (!exited) await Promise.race([
                exit,
                new Promise((ok)=>setTimeout(ok, 500))
            ]);
            return err.trim() ? `隧道没打通：${explainSsh(err, t)}` : undefined;
        }
    };
}
export function tcpConnect(host, port, timeoutMs = 10000) {
    return new Promise((resolve, reject)=>{
        const s = net.connect({
            host,
            port
        });
        const timer = setTimeout(()=>{
            s.destroy();
            reject(new Error(`连不上 ${host}:${port}（超时）`));
        }, timeoutMs);
        s.once("connect", ()=>{
            clearTimeout(timer);
            s.setNoDelay(true);
            resolve({
                stream: s,
                reason: async ()=>undefined
            });
        });
        s.once("error", (e)=>{
            clearTimeout(timer);
            reject(new Error(e.code === "ECONNREFUSED" ? `连不上 ${host}:${port}（被拒绝）` : `连不上 ${host}:${port}：${e.message}`));
        });
    });
}
export function sshConfigHosts() {
    try {
        const text = fs.readFileSync(path.join(os.homedir(), ".ssh", "config"), "utf8");
        const out = new Set();
        for (const line of text.split("\n")){
            const m = /^\s*Host\s+(.+)$/i.exec(line);
            if (!m) continue;
            for (const h of m[1].split(/\s+/))if (h && !/[*?!]/.test(h)) out.add(h);
        }
        return [
            ...out
        ].slice(0, 200);
    } catch  {
        return [];
    }
}
