/**
 * 用系统的 ssh（adr-032 §3）：认主人的 ~/.ssh/config、ssh-agent、known_hosts；
 * ControlMaster 复用连接，连续几次调用只握一次手。BatchMode：从不问密码、从不问要不要信任新主机。
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { Duplex } from "node:stream";
import { readExit } from "./shell.ts";

export interface SshTarget {
  host: string;
  port?: number;
  user?: string;
  identityFile?: string;
}

export interface RunResult {
  /** 合在一起的标准输出和错误，已按 maxBytes 截断 */
  out: Buffer;
  truncated: boolean;
  /** 远程命令的退出码；没拿到（连不上、被杀）是 undefined */
  code: number | undefined;
  /** ssh 自己的报错 */
  sshError: string;
  timedOut: boolean;
  ms: number;
}

/** ControlPath 有长度上限（macOS 104 字节），放 /tmp 下面一个只有自己能进的目录 */
function controlDir(): string {
  const uid = typeof process.getuid === "function" ? process.getuid() : 0;
  const dir = path.join(os.platform() === "win32" ? os.tmpdir() : "/tmp", `dm-infra-${uid}`);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const st = fs.statSync(dir);
  if (typeof process.getuid === "function" && st.uid !== uid) throw new Error(`${dir} is not owned by you`);
  fs.chmodSync(dir, 0o700);
  return dir;
}

export function sshArgs(t: SshTarget, extra: string[] = []): string[] {
  if (!t.host || t.host.startsWith("-") || /\s/.test(t.host)) throw new Error("bad host");
  if (t.user && (t.user.startsWith("-") || /[\s@]/.test(t.user))) throw new Error("bad user");
  const a = [
    "-o", "BatchMode=yes",
    "-o", "StrictHostKeyChecking=yes",
    "-o", "ConnectTimeout=10",
    "-o", "ServerAliveInterval=15",
    "-o", "ServerAliveCountMax=2",
    "-o", "ControlMaster=auto",
    "-o", `ControlPath=${path.join(controlDir(), "%C")}`,
    "-o", "ControlPersist=60",
    // 不压日志级别：「Connection closed by …」是 INFO 级的，压掉了连不上就说不出原因
    "-T",
  ];
  if (t.port) a.push("-p", String(t.port));
  if (t.user) a.push("-l", t.user);
  if (t.identityFile) a.push("-i", t.identityFile.replace(/^~(?=\/)/, os.homedir()), "-o", "IdentitiesOnly=yes");
  return [...a, ...extra, "--", t.host];
}

/** 把 ssh 的报错翻成主人看得懂、知道下一步怎么办的话 */
export function explainSsh(stderr: string, t: SshTarget): string {
  const s = stderr.trim();
  const port = t.port && t.port !== 22 ? `-p ${t.port} ` : "";
  if (/Host key verification failed|No .* host key is known/i.test(s))
    return `主机指纹不在 known_hosts 里（插件不会自动信任新主机）。在终端核对后补录：ssh-keyscan ${port}${t.host} >> ~/.ssh/known_hosts`;
  if (/REMOTE HOST IDENTIFICATION HAS CHANGED/i.test(s))
    return "主机指纹变了：可能重装过，也可能被中间人冒充。确认无误后在终端里用 ssh-keygen -R 删掉旧的再补录";
  if (/Permission denied/i.test(s))
    return "认证失败：检查账号和私钥（插件不会问密码；带口令的私钥先 ssh-add 进 agent）";
  if (/Could not resolve hostname/i.test(s)) return `解析不了主机名 ${t.host}`;
  if (/Connection refused/i.test(s)) return "连接被拒绝：端口不对，或 sshd 没在跑";
  if (/timed out/i.test(s)) return "连接超时：网络不通，或要先连 VPN / 跳板机";
  if (/Connection closed by|Connection reset|kex_exchange_identification/i.test(s))
    return `连上了但对方马上断开：端口上可能不是 sshd、被防火墙或本机代理拦了（代理给的 198.18.x 这类地址连不到内网），或 sshd 不接受这台电脑。ssh 原话：${lastLine(s)}`;
  const who = t.user ? `${t.user}@${t.host}` : t.host;
  return s ? `ssh 失败：${lastLine(s)}` : `ssh 没连上，也没说原因。在终端里跑 ssh -v ${port}${who} 看卡在哪一步`;
}

const lastLine = (s: string) => s.split("\n").filter((l) => l.trim()).pop()?.trim().slice(0, 300) ?? "";

export interface RunOptions {
  timeoutMs: number;
  maxBytes: number;
}

/** 跑一条已经拼好、包好的远程命令（shell.wrapRemote） */
export function sshRun(t: SshTarget, command: string, o: RunOptions): Promise<RunResult> {
  const started = Date.now();
  return new Promise((resolve, reject) => {
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn("ssh", [...sshArgs(t), command], { stdio: ["ignore", "pipe", "pipe"] });
    } catch (e) {
      reject(e);
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    let truncated = false;
    let err = "";
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGTERM");
    }, o.timeoutMs);
    child.stdout?.on("data", (d: Buffer) => {
      if (truncated) return;
      const room = o.maxBytes - size;
      if (d.length > room) {
        chunks.push(d.subarray(0, Math.max(0, room)));
        size = o.maxBytes;
        truncated = true;
        // 两头都限：够了就断开，远程那头再写就收到 SIGPIPE
        child.kill("SIGTERM");
        return;
      }
      chunks.push(d);
      size += d.length;
    });
    child.stderr?.on("data", (d: Buffer) => {
      if (err.length < 16384) err += d.toString("utf8");
    });
    child.on("error", (e) => {
      clearTimeout(timer);
      reject(new Error(e.message.includes("ENOENT") ? "本机找不到 ssh 命令" : e.message));
    });
    child.on("close", (status) => {
      clearTimeout(timer);
      const { code, rest } = readExit(err);
      resolve({
        out: Buffer.concat(chunks),
        truncated,
        code: code ?? (status === 255 || timedOut || truncated ? undefined : (status ?? undefined)),
        sshError: rest,
        timedOut,
        ms: Date.now() - started,
      });
    });
  });
}

/** 一条流，外加「断了是为什么」：ssh 的报错比「服务器关了连接」有用得多 */
export interface Link {
  stream: Duplex;
  /** 隧道的 ssh 报了错就翻成人话；直连或没报错回 undefined。等 ssh 退出最多半秒 */
  reason(): Promise<string | undefined>;
}

/** 经服务器打一条到 host:port 的隧道（ssh -W，走 ControlMaster 的复用连接） */
export function sshTunnel(t: SshTarget, host: string, port: number): Link {
  const child = spawn("ssh", sshArgs(t, ["-W", `${host}:${port}`]), { stdio: ["pipe", "pipe", "pipe"] });
  let err = "";
  let exited = false;
  const exit = new Promise<void>((ok) =>
    child.on("close", () => {
      exited = true;
      ok();
    }),
  );
  child.on("error", (e) => {
    err = e.message.includes("ENOENT") ? "本机找不到 ssh 命令" : e.message;
  });
  child.stderr?.on("data", (d: Buffer) => {
    if (err.length < 8192) err += d.toString("utf8");
  });
  // Node 认 { readable, writable } 这种对象（文档有写），类型定义没跟上
  const stream = Duplex.from({ readable: child.stdout, writable: child.stdin } as unknown as Parameters<typeof Duplex.from>[0]) as Duplex;
  stream.on("close", () => child.kill("SIGTERM"));
  return {
    stream,
    async reason() {
      if (!exited) await Promise.race([exit, new Promise((ok) => setTimeout(ok, 500))]);
      return err.trim() ? `隧道没打通：${explainSsh(err, t)}` : undefined;
    },
  };
}

/** 直连 host:port */
export function tcpConnect(host: string, port: number, timeoutMs = 10000): Promise<Link> {
  return new Promise((resolve, reject) => {
    const s = net.connect({ host, port });
    const timer = setTimeout(() => {
      s.destroy();
      reject(new Error(`连不上 ${host}:${port}（超时）`));
    }, timeoutMs);
    s.once("connect", () => {
      clearTimeout(timer);
      s.setNoDelay(true);
      resolve({ stream: s, reason: async () => undefined });
    });
    s.once("error", (e: NodeJS.ErrnoException) => {
      clearTimeout(timer);
      reject(new Error(e.code === "ECONNREFUSED" ? `连不上 ${host}:${port}（被拒绝）` : `连不上 ${host}:${port}：${e.message}`));
    });
  });
}

/** ~/.ssh/config 里的 Host 别名（不含通配）：新建服务器时给主人挑、告诉 agent 能填哪些 */
export function sshConfigHosts(): string[] {
  try {
    const text = fs.readFileSync(path.join(os.homedir(), ".ssh", "config"), "utf8");
    const out = new Set<string>();
    for (const line of text.split("\n")) {
      const m = /^\s*Host\s+(.+)$/i.exec(line);
      if (!m) continue;
      for (const h of (m[1] as string).split(/\s+/)) if (h && !/[*?!]/.test(h)) out.add(h);
    }
    return [...out].slice(0, 200);
  } catch {
    return [];
  }
}
