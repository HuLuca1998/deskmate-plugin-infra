/** 测试用：把 wrapRemote 包好的命令拆回里面的脚本；在本机 sh 里跑一段脚本 */
import { spawnSync } from "node:child_process";

/** 读一个 shellQuote 出来的词（从 i 开始） */
function unquote(s: string, i: number): string {
  if (s[i] !== "'") return /^\S+/.exec(s.slice(i))?.[0] ?? "";
  let out = "";
  for (let j = i + 1; ; ) {
    const k = s.indexOf("'", j);
    if (k < 0) throw new Error("unterminated quote");
    out += s.slice(j, k);
    if (!s.startsWith("'\\''", k)) return out;
    out += "'";
    j = k + 4;
  }
}

/** wrapRemote(script) → script */
export function scriptOf(command: string): string {
  if (!command.startsWith("sh -c ")) throw new Error(`not a wrapped command: ${command.slice(0, 40)}`);
  const inner = unquote(command, 6);
  const at = inner.indexOf(" -c ", inner.indexOf("{ "));
  if (at < 0) throw new Error("no inner sh -c");
  return unquote(inner, at + 4).replace(/^: __dm__\n/, "");
}

/** 在本机 sh 里跑；env 里可以换 PATH（放假的 df、docker） */
export function sh(script: string, env?: Record<string, string>, cwd?: string): { out: string; code: number | null } {
  const r = spawnSync("sh", ["-c", script], { encoding: "utf8", timeout: 20000, env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"], ...(cwd ? { cwd } : {}) });
  return { out: r.stdout, code: r.status };
}
