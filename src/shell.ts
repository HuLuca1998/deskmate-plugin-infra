/**
 * 拼远程命令的唯一出口（adr-032 §9）：每一段都过 shellQuote，外面统一包限时、降优先级、限量。
 */

/** 单引号引一段：`'` 写成 `'\''`；空串是 `''`；NUL 拒绝（远程 shell 会截断它） */
export function shellQuote(s: string): string {
  if (s.includes("\0")) throw new Error("argument contains NUL");
  if (s !== "" && /^[A-Za-z0-9_\/.,:=@%+-]+$/.test(s) && !s.startsWith("-")) return s;
  return `'${s.replaceAll("'", `'\\''`)}'`;
}

/** argv → 一条命令：第一段是程序名，不许带引号外的东西 */
export function joinArgv(argv: string[]): string {
  return argv.map(shellQuote).join(" ");
}

export interface WrapOptions {
  /** 远程那头的限时（秒） */
  timeout: number;
  /** 远程那头最多吐多少字节（再多一个字节用来判断截没截断） */
  maxBytes: number;
  /** 用 bash 跑（server_exec 给 AI 的完整命令）；默认 sh */
  bash?: boolean;
  /**
   * 降优先级跑（nice 19、ionice 空闲档、LC_ALL=C），默认是。主人批准的 server_exec 不要：
   * 它拉起来的进程（./start.sh、nohup app &）会一直带着最低优先级和 C 语言环境，服务莫名变慢。
   */
  gentle?: boolean;
}

/**
 * 把一段脚本包成发给 ssh 的命令：
 * - timeout 有就用；nice / ionice 有就用（gentle 为否时不加），没有就不用（BusyBox、老系统）；
 * - 标准输出和错误合在一起、远程就截在 maxBytes+1；退出码另写到标准错误的最后一行 `__dm_exit=N`；
 * - 标准输入是 /dev/null：要输入的命令立刻结束，不会卡住。
 */
export function wrapRemote(script: string, o: WrapOptions): string {
  const t = Math.max(1, Math.floor(o.timeout));
  const n = Math.max(1, Math.floor(o.maxBytes)) + 1;
  const sh = o.bash ? "$(command -v bash || echo sh)" : "sh";
  const gentle = o.gentle !== false;
  const inner = [
    "P=",
    `command -v timeout >/dev/null 2>&1 && P="timeout -k 2 ${t}"`,
    ...(gentle ? ['command -v nice >/dev/null 2>&1 && P="$P nice -n 19"', 'command -v ionice >/dev/null 2>&1 && P="$P ionice -c3"'] : []),
    // 脚本开头的 `: __dm__` 是记号：列进程时按它把我们自己这几个进程去掉
    `{ ${gentle ? "LC_ALL=C " : ""}$P ${sh} -c ${shellQuote(`: __dm__\n${script}`)} </dev/null 2>&1; echo "__dm_exit=$?" >&2; } | head -c ${n}`,
  ].join("; ");
  return `sh -c ${shellQuote(inner)}`;
}

/** 从 ssh 的标准错误里取出退出码和其余的错误（ssh 自己的报错） */
export function readExit(stderr: string): { code: number | undefined; rest: string } {
  const m = /__dm_exit=(\d+)\s*$/.exec(stderr);
  if (!m) return { code: undefined, rest: stderr.trim() };
  return { code: Number(m[1]), rest: stderr.slice(0, m.index).trim() };
}
