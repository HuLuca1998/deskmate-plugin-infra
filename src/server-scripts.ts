/**
 * 服务器读工具用的固定脚本（adr-032 §5.1）。都是 POSIX sh，GNU 和 BusyBox 两边能跑；AI 给的值一律过 shellQuote。
 * 约定：脚本自己说「办不了」（路径不存在、docker 用不了、二进制文件）用 exit 2 / exit 3，工具那边按出错回。
 */
import { shellQuote as q } from "./shell.ts";

/** 有 docker 就用；没权限试 sudo -n（README 里教主人用 sudoers 只放行这几个读命令） */
export const DOCKER = `D=docker; docker version >/dev/null 2>&1 || { sudo -n docker ps -q >/dev/null 2>&1 && D="sudo -n docker"; } || { command -v docker >/dev/null 2>&1 || { echo "docker is not installed"; exit 3; }; echo "docker is not reachable: daemon down, or this account may not use it (see the plugin README for a sudoers rule that allows only docker ps/logs/inspect/stats)"; exit 3; }`;

/**
 * find 列文件：GNU 用 -printf；BusyBox 没有，逐个 stat 再用 awk 把时间戳换成日期。
 * 输出列：mode bytes mtime owner path link，制表符分隔。
 * -H：起点本身是指向目录的软链时跟过去（/var/www/current、新发行版的 /bin），不然 find 一声不吭地回空；树里面的软链不跟。
 */
export function listFiles(findArgs: string): string {
  return `if find / -maxdepth 0 -printf '' >/dev/null 2>&1; then
  find -H ${findArgs} -printf '%M\\t%s\\t%TY-%Tm-%Td %TH:%TM\\t%u\\t%p\\t%l\\n' 2>/dev/null
else
  find -H ${findArgs} 2>/dev/null | while IFS= read -r f; do stat -c '%A	%s	%Y	%U	%n	' "$f" 2>/dev/null; done | awk -F '\t' 'BEGIN{OFS="\t"} {$3=strftime("%Y-%m-%d %H:%M",$3); print}'
fi`;
}

/**
 * 拍一张进程快照放进 $L（GNU ps 按 key 排；BusyBox 退回 top -b，已按 CPU 排），再把我们自己去掉：
 * 祖先的参数里有 __dm__ 记号；拍快照的 ps / top / sed 和外层截断用的 head -c 按命令认。
 */
export function procSnapshot(cols: string, key: string): string {
  return `if ps -eo pid= --sort=-pcpu >/dev/null 2>&1; then L=$(ps -eo ${cols} --sort=${key})
elif command -v top >/dev/null 2>&1; then L=$(top -b -n 1 | sed -n '4,$p')
else echo "ps is not installed on this server"; exit 3; fi
L=$(printf '%s\\n' "$L" | grep -v -F __dm__ | grep -v -E 'ps -eo ${cols.split(",")[0]},|top -b -n 1|sed -n 4,|head -c [0-9]+$')`;
}

/** 去掉 tmpfs、overlay 这些看了没用的挂载 */
const DF_X = "-x tmpfs -x devtmpfs -x overlay -x squashfs -x efivarfs";

export const INFO = `
echo "## system"
(. /etc/os-release 2>/dev/null && echo "os: $PRETTY_NAME") || sw_vers 2>/dev/null
echo "kernel: $(uname -srm)"
echo "hostname: $(hostname)"
echo "uptime: $(uptime)"
echo "cpus: $(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN)"
echo "time: $(date '+%Y-%m-%d %H:%M:%S %Z (%z)')"
echo; echo "## memory"; free -h 2>/dev/null || vm_stat 2>/dev/null
echo; echo "## disk"; df -hP ${DF_X} 2>/dev/null || df -hP
echo; echo "## inodes"; df -iP ${DF_X} 2>/dev/null || echo "(unavailable)"
echo; echo "## network (bytes since boot)"
ip -br addr 2>/dev/null
[ -r /proc/net/dev ] && awk 'NR>2{gsub(":","",$1); if($1!="lo") printf "%s rx=%.1fMB tx=%.1fMB\\n",$1,$2/1048576,$10/1048576}' /proc/net/dev
:
`;

/**
 * 体检的每一段分三种说法，不让 AI 把「没查到」当成「没问题」：
 * 要用的命令没装 → 「没装」；命令跑失败了 → 「这台机器上跑不了」；跑成了但没有输出 → empty 那句。
 * sec 标题 依赖的命令 空时的话 命令…
 */
export const HEALTH_SEC = `sec() { t="$1"; need="$2"; empty="$3"; shift 3; echo; echo "## $t"
  if [ -n "$need" ] && ! command -v "$need" >/dev/null 2>&1; then echo "(unavailable: $need is not installed)"; return; fi
  if o=$(eval "$*" 2>/dev/null); then
    if [ -n "$o" ]; then echo "$o"; else echo "$empty"; fi
  else
    [ -n "$o" ] && echo "$o"; echo "(unavailable: the command failed on this system or for this account)"
  fi; }`;

/** df 的一段：BusyBox 的 df 不认 -x，退回不带 -x 的；两种都跑不了算失败，不能当成「没有超 85% 的」 */
const dfOver = (flag: string) => `'d=$(df -${flag}P ${DF_X} 2>/dev/null || df -${flag}P 2>/dev/null) || exit 1; printf "%s\\n" "$d" | awk "NR>1 && \\$5+0>=85"'`;

export const HEALTH = `
${HEALTH_SEC}
sec "kernel errors (last 15)" "" "(none, or not readable by this account)" '(dmesg -T --level=emerg,alert,crit,err 2>/dev/null || journalctl -k -p err -n 15 --no-pager -q 2>/dev/null) | tail -n 15'
sec "OOM kills (7 days)" "" "(none found, or the kernel log is not readable by this account)" '(journalctl -k --since "7 days ago" --no-pager -q 2>/dev/null || dmesg -T 2>/dev/null) | grep -iE "killed process|out of memory" | tail -n 10'
sec "failed systemd units" systemctl "(none)" 'systemctl --failed --no-legend --no-pager'
sec "filesystems >= 85% used (space)" df "(none)" ${dfOver("h")}
sec "filesystems >= 85% used (inodes)" df "(none)" ${dfOver("i")}
sec "load vs cpus" "" "(unknown)" 'echo "loadavg: $(cut -d" " -f1-3 /proc/loadavg) cpus: $(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN)"'
sec "memory / swap (MB)" free "(unknown)" 'free -m | awk "NR>1{printf \\"%s total=%s used=%s free=%s avail=%s\\\\n\\",\\$1,\\$2,\\$3,\\$4,\\$7}"'
sec "zombie processes" "" "0" 'cat /proc/[0-9]*/stat 2>/dev/null | sed "s/.*) //" | awk "\\$1==\\"Z\\"" | wc -l'
sec "clock sync" "" "(unknown: no timedatectl or chronyc)" 'timedatectl 2>/dev/null | grep -iE "synchronized|NTP service" || chronyc tracking 2>/dev/null | head -n 3'
echo; echo "## top 5 by cpu"
( ${procSnapshot("pid,user,pcpu,pmem,etime,args", "-pcpu")}
printf '%s\\n' "$L" | cut -c1-200 | head -n 6 )
:
`;

/** 监听端口：老 iproute2 的 ss 不认 -H，再退到 netstat；都没有要说出来，不留一个空标题 */
export function portsScript(port: number | undefined): string {
  const grep = port ? ` | grep -E -e ${q(`[:.]${port}([^0-9]|$)`)} -e '^\\(unavailable'` : "";
  return `echo "## listening"; (ss -tulpnH 2>/dev/null || ss -tulpn 2>/dev/null || netstat -tulpn 2>/dev/null || echo "(unavailable: neither ss nor netstat works here)")${grep}
echo; echo "## summary"; ss -s 2>/dev/null | head -n 8
echo; echo "## tcp states"; (ss -tanH 2>/dev/null || ss -tan 2>/dev/null | sed 1d) | awk '{c[$1]++} END{for(s in c) print s, c[s]}'`;
}

/** 超过这么大的文件不数总行数：几 GB 的日志数一遍行数就把 20 秒用完了，AI 只拿到一个表头 */
export const BIG_FILE = 64 * 1024 * 1024;

/** 读文件：一段行（offset / limit）或末尾 N 行（tail），带行号；.gz 解开读；二进制拒绝 */
export function readScript(path: string, o: { tail?: number; offset: number; limit: number }, bigBytes = BIG_FILE): string {
  const p = q(path);
  const gz = /\.gz$/i.test(path);
  const cat = gz ? `zcat -- ${p}` : `cat -- ${p}`;
  const peek = gz ? `zcat -- ${p} 2>/dev/null` : `cat -- ${p}`;
  const numbered = (start: string) => `awk -v s=${start} '{ l=$0; if (length(l)>2000) l=substr(l,1,2000) "…(line cut)"; printf "%6d\\t%s\\n", s+NR-1, l }'`;
  const relative = 'echo "# line numbers below count from the start of this tail, not of the file"';
  let read: string;
  if (o.tail !== undefined) {
    read = gz
      ? `${relative}; ${cat} | tail -n ${o.tail} | ${numbered("1")}`
      : `if [ -n "$T" ]; then S=$((T - ${o.tail} + 1)); [ "$S" -lt 1 ] && S=1; else S=1; ${relative}; fi
tail -n ${o.tail} -- ${p} | ${numbered('"$S"')}`;
  } else {
    read = `${cat} | awk -v a=${o.offset} -v b=${o.offset + o.limit - 1} 'NR>b{exit} NR>=a{ l=$0; if (length(l)>2000) l=substr(l,1,2000) "…(line cut)"; printf "%6d\\t%s\\n", NR, l }'`;
  }
  const count = gz
    ? 'N=" (gzip)"'
    : `if [ "$B" -le ${Math.floor(bigBytes)} ]; then T=$(wc -l < ${p}); T=$((T + 0)); N=", $T lines"; else N=", lines not counted (the file is over ${Math.round(bigBytes / 1048576)}MB)"; fi`;
  return `[ -f ${p} ] || { echo "not a file:" ${p}; exit 2; }
[ -r ${p} ] || { echo "permission denied"; exit 2; }
H=$(${peek} | head -c 8000 | tr -d '\\000' | wc -c); A=$(${peek} | head -c 8000 | wc -c)
[ "$H" -ne "$A" ] && { echo "binary file; not shown"; exit 3; }
B=$(stat -c %s -- ${p} 2>/dev/null || wc -c < ${p}); T=
${count}
echo "# $(stat -c '%s bytes, modified %y' -- ${p} 2>/dev/null)$N"
${read}`;
}

export interface GrepOptions {
  pattern: string;
  path: string;
  include?: string;
  context: number;
  ignoreCase: boolean;
  fixed: boolean;
  max: number;
}

/** 搜内容：目录要给 include；node_modules 和 .git 跳过；.gz 用 zgrep */
export function grepScript(o: GrepOptions): string {
  const mode = o.fixed ? "F" : "E";
  const flags = `-n${o.ignoreCase ? "i" : ""}${mode}${o.context ? ` -C ${o.context}` : ""} -m ${o.max}`;
  const lines = o.max * (2 * o.context + 2);
  const g = /\.gz$/i.test(o.path) ? "zgrep" : "grep";
  return `if [ -d ${q(o.path)} ]; then
  ${o.include ? "" : `echo "path is a directory; add include (e.g. *.log) to bound the search"; exit 3`}
  # 下面那条管道把 grep 的报错吞了：模式写错（grep 回 2）先在这里说出来，不然 AI 看到的是「没有匹配」
  E=$(grep -${mode} -- ${q(o.pattern)} /dev/null 2>&1); [ $? -ge 2 ] && { echo "grep rejected the pattern: $E"; exit 2; }
  # BusyBox 的 grep 没有 --include / -I：用 find 挑文件，-I 有就用
  I=-I; grep -I -q x /dev/null 2>/dev/null; [ $? -eq 2 ] && I=
  find -H ${q(o.path)} \\( -name node_modules -o -name .git \\) -prune -o -type f -name ${q(o.include ?? "*")} -print0 2>/dev/null | xargs -0 grep -H $I ${flags} -- ${q(o.pattern)} 2>/dev/null | head -n ${lines}
else
  ${g} ${flags} -- ${q(o.pattern)} ${q(o.path)} 2>&1 | head -n ${lines}
fi`;
}
