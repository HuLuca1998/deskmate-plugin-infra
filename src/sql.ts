/**
 * SQL 的切分与只读判定（adr-032 §5.2，照搬 acpp datasource/split.go、allow.go）。
 * 这是闸门不是边界：真边界是读账号的授权，和 START TRANSACTION READ ONLY。
 */

/** 从引号起点扫到闭合引号之后；没闭合回字符串末尾，残缺的交给数据库报错 */
function scanQuoted(s: string, start: number): number {
  const q = s[start];
  for (let i = start + 1; i < s.length; i++) {
    const c = s[i];
    if (c === "\\" && q !== "`") i++;
    else if (c === q) {
      if (s[i + 1] === q) {
        i++;
        continue;
      }
      return i + 1;
    }
  }
  return s.length;
}

const skipLine = (s: string, i: number) => {
  const j = s.indexOf("\n", i);
  return j < 0 ? s.length : j;
};

const skipBlock = (s: string, i: number) => {
  const j = s.indexOf("*/", i + 2);
  return j < 0 ? s.length : j + 2;
};

/**
 * `--` 后面跟空白或行尾才是注释，`a--b` 里是两个减号。MySQL 把控制字符（\v、\f、\x01……、\x7f）也算空白：
 * 这里判得比它窄，两边看到的就不是同一条语句（它当注释丢掉的那段，这里当成语句的一部分去判）
 */
const dashComment = (s: string, i: number) => {
  if (!s.startsWith("--", i)) return false;
  if (i + 2 >= s.length) return true;
  const c = s.charCodeAt(i + 2);
  return c <= 0x20 || c === 0x7f;
};

// 引号和普通注释之外有没有「斜杠星号感叹号」开头的版本化注释（MariaDB 还有带 M 的）：服务器会执行里面的内容，判只读时却会被当注释丢掉
export function hasExecutableComment(s: string): boolean {
  for (let i = 0; i < s.length; ) {
    const c = s[i] as string;
    if (c === "'" || c === '"' || c === "`") i = scanQuoted(s, i);
    else if (c === "-" && dashComment(s, i)) i = skipLine(s, i);
    else if (c === "#") i = skipLine(s, i);
    else if (s.startsWith("/*", i)) {
      if (s.startsWith("/*!", i) || /^\/\*M!/i.test(s.slice(i, i + 4))) return true;
      i = skipBlock(s, i);
    } else i++;
  }
  return false;
}

function parseDelimiter(s: string): { delim: string; skip: number } | undefined {
  const m = /^delimiter[ \t]+([^\r\n]+)/i.exec(s);
  const d = m?.[1]?.trim();
  return m && d ? { delim: d, skip: m[0].length } : undefined;
}

/**
 * 按分隔符切成多条；认引号、三种注释（/*! *\/ 版本化注释保留）、DELIMITER 指令。
 * keepHints：优化器提示（斜杠星号加号）也原样留着发给服务器——操作那边主人批的是整句原文，不能悄悄少一截；
 * 只读那边不留（提示里的 SET_VAR 能在这一句里改会话变量）
 */
export function splitSql(script: string, keepHints = false): string[] {
  const out: string[] = [];
  let buf = "";
  let delim = ";";
  const flush = () => {
    const t = buf.trim();
    if (t) out.push(t);
    buf = "";
  };
  for (let i = 0; i < script.length; ) {
    if (buf.trim() === "") {
      const d = parseDelimiter(script.slice(i));
      if (d) {
        delim = d.delim;
        buf = "";
        i += d.skip;
        continue;
      }
    }
    const c = script[i] as string;
    if (c === "'" || c === '"' || c === "`") {
      const j = scanQuoted(script, i);
      buf += script.slice(i, j);
      i = j;
    } else if (c === "-" && dashComment(script, i)) i = skipLine(script, i);
    else if (c === "#") i = skipLine(script, i);
    else if (c === "/" && script.startsWith("/*", i)) {
      const j = skipBlock(script, i);
      const keep = script.startsWith("/*!", i) || /^\/\*M!/i.test(script.slice(i, i + 4)) || (keepHints && script.startsWith("/*+", i));
      buf += keep ? script.slice(i, j) : " ";
      i = j;
    } else if (script.startsWith(delim, i)) {
      flush();
      i += delim.length;
    } else {
      buf += c;
      i++;
    }
  }
  flush();
  return out;
}

/**
 * 去掉字符串和注释，只留骨架。反引号里的标识符：keep 留内容（两边补空格），mask 换成一个孤零零的反引号。
 * 两边都要隔开：`a`INTO 在 MySQL 里是「标识符 a + 关键字 INTO」，粘成 aINTO 就认不出这个关键字了。
 */
export function stripLiterals(s: string, idents: "keep" | "mask" = "keep"): string {
  let b = "";
  for (let i = 0; i < s.length; ) {
    const c = s[i] as string;
    if (c === "'" || c === '"') {
      b += " ";
      i = scanQuoted(s, i);
    } else if (c === "`") {
      const j = scanQuoted(s, i);
      b += idents === "mask" ? " ` " : ` ${s.slice(i + 1, Math.max(j - 1, i + 1)).replaceAll("``", "`")} `;
      i = j;
    } else if (c === "-" && dashComment(s, i)) i = skipLine(s, i);
    else if (c === "#") i = skipLine(s, i);
    else if (c === "/" && s.startsWith("/*", i)) {
      b += " ";
      i = skipBlock(s, i);
    } else {
      b += c;
      i++;
    }
  }
  return b;
}

export function firstWord(stmt: string): string {
  let s = stmt.replace(/^[\s(]+/, "");
  while (s.startsWith("/*")) {
    const end = s.indexOf("*/");
    if (end < 0) return "";
    s = s.slice(end + 2).replace(/^[\s(]+/, "");
  }
  // 关键字只有字母：SELECT*FROM、SELECT@@version、select'x' 的首词都是 select
  return (/^[A-Za-z_]+/.exec(s)?.[0] ?? "").toLowerCase();
}

interface Word {
  w: string;
  /** 后面紧跟着左括号：REPLACE(、INSERT( 是字符串函数，不是写语句 */
  call: boolean;
}

/**
 * 骨架（已去掉字面量、标识符打了码）里的词，小写。
 * 数字后面紧跟字母时 MySQL 的词法会切成「数字 + 关键字」：1.5INTO、1e1FOR 里的 INTO、FOR 是真关键字
 *（凭对 sql_lex.cc 的记忆，没在真库上验；按最严的认）。所以数字开头的一串先去掉数字前缀再认。
 */
function wordsOf(bare: string): Word[] {
  const out: Word[] = [];
  for (const m of bare.matchAll(/[a-z0-9_$\u0080-\uffff]+/g)) {
    const w = /^[0-9]/.test(m[0]) ? m[0].replace(/^[0-9]+(?:e[0-9]+)?/, "") : m[0];
    if (w) out.push({ w, call: bare[(m.index ?? 0) + m[0].length] === "(" });
  }
  return out;
}

/** 首关键字只认这些；CALL 刻意不在里面——存储过程里干什么，从调用点看不出来 */
const READ_HEADS = new Set(["select", "show", "desc", "describe", "explain", "values", "table", "help"]);
const WRITE_WORDS = ["insert", "update", "delete", "replace", "merge", "create", "drop", "alter", "truncate", "grant"];
/** 同名的字符串函数：后面紧跟左括号时不算写（写语句里它们后面是表名或 INTO） */
const ALSO_FUNCTIONS = new Set(["insert", "replace"]);

/**
 * 不写表但有副作用的函数，只读事务不拦：拿走应用的命名锁、白占连接、读服务器上的文件、挪序列。
 * 反引号引着也能调（`sleep`(1)），名字和括号之间可以有空白。
 */
const SIDE_EFFECT_CALL =
  /(?<![a-z0-9_$])(get_lock|release_lock|release_all_locks|sleep|benchmark|load_file|master_pos_wait|source_pos_wait|wait_for_executed_gtid_set|wait_until_sql_thread_after_gtids|sys_exec|sys_eval|nextval|setval)\s*\(/;

/** MySQL 当成注释开头或空白的控制字符（制表、换行、回车除外）：只读查询里一个都不收，免得两边切出来的不是同一句 */
const CONTROL = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;

/**
 * 一条语句是不是只查不改；不是的回理由（给 AI 看，英文）。
 * 另外拦：INTO OUTFILE / DUMPFILE / @变量（写服务器文件或会话状态）、FOR UPDATE / FOR SHARE / LOCK IN SHARE MODE（锁生产的行）、
 * 有副作用的函数、EXPLAIN ANALYZE 带着写语句（它真的会跑）。
 */
export function readOnlyProblem(stmt: string): string | undefined {
  if (CONTROL.test(stmt)) return "control characters are not allowed in read-only queries (write the SQL with plain spaces, tabs and newlines)";
  if (hasExecutableComment(stmt))
    return "executable comments (/*! ... */) are not allowed in read-only queries: the server runs what is inside them";
  const head = firstWord(stmt);
  const bare = stripLiterals(stmt, "mask").toLowerCase();
  const words = wordsOf(bare);
  const has = (k: string) => words.some((x) => x.w === k);
  const writeWord = () => WRITE_WORDS.find((k) => words.some((x) => x.w === k && !(x.call && ALSO_FUNCTIONS.has(k))));
  if (head === "with") {
    const w = writeWord();
    if (w) return `WITH ... ${w.toUpperCase()} changes data`;
  } else if (!READ_HEADS.has(head)) {
    return `${head ? head.toUpperCase() : "this statement"} is not a read-only statement (allowed: SELECT, SHOW, DESC, EXPLAIN, VALUES, TABLE, WITH ... SELECT)`;
  }
  if ((head === "explain" || head === "desc" || head === "describe") && has("analyze")) {
    const w = writeWord();
    if (w) return `EXPLAIN ANALYZE really runs the statement, and ${w.toUpperCase()} changes data (plain EXPLAIN is fine)`;
  }
  // 切分之后不该还有分号（DELIMITER 换过分隔符才会）：一次只发一条
  if (bare.includes(";")) return "one statement per query here (a ; is left inside this one)";
  if (has("into")) return "SELECT ... INTO is not allowed in read-only queries";
  for (let i = 0; i + 1 < words.length; i++) {
    const [a, b] = [words[i]?.w, words[i + 1]?.w];
    const shareMode = a === "lock" && b === "in" && words[i + 2]?.w === "share";
    if ((a === "for" && (b === "update" || b === "share")) || shareMode)
      return "locking reads (FOR UPDATE / FOR SHARE) are not allowed in read-only queries";
  }
  const kept = stripLiterals(stmt, "keep").toLowerCase();
  const fn = SIDE_EFFECT_CALL.exec(kept)?.[1];
  if (fn) return `${fn.toUpperCase()}() is not allowed in read-only queries (it takes locks, stalls the connection, reads server files or moves a sequence)`;
  if (/(?<![a-z0-9_$])last_insert_id\s*\(\s*[^)\s]/.test(kept)) return "LAST_INSERT_ID(expr) sets session state; not allowed in read-only queries";
  if (/(?<![a-z0-9_$])next\s+value\s+for(?![a-z0-9_$])/.test(kept)) return "NEXT VALUE FOR moves a sequence; not allowed in read-only queries";
  return undefined;
}

/** 表位置（FROM/JOIN/INTO/UPDATE/TABLE 之后）上明写的 `库.` 限定名 */
export function qualifiedDatabases(stmt: string): string[] {
  const s = stripLiterals(stmt).replace(/\s*\.\s*/g, ".");
  const tokens = s.match(/[A-Za-z0-9_$-][A-Za-z0-9_$.-]*/g) ?? [];
  const out: string[] = [];
  const kw = new Set(["from", "join", "into", "update", "table"]);
  for (let i = 0; i + 1 < tokens.length; i++) {
    if (!kw.has((tokens[i] as string).toLowerCase())) continue;
    const next = tokens[i + 1] as string;
    const dot = next.indexOf(".");
    if (dot <= 0 || /^[0-9]/.test(next)) continue;
    out.push(next.slice(0, dot));
  }
  return out;
}

/** 连接钉了库时，拒绝明写别的库；系统库（看状态要用）放行 */
const SYSTEM_DBS = new Set(["information_schema", "performance_schema", "sys", "mysql"]);
export function crossDatabaseProblem(stmt: string, bound: string | undefined): string | undefined {
  if (!bound) return undefined;
  for (const db of qualifiedDatabases(stmt)) {
    const low = db.toLowerCase();
    if (low !== bound.toLowerCase() && !SYSTEM_DBS.has(low))
      return `this connection is bound to database "${bound}"; "${db}." is not allowed`;
  }
  return undefined;
}

/** 反引号引一个标识符 */
export const quoteIdent = (name: string) => `\`${name.replaceAll("`", "``")}\``;

/** 单引号引一个字符串（只用于我们自己拼的元数据查询） */
export const quoteString = (s: string) =>
  `'${s.replaceAll("\\", "\\\\").replaceAll("'", "''").replaceAll("\0", "\\0")}'`;
