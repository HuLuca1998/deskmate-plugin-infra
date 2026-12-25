/**
 * 连接钉了一个库时，只读查询里不许明写别的库（adr-032 §5.2）。这是闸门不是边界：真边界是读账号的授权。
 *
 * 不靠「猜表名出现在哪儿」来放行——那样漏一种写法就漏一个口子。反过来：
 * - 语句里每一处 `甲.乙` 都要说得清「甲」是谁：钉的库、系统库，或者这条语句里声明过的表名 / 别名；说不清就拒绝。
 * - 认得出是表位置（FROM、JOIN、逗号列表、TABLE、DESC、SHOW … FROM）的地方，`甲.乙` 的「甲」只能是库名，别名不算。
 * - `甲.乙(` 是调用别的库里的函数，「甲」也只能是库名。
 * 认表位置只会让判定更严；认漏了的，前一条兜着。
 */
import { dashComment, hasExecutableComment, scanQuoted, skipBlock, skipLine } from "./sql.ts";

type Tok =
  | { t: "id"; v: string; quoted: boolean; start: number; end: number }
  | { t: "p"; v: string; start: number; end: number }
  | { t: "lit"; start: number; end: number };

const WORD = /[A-Za-z0-9_$\u0080-\uffff]/;
/** 数字开头、后面还跟着字母的一串：MySQL 有时切成「数字 + 关键字」、有时整串当标识符，看前后文。这几种写法是确定的数字 */
const PLAIN_NUMBER = /^(?:\d+|\d+e\d+|0x[0-9a-f]+|0b[01]+)$/i;

/** 切词：字符串、注释去掉；反引号标识符是一个词（内容原样）；@变量 整个算一个字面量 */
function lex(s: string): Tok[] | { ambiguous: string } {
  const out: Tok[] = [];
  for (let i = 0; i < s.length; ) {
    const c = s[i] as string;
    if (c === "'" || c === '"') {
      const j = scanQuoted(s, i);
      out.push({ t: "lit", start: i, end: j });
      i = j;
    } else if (c === "`") {
      const j = scanQuoted(s, i);
      out.push({ t: "id", v: s.slice(i + 1, Math.max(j - 1, i + 1)).replaceAll("``", "`"), quoted: true, start: i, end: j });
      i = j;
    } else if (c === "-" && dashComment(s, i)) i = skipLine(s, i);
    else if (c === "#") i = skipLine(s, i);
    else if (c === "/" && s.startsWith("/*", i)) i = skipBlock(s, i);
    else if (c === "@") {
      // @x、@@global.x、@`x`、@'x'：变量名里可以有点，不是「库.表」
      let j = i + 1;
      if (s[j] === "@") j++;
      const q = s[j];
      if (q === "'" || q === '"' || q === "`") j = scanQuoted(s, j);
      else while (j < s.length && (WORD.test(s[j] as string) || s[j] === ".")) j++;
      out.push({ t: "lit", start: i, end: j });
      i = j;
    } else if (WORD.test(c)) {
      let j = i + 1;
      while (j < s.length && WORD.test(s[j] as string)) j++;
      const run = s.slice(i, j);
      const dot = out.at(-1);
      const before = out.at(-2);
      // `甲.123`：点紧跟在标识符后面，后面那串不管是不是数字都是标识符
      const afterIdentDot = dot?.t === "p" && dot.v === "." && dot.end === i && before?.t === "id" && before.end === dot.start;
      if (afterIdentDot || !/^\d/.test(run)) out.push({ t: "id", v: run, quoted: false, start: i, end: j });
      else if (PLAIN_NUMBER.test(run)) out.push({ t: "lit", start: i, end: j });
      else return { ambiguous: run };
      i = j;
    } else if (/\s/.test(c)) i++;
    else {
      out.push({ t: "p", v: c, start: i, end: i + 1 });
      i++;
    }
  }
  return out;
}

interface Frame {
  /** 这一层括号里出现过 SELECT（或是语句最外层）：FROM 才是子句；EXTRACT(x FROM y) 里的不算 */
  query: boolean;
  /** 在 FROM 子句里：这一层的逗号后面是下一张表 */
  from: boolean;
  /** 下一个词是表名 */
  expect: boolean;
  /** 刚读完一张表：后面可以跟别名、PARTITION、索引提示 */
  after: boolean;
  /** 在索引提示里（USE INDEX FOR ORDER BY (…)）：到左括号为止的词都不是关键字 */
  hint: boolean;
}

const frame = (query: boolean, from = false): Frame => ({ query, from, expect: from, after: false, hint: false });

/** 这些词结束 FROM 子句。只收各版本都是保留字的：不是保留字的词能当别名，拿来结束子句就能把后面的逗号列表藏起来 */
const ENDS_FROM = new Set(["where", "group", "having", "order", "limit", "union", "procedure", "set", "values"]);

/** USE / IGNORE / FORCE 之后、左括号之前能出现的词（USE INDEX FOR ORDER BY (…)） */
const HINT_WORDS = new Set(["index", "key", "for", "join", "order", "group", "by"]);

/** information_schema 各平台都不分大小写；另两个在分大小写的系统上只有小写的才是它 */
const systemDb = (db: string) => db.toLowerCase() === "information_schema" || db === "performance_schema" || db === "sys";

/** 连接钉了库时，拒绝明写别的库；系统库（看状态要用）放行。回给 AI 的理由是英文 */
export function crossDatabaseProblem(stmt: string, bound: string | undefined): string | undefined {
  if (!bound) return undefined;
  // 可执行注释里的东西这里看不见：钉库的检查不能单独绕过只读判定来用
  if (hasExecutableComment(stmt)) return "executable comments (/*! ... */) are not allowed on a connection bound to one database";
  const toks = lex(stmt);
  if (!Array.isArray(toks))
    return `"${toks.ambiguous}" starts with a digit: on a connection bound to one database, put a space after numbers and quote such names with backticks`;
  const allowed = (db: string) => db === bound || systemDb(db);
  const refuse = (db: string) => `this connection is bound to database "${bound}"; "${db}." is not allowed (system schemas information_schema, performance_schema and sys are fine)`;
  const kw = (t: Tok | undefined) => (t?.t === "id" && !t.quoted ? t.v.toLowerCase() : undefined);
  const isP = (t: Tok | undefined, v: string) => t?.t === "p" && t.v === v;

  /** 从 i 起读 `甲.乙.丙`；star：最后一段可以是 * */
  const chain = (i: number, star: boolean): { parts: string[]; next: number } => {
    const parts = [(toks[i] as Extract<Tok, { t: "id" }>).v];
    let j = i + 1;
    for (;;) {
      const n = toks[j + 1];
      if (!isP(toks[j], ".")) break;
      if (n?.t === "id") parts.push(n.v);
      else if (star && isP(n, "*")) parts.push("*");
      else break;
      j += 2;
    }
    return { parts, next: j };
  };

  const head = kw(toks[0]);
  if (head === "show") {
    const why = showProblem(toks, kw, isP, chain, allowed);
    if (why !== undefined) return refuse(why);
  }

  const declared = new Set<string>();
  const declare = (name: string) => declared.add(name.toLowerCase());
  /** 不在表位置上的 `甲.乙`：最后对着声明过的名字查 */
  const pending: string[] = [];
  const stack: Frame[] = [frame(true)];

  for (let i = 0; i < toks.length; ) {
    const t = toks[i] as Tok;
    const f = stack.at(-1) as Frame;
    if (t.t === "lit") {
      i++;
      continue;
    }
    if (t.t === "p") {
      if (t.v === "(") {
        if (f.hint) {
          f.hint = false;
          stack.push(frame(false));
        } else if (f.expect) {
          // 表位置上的括号：派生表（里面的 SELECT 自己会重置）或括起来的表列表
          f.expect = false;
          f.after = true;
          stack.push(frame(true, true));
        } else stack.push(frame(false));
      } else if (t.v === ")") {
        if (stack.length > 1) stack.pop();
      } else if (t.v === "," && f.from) {
        f.expect = true;
        f.after = false;
        f.hint = false;
      } else if (t.v === "{" && f.expect && kw(toks[i + 1]) === "oj") i++; // ODBC 的 { OJ 表 … }
      i++;
      continue;
    }
    const k = kw(t);
    if (f.hint) {
      // 索引提示在括号前只有这几个词；出现别的就不是提示，照常往下判
      if (k !== undefined && HINT_WORDS.has(k)) {
        i++;
        continue;
      }
      f.hint = false;
    }
    if (k !== undefined) {
      let handled = true;
      if (k === "select") Object.assign(f, { query: true, from: false, expect: false, after: false });
      else if (k === "from") {
        if (f.query) Object.assign(f, { from: true, expect: true, after: false });
      } else if (k === "join" || (k === "straight_join" && f.from)) Object.assign(f, { from: true, expect: true, after: false });
      else if (k === "table") Object.assign(f, { expect: true, after: false });
      else if (k === "update" || k === "delete") Object.assign(f, { query: true, from: true, expect: true, after: false });
      else if (k === "into") Object.assign(f, { from: false, expect: true, after: false });
      else if ((k === "insert" || k === "replace") && !isP(toks[i + 1], "(")) Object.assign(f, { query: true, from: false, expect: true, after: false });
      else if (ENDS_FROM.has(k)) Object.assign(f, { from: false, expect: false, after: false });
      else if (k === "on" || k === "using") Object.assign(f, { expect: false, after: false });
      else if ((k === "desc" || k === "describe" || k === "explain") && i === 0) f.expect = true;
      else if (k === "lateral" && f.expect) {
        // 后面跟的还是一张（派生）表
      } else if (k === "as" && f.after) {
        const alias = toks[i + 1];
        if (alias?.t === "id") {
          declare(alias.v);
          i++;
        }
      } else if (k === "partition" && f.after) {
        // 后面的括号是分区名
      } else if ((k === "use" || k === "ignore" || k === "force") && f.after) f.hint = true;
      else if (k === "for" && kw(toks[i + 1]) === "system_time") i++; // MariaDB 的 FOR SYSTEM_TIME：还在这张表上
      else handled = false;
      if (handled) {
        i++;
        continue;
      }
    }
    if (f.expect) {
      const c = chain(i, false);
      const db = c.parts.length > 1 ? (c.parts[0] as string) : undefined;
      if (db !== undefined && !allowed(db)) return refuse(db);
      declare(c.parts.at(-1) as string);
      f.expect = false;
      f.after = true;
      i = c.next;
      continue;
    }
    const c = chain(i, true);
    if (c.parts.length === 1) {
      // 表后面单独的一个词是别名
      if (f.after) declare(t.v);
      i++;
      continue;
    }
    f.after = false;
    const first = c.parts[0] as string;
    if (!allowed(first)) {
      // 三段是 库.表.列；两段后面跟括号是调别的库里的函数：这两种「甲」只能是库
      if (c.parts.length > 2 || isP(toks[c.next], "(")) return refuse(first);
      pending.push(first);
    }
    i = c.next;
  }
  const stray = pending.find((name) => !declared.has(name.toLowerCase()));
  return stray === undefined ? undefined : refuse(stray);
}

/**
 * SHOW 里 FROM / IN 后面单独一个词可能就是库名（SHOW TABLES FROM 库、SHOW COLUMNS FROM 表 FROM 库），
 * 通用的那套会把它当表名。回不让用的库名。
 */
function showProblem(
  toks: Tok[],
  kw: (t: Tok | undefined) => string | undefined,
  isP: (t: Tok | undefined, v: string) => boolean,
  chain: (i: number, star: boolean) => { parts: string[]; next: number },
  allowed: (db: string) => boolean,
): string | undefined {
  let depth = 0;
  let tableFirst = false;
  let seen = 0;
  for (let i = 1; i < toks.length; i++) {
    const t = toks[i] as Tok;
    if (isP(t, "(")) depth++;
    else if (isP(t, ")")) depth--;
    if (depth > 0) continue;
    const k = kw(t);
    if (k === "where" || k === "like") break;
    if (k === "columns" || k === "fields" || k === "index" || k === "indexes" || k === "keys") tableFirst = true;
    const next = toks[i + 1];
    if ((k === "database" || k === "schema") && kw(toks[i - 1]) === "create") {
      // SHOW CREATE DATABASE [IF NOT EXISTS] 库
      let j = i + 1;
      while (["if", "not", "exists"].includes(kw(toks[j]) ?? "")) j++;
      const name = toks[j];
      if (name?.t === "id" && !allowed(name.v)) return name.v;
    }
    if ((k === "from" || k === "in") && next?.t === "id") {
      const c = chain(i + 1, false);
      const first = c.parts[0] as string;
      // 列、索引的第一个 FROM 后面是表（可以带库）；其余的 FROM / IN 后面就是库
      const isTable = tableFirst && seen === 0;
      if ((!isTable || c.parts.length > 1) && !allowed(first)) return first;
      seen++;
      i = c.next - 1;
    }
  }
  return undefined;
}
