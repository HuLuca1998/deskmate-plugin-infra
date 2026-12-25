/**
 * 只读 SQL 闸门的回归：审查里列出的每一种绕法各一条，外加修的时候不能误伤的正常写法。
 * 服务器那一侧会怎么切词是照 MySQL 的词法写的（没连真库），拿不准的一律按「会被执行」处理。
 */
import assert from "node:assert/strict";
import test from "node:test";
import { firstWord, readOnlyProblem, splitSql, stripLiterals } from "./sql.ts";

const refused = (sql: string, why?: RegExp) => {
  const r = readOnlyProblem(sql);
  assert.ok(r, `应该拒绝：${JSON.stringify(sql)}`);
  if (why) assert.match(r, why, sql);
};
const allowed = (sql: string) => assert.equal(readOnlyProblem(sql), undefined, `应该放行：${JSON.stringify(sql)}`);

test("可执行注释：审查列的十种写法都拒绝（服务器会执行 /*! */ 里面的内容）", () => {
  for (const sql of [
    "SELECT 1 /*! INTO OUTFILE '/tmp/dm_x' */",
    "SELECT * FROM t /*!50000 FOR UPDATE */",
    "/*! DROP */ TABLE orders",
    "/*! TRUNCATE */ TABLE orders",
    "/*! OPTIMIZE */ TABLE orders",
    "/*! LOCK */ TABLE orders /*! WRITE */",
    "/*! INSERT INTO audit */ SELECT * FROM t",
    "/*! DELETE FROM t WHERE id IN */ (SELECT 1)",
    "/*! CALL danger */ ((SELECT 1))",
    "/*! KILL */ (SELECT 5)",
    "/*! SET autocommit=0, autocommit=1, @x= */ (SELECT 1)",
    "SELECT * FROM /*! other. */ t",
    "SELECT 1 /*M! INTO OUTFILE '/tmp/x' */",
    "SELECT 1 /*m!100100 INTO OUTFILE '/tmp/x' */",
  ])
    refused(sql, /executable comments/);
});

test("-- 后面跟控制字符：MySQL 当注释，这里也得当注释；带控制字符的只读语句一律不收", () => {
  // 审查的两条原样：-- 后面的引号被当成字符串开头，把下一行的 INTO OUTFILE / FOR UPDATE 藏了进去
  refused("SELECT 1 --\x0c'\nINTO OUTFILE '/tmp/dm_x'");
  refused("SELECT 1 --\x01'\nFOR UPDATE -- '");
  for (const c of ["\x00", "\x01", "\x08", "\x0b", "\x0c", "\x0e", "\x1f", "\x7f"]) refused(`SELECT 1 --${c}'\nINTO OUTFILE '/tmp/x'`, /control characters/);
  // 判定本身也得和 MySQL 一致（操作那边切语句用的是同一个函数）：注释掉的那段不进骨架
  for (const c of ["\x01", "\x0b", "\x0c", "\x1f", "\x7f"]) {
    assert.equal(stripLiterals(`SELECT 1 --${c}' x\nFROM t`).replace(/\s+/g, " ").trim(), "SELECT 1 FROM t", JSON.stringify(c));
    assert.deepEqual(splitSql(`SELECT 1 --${c}; DROP TABLE t\n`), ["SELECT 1"], JSON.stringify(c));
  }
  // a--b 还是两个减号
  assert.equal(stripLiterals("SELECT 5--3"), "SELECT 5--3");
  allowed("SELECT 1 -- 普通注释\nFROM t");
  allowed("SELECT\t1\r\nFROM t");
});

test("有副作用的函数、EXPLAIN ANALYZE 带写语句：只读事务不拦，这里拦", () => {
  refused("SELECT GET_LOCK('app_mutex', 25)", /GET_LOCK/);
  refused("SELECT SLEEP(29)", /SLEEP/);
  refused("select load_file('/etc/passwd')", /LOAD_FILE/);
  refused("EXPLAIN ANALYZE DELETE t1 FROM t1 JOIN t2 ON 1", /EXPLAIN ANALYZE/);
  refused("DESCRIBE ANALYZE UPDATE t JOIN u ON 1 SET t.a = 1", /EXPLAIN ANALYZE/);
  refused("SELECT RELEASE_ALL_LOCKS()");
  refused("SELECT BENCHMARK(100000000, MD5('x'))");
  refused("SELECT sys_exec('id')");
  refused("SELECT NEXTVAL(seq)");
  refused("SELECT NEXT VALUE FOR seq");
  refused("SELECT LAST_INSERT_ID(5)");
  // 反引号引着的名字照样能调；名字和括号之间可以有空白、注释
  refused("SELECT `sleep`(5)");
  refused("SELECT sleep (5)");
  refused("SELECT sleep/**/(5)");
  refused("SELECT `get_lock` ('m', 1)");
  // 不误伤：字符串里的、名字只是带着这几个字的、不带参数的 LAST_INSERT_ID、普通 EXPLAIN
  allowed("SELECT 'sleep(5)' AS s");
  allowed("SELECT is_free_lock('m'), my_sleep(1), sleep_ms FROM t");
  allowed("SELECT LAST_INSERT_ID()");
  allowed("EXPLAIN UPDATE t SET a = 1");
  allowed("EXPLAIN ANALYZE SELECT * FROM t WHERE note = 'delete me'");
  allowed("EXPLAIN ANALYZE SELECT REPLACE(a, 'x', 'y') FROM t");
});

test("关键字贴着别的东西写：反引号标识符、数字后面紧跟的 INTO / FOR UPDATE 也认得出", () => {
  // `id`INTO：MySQL 切成「标识符 + INTO」；以前把反引号去掉后粘成 idINTO，认不出
  refused("SELECT `id`INTO OUTFILE '/tmp/x' FROM t", /INTO/);
  refused("SELECT * FROM `t`FOR UPDATE", /locking/);
  refused("SELECT * FROM `t`LOCK IN SHARE MODE", /locking/);
  // 1.5INTO、1e1INTO：数字后面紧跟字母，MySQL 切成「数字 + 关键字」
  refused("SELECT 1.5INTO OUTFILE '/tmp/x'", /INTO/);
  refused("SELECT 1e1INTO OUTFILE '/tmp/x'", /INTO/);
  refused("SELECT 1e+1INTO OUTFILE '/tmp/x'", /INTO/);
  refused("SELECT * FROM t WHERE id=1.5FOR UPDATE", /locking/);
  refused("SELECT * FROM t WHERE id = 1 FOR/**/SHARE", /locking/);
  refused("SELECT 'a'INTO OUTFILE '/tmp/x'", /INTO/);
  // 切完还带着分号的（DELIMITER 换了分隔符）：服务器不开多语句，这里也不放
  for (const s of splitSql("DELIMITER //\nSELECT 1; DROP TABLE t//")) refused(s);
});

test("不误伤：紧贴关键字的合法写法、同名字符串函数、叫 into 的列", () => {
  for (const sql of ["SELECT*FROM t", "SELECT@@version", "SHOW/**/TABLES", "select'x'", "SELECT-1", "SELECT`a` FROM t", "(SELECT 1)", "TABLE t", "VALUES ROW(1, 2)", "HELP 'select'"]) allowed(sql);
  assert.equal(firstWord("SELECT*FROM t"), "select");
  assert.equal(firstWord("/* a */ (  SELECT@@x"), "select");
  allowed("WITH x AS (SELECT 1) SELECT REPLACE('a','a','b') FROM x");
  allowed("WITH x AS (SELECT 1) SELECT INSERT('abc', 1, 1, 'x') FROM x");
  refused("WITH x AS (SELECT 1) REPLACE INTO t SELECT * FROM x");
  refused("WITH x AS (SELECT 1) UPDATE t SET a = 1");
  refused("WITH x AS (SELECT 1) DELETE FROM t");
  allowed("SELECT `into`, `update`, `for` FROM t");
  allowed("SELECT update_time, into_stock, for_share FROM t");
});

test("切语句：只读那边不留优化器提示，操作那边原样留着；可执行注释两边都留在原文里", () => {
  assert.deepEqual(splitSql("SELECT /*+ MAX_EXECUTION_TIME(1000) */ 1"), ["SELECT   1"]);
  assert.deepEqual(splitSql("SELECT /*+ MAX_EXECUTION_TIME(1000) */ 1", true), ["SELECT /*+ MAX_EXECUTION_TIME(1000) */ 1"]);
  assert.deepEqual(splitSql("UPDATE /*+ NO_MERGE(t) */ t SET a=1; /* x */ SELECT 2", true), ["UPDATE /*+ NO_MERGE(t) */ t SET a=1", "SELECT 2"]);
  assert.deepEqual(splitSql("/*M!100100 SET x=1 */; select 1", true), ["/*M!100100 SET x=1 */", "select 1"]);
  // 只读那边：切出来还带着可执行注释，判定时拒绝
  for (const s of splitSql("SELECT 1 /*M! INTO OUTFILE '/tmp/x' */")) refused(s);
});
