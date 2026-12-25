/**
 * 「钉死一个库」的检查：审查列的每种漏判各一条，加上想得到的别名把戏；再加一批不能误伤的正常查询。
 * 没连真库：服务器怎么认这些写法是照 MySQL 语法写的。
 */
import assert from "node:assert/strict";
import test from "node:test";
import { crossDatabaseProblem } from "./sql-scope.ts";

const refused = (sql: string, bound = "app") => assert.ok(crossDatabaseProblem(sql, bound), `钉在 ${bound} 上应该拒绝：${sql}`);
const allowed = (sql: string, bound = "app") => assert.equal(crossDatabaseProblem(sql, bound), undefined, `钉在 ${bound} 上应该放行：${sql}`);

test("钉库：原有的几条——表位置上明写别的库拒绝；别名、字符串里的不算；系统库放行；没钉库的不管", () => {
  allowed("select u.id from users u where note='x.y'");
  allowed("select * from app.users");
  allowed("select * from information_schema.tables");
  refused("select * from billing.invoices");
  refused("select u.id from app.users u join other.t on 1");
  refused("select * from `other-db` . users");
  assert.equal(crossDatabaseProblem("select * from billing.invoices", undefined), undefined);
  assert.match(crossDatabaseProblem("select * from billing.invoices", "app") ?? "", /bound to database "app"; "billing\." is not allowed/);
});

test("钉库：第一轮就知道的三种漏判——逗号列表、SHOW … FROM、DESC", () => {
  refused("SELECT * FROM t, other.x");
  refused("SELECT * FROM t a, u b, other.x c WHERE a.id = b.id");
  refused("SHOW TABLES FROM other");
  refused("SHOW COLUMNS FROM t FROM other");
  refused("SHOW FULL COLUMNS FROM other.t");
  refused("SHOW INDEX FROM t IN other");
  refused("DESC other.t");
  refused("DESCRIBE other.t");
  refused("EXPLAIN other.t");
});

test("钉库：第二轮审查列的漏判——STRAIGHT_JOIN、数字开头的库名、带空格的反引号名、SHOW … IN、中文库名、{oj …}、mysql 库", () => {
  refused("SELECT * FROM t STRAIGHT_JOIN other.x ON 1");
  refused("SELECT * FROM 2024arch.t");
  refused("SELECT * FROM `other db`.t");
  refused("SHOW TABLES IN other");
  refused("SELECT * FROM 别的库.t");
  refused("SELECT * FROM {oj other.t LEFT OUTER JOIN t2 ON 1}");
  refused("SELECT * FROM mysql.user");
  refused("SELECT * FROM /* x */ other /* y */ . /* z */ secrets");
});

test("钉库：拿别名冒充库名的把戏——「甲.乙」的甲在表位置上只能是库", () => {
  for (const sql of [
    // 先把 other 声明成别名，再在一个表位置上写 other.secrets
    "SELECT 1 FROM t other, other.secrets",
    "SELECT 1 FROM t other JOIN u ON 1 = 1, other.secrets",
    "SELECT 1 FROM t other JOIN u USING (id), other.secrets",
    "SELECT 1 FROM t other USE INDEX FOR ORDER BY (i), other.secrets",
    "SELECT 1 FROM t other IGNORE KEY (i) FORCE INDEX FOR GROUP BY (j), other.secrets",
    "SELECT 1 FROM t PARTITION (p0) other, other.secrets",
    "SELECT * FROM (t other, other.secrets)",
    "SELECT * FROM t other WHERE EXISTS (TABLE other.secrets)",
    "SELECT * FROM t other UNION TABLE other.secrets",
    "SELECT * FROM t other LEFT JOIN LATERAL (SELECT * FROM other.secrets) z ON 1",
    "SELECT * FROM a other, b FOR SYSTEM_TIME ALL, other.secrets",
    "SELECT * FROM a other NATURAL JOIN other.secrets",
    "SELECT (SELECT max(id) FROM other.secrets) FROM t other",
    "WITH c AS (SELECT * FROM other.secrets) SELECT * FROM c other",
    "EXPLAIN UPDATE x other, other.secrets SET other.a = 1",
    "EXPLAIN INSERT IGNORE other.secrets VALUES (1)",
    "EXPLAIN DELETE FROM other.secrets",
    // 列别名不是表别名
    "SELECT 1 AS other FROM other.secrets",
    // 调别的库里的函数：别名也不行
    "SELECT other.steal() FROM t other",
    // 三段名的头一段是库
    "SELECT other.secrets.id FROM t other",
    // 点后面是数字开头的表名、纯数字的表名
    "SELECT * FROM other.123",
    "SELECT * FROM other.5t",
    "SELECT * FROM other . 5t",
    // 数字后面紧跟关键字：1.5FROM 在 MySQL 里是「1.5 FROM」
    "SELECT 1.5FROM other.t, (SELECT 1 FROM dual other) x",
    "SELECT .5FROM other.t, (SELECT 1 FROM dual other) x",
    // 大小写不同在分大小写的系统上是另一个库
    "SELECT * FROM APP.users",
    "SELECT * FROM SYS.x",
    // SHOW 的其余写法
    "SHOW CREATE TABLE other.t",
    "SHOW CREATE DATABASE other",
    "SHOW CREATE SCHEMA IF NOT EXISTS other",
    "SHOW INDEX FROM other.t",
    "SHOW TABLE STATUS IN other",
    "SHOW OPEN TABLES FROM other",
    "SHOW TRIGGERS IN other",
    "SHOW KEYS IN t FROM other",
    "TABLE other.t",
    "SELECT * FROM `other`.`secrets`",
    "SELECT * FROM t WHERE id IN (SELECT id FROM other.secrets)",
    "SELECT * FROM t ORDER BY (SELECT 1 FROM other.secrets LIMIT 1)",
    "SELECT 1 /*! FROM other.t */",
    "SELECT * FROM t other STRAIGHT_JOIN other.secrets ON 1",
    "SELECT * FROM x other JOIN (other.secrets)",
    "SELECT * FROM a other, {oj other.secrets LEFT OUTER JOIN t2 ON 1}",
    // 认不出位置的：「甲」说不清是谁就拒绝
    "SHOW CREATE VIEW other.v",
    "SHOW PROCEDURE CODE other.p",
    "SELECT other.col FROM t",
  ])
    refused(sql);
});

test("钉库：不误伤正常查询", () => {
  for (const sql of [
    "SELECT u.id, o.total FROM users u JOIN orders o ON o.user_id = u.id WHERE EXTRACT(YEAR FROM o.created_at) = 2024 ORDER BY o.total, u.id",
    "SELECT users.id FROM users",
    "SELECT t.* FROM t",
    "SELECT app.users.id FROM app.users",
    "SELECT d.n FROM (SELECT count(*) n FROM orders) d",
    "SELECT d.n FROM (SELECT count(*) n FROM orders) AS d",
    "WITH c AS (SELECT 1 AS a) SELECT c.a FROM c",
    "SELECT @@session.sql_mode, @@global.read_only, @my.var",
    "SELECT 1.5, 2e3, 0x1F, .5, 10 FROM t",
    "SELECT sys.format_bytes(1024)",
    "SELECT app.my_func(1)",
    "SELECT * FROM performance_schema.threads",
    "SELECT * FROM INFORMATION_SCHEMA.TABLES",
    "SHOW TABLES",
    "SHOW COLUMNS FROM users",
    "SHOW INDEX FROM users FROM app",
    "SHOW TABLES FROM app LIKE 'o%'",
    "SHOW CREATE TABLE app.users",
    "SHOW CREATE DATABASE app",
    "SHOW GRANTS FOR 'ro'@'%'",
    "SHOW BINLOG EVENTS IN 'binlog.000001' FROM 4 LIMIT 2",
    "SHOW VARIABLES LIKE 'max%'",
    "DESC users",
    "DESCRIBE app.users",
    "EXPLAIN SELECT o.id FROM orders o",
    "EXPLAIN FORMAT=JSON SELECT o.id FROM orders o",
    "SELECT jt.x FROM t, JSON_TABLE(t.doc, '$' COLUMNS (x INT PATH '$.x')) AS jt",
    "SELECT a.x FROM t a USE INDEX (i) IGNORE INDEX FOR ORDER BY (j) WHERE a.y = 1 ORDER BY a.x, a.y LIMIT 1, 2",
    "SELECT TRIM(LEADING 'x' FROM u.name), SUBSTRING(u.name FROM 2 FOR 3) FROM users u",
    "SELECT `u`.`id` FROM `users` `u`",
    "SELECT o.id FROM orders o WHERE o.id IN (SELECT i.order_id FROM items i GROUP BY i.order_id HAVING count(*) > 1)",
    "SELECT x.a FROM t x WINDOW w AS (ORDER BY x.a), w2 AS (ORDER BY x.b)",
    "SELECT * FROM t EXCEPT SELECT u.a, u.b FROM u",
    "SELECT STRAIGHT_JOIN a.x FROM a JOIN b ON a.id = b.id",
    "SELECT a.x, (SELECT max(b.y) FROM b WHERE b.id = a.id) FROM a GROUP BY a.x, a.id",
    "SELECT CAST(u.a AS CHAR), IF(u.b, u.c, 1), CONCAT(u.a, '.', u.b) FROM u",
    "SELECT l.id FROM logs l LEFT JOIN users u ON u.id = l.user_id, tags t WHERE t.id = l.tag_id",
    "SELECT * FROM (a JOIN b ON a.id = b.id) JOIN c ON c.id = a.id WHERE c.x = a.x",
    "TABLE users ORDER BY id LIMIT 3",
    "SELECT u.a, count(*) FROM u GROUP BY u.a, u.b",
    "SELECT u.a FROM u ORDER BY u.a, u.b",
    "SELECT u.a FROM u GROUP BY u.a HAVING max(u.b) > 1 AND min(u.c) < 2",
    "SELECT '别的库.t', \"other.t\" FROM t",
  ])
    allowed(sql);
  // 钉的库名本身带大写、带连字符、是中文时照原样比
  allowed("SELECT * FROM `my-db`.t", "my-db");
  allowed("SELECT * FROM 订单库.t", "订单库");
  allowed("SELECT * FROM App.t", "App");
});
