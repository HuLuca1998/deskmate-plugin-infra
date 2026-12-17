SET NAMES utf8mb4;
-- 只读账号：caching_sha2（8.0 默认），只有 SELECT / SHOW VIEW / PROCESS
CREATE USER 'ro'@'%' IDENTIFIED BY 'ropw';
GRANT SELECT, SHOW VIEW ON app.* TO 'ro'@'%';
GRANT PROCESS ON *.* TO 'ro'@'%';
-- 老式认证的只读账号
CREATE USER 'legacy'@'%' IDENTIFIED WITH mysql_native_password BY 'legacypw';
GRANT SELECT ON app.* TO 'legacy'@'%';
-- 能写的账号（配成「读账号」时应该被警告；只读事务仍然挡住写）
CREATE USER 'rw'@'%' IDENTIFIED BY 'rwpw';
GRANT ALL PRIVILEGES ON app.* TO 'rw'@'%';

USE app;
SET SESSION cte_max_recursion_depth = 10000;
CREATE TABLE orders (
  id INT PRIMARY KEY AUTO_INCREMENT,
  user_id INT NOT NULL,
  status VARCHAR(16) NOT NULL,
  amount DECIMAL(10,2) NOT NULL,
  note TEXT,
  payload BLOB,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_user (user_id)
) COMMENT='订单';
CREATE TABLE audit_log (id INT PRIMARY KEY AUTO_INCREMENT, msg VARCHAR(200));
-- 5000 行
INSERT INTO orders (user_id, status, amount, note, payload)
WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 5000)
SELECT n % 97, ELT(1 + n % 3, 'paid', 'pending', 'refunded'), n * 1.5,
       IF(n = 1, REPEAT('长', 5000), CONCAT('第 ', n, ' 单')), UNHEX('DEADBEEF00FF')
FROM seq;
-- 会写表的存储函数：闸门看到的是 SELECT，要靠只读事务挡住
DELIMITER $$
CREATE FUNCTION sneaky_write() RETURNS INT NOT DETERMINISTIC MODIFIES SQL DATA
BEGIN
  INSERT INTO audit_log (msg) VALUES ('written through a function');
  RETURN 1;
END$$
DELIMITER ;
CREATE DATABASE other;
CREATE TABLE other.secrets (id INT);
