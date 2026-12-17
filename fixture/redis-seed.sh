#!/bin/sh
# Redis 靶场数据：每种类型一个，外加一个 1 万字段的大 hash、一个 100KB 的字符串
set -e
R="redis-cli -a rootpw --no-auth-warning"
$R FLUSHALL >/dev/null
$R SET user:1:name "张三" >/dev/null
$R SET session:abc "token" EX 3600 >/dev/null
$R SET big:string "$(head -c 102400 /dev/zero | tr '\0' 'x')" >/dev/null
$R RPUSH queue:jobs a b c d e >/dev/null
$R SADD tags:hot redis mysql ssh >/dev/null
$R ZADD board 10 alice 20 bob 30 carol >/dev/null
$R XADD events '*' type login user 1 >/dev/null
$R XADD events '*' type logout user 1 >/dev/null
i=0; args=""
while [ $i -lt 10000 ]; do args="$args f$i v$i"; i=$((i+1)); if [ $((i % 1000)) -eq 0 ]; then $R HSET big:hash $args >/dev/null; args=""; fi; done
i=0; while [ $i -lt 300 ]; do $R SET "cache:item:$i" "$i" >/dev/null; i=$((i+1)); done
echo seeded
