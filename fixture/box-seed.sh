#!/bin/sh
# 服务器工具的靶场文件：日志、压缩日志、二进制、大文件
set -e
mkdir -p /srv/app/logs /srv/app/conf
i=1; while [ $i -le 500 ]; do echo "2025-01-01T00:00:$i INFO request id=$i path=/api/orders"; i=$((i+1)); done > /srv/app/logs/app.log
echo "2025-01-01T00:09:00 ERROR db timeout id=999" >> /srv/app/logs/app.log
gzip -c /srv/app/logs/app.log > /srv/app/logs/app.log.1.gz
printf 'BIN\000\001\002' > /srv/app/logs/core.bin
head -c 3000000 /dev/zero > /srv/app/logs/huge.dat
printf 'server { listen 80; }\n' > /srv/app/conf/nginx.conf
echo seeded
