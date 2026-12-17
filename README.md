# Deskmate 服务器与数据插件（infra）

让 agent 安全地查服务器、MySQL 和 Redis。设计见 Deskmate 仓库 `docs/adr-032-服务器与数据插件.md`，产品决定见 `docs/product.md` 第 148 条。

- **默认只读**：读的工具（22 个）装好就能用，不问；只读工具永远不写。
- **可操作按连接打开**：`server_exec`（任意 ssh 命令）、`db_execute`（任意 SQL，用操作账号）、`redis_command`（任意 Redis 命令，危险的仍拦）只在打开了「可操作」的连接上能用，调用前问主人。前两个在清单 `alwaysAsk` 里，**没有「总是允许」**。
- **按项目给**：连接在插件页里加，在 Deskmate 的「项目设置 → 资源」里勾这个项目能用哪些。没勾的，这个项目的对话里看不见，按名字点也回「没有这个连接」。
- **留痕**：每次调用记在插件页的「调用记录」里（参数、回给 AI 的结果、耗时、成没成），按天存、留 30 天。密码不出现在参数、结果和记录里。
- **零依赖**：SSH 用系统的 `ssh`（读 `~/.ssh/config`、ssh-agent、`known_hosts`，连接复用）；MySQL 协议和 Redis RESP 自己写。

需要 Deskmate 插件接口 2.3（`engines.deskmate: ^2.3`）：用到 `ctx.secrets`（存密码）、`ctx.resources`（按项目勾）、清单的 `alwaysAsk`。

## 工具

| 种类 | 只读（免问） | 操作（问主人） |
| --- | --- | --- |
| 共用 | `infra_list` | |
| 服务器 | `server_info` `server_health` `server_ps` `server_ports` `server_ls` `server_read` `server_grep` `server_find` `server_journal` `docker_ps` `docker_logs` `docker_inspect` `docker_stats` `server_query`（只读命令白名单，参数是 argv） | `server_exec` |
| MySQL | `db_tables` `db_schema` `db_query` `db_status` | `db_execute` |
| Redis | `redis_info` `redis_scan` `redis_get` | `redis_command` |

护栏：服务器那头 `timeout` + `nice` + `ionice` + `head -c`，标准输入接 `/dev/null`；SQL 语句白名单 + `START TRANSACTION READ ONLY` + 限时（到点 `KILL QUERY` 自己那条）+ 限行；Redis 永远不用 `KEYS`，大键只取一段。

## 给插件用的账号（真边界）

插件的闸门挡得住 AI 写错，挡不住 AI 用自带的 shell 绕过插件。**只读真正靠账号**：

**SSH**：单独一个只读用户，不进 `docker` 组（docker 组等于 root）。要看容器就用 sudoers 只放行这几条：

```
# /etc/sudoers.d/deskmate-readonly
deskmate-ro ALL=(root) NOPASSWD: /usr/bin/docker ps *, /usr/bin/docker logs *, /usr/bin/docker inspect *, /usr/bin/docker stats --no-stream *
```

插件在 `docker` 直接用不了时自动试 `sudo -n docker`。插件不会问密码，也不会自动信任新主机：第一次连之前在终端里核对指纹，`ssh-keyscan <主机> >> ~/.ssh/known_hosts`。

**MySQL**：

```sql
CREATE USER 'deskmate_ro'@'%' IDENTIFIED BY '…';
GRANT SELECT, SHOW VIEW ON app.* TO 'deskmate_ro'@'%';
GRANT PROCESS ON *.* TO 'deskmate_ro'@'%';   -- db_status 看得到别人的连接和锁
```

**Redis**（6 及以上）：

```
ACL SETUSER deskmate-ro on >… ~* +@read -@dangerous -keys +info +slowlog|get +latency|latest +client|list +memory|usage +select +role
```

插件页的「测试连接」会查账号的权限，读账号能写、在 docker 组里、免密 sudo 都会标出来。

## 页面和后台怎么说话

页面用 `ctx.call("infra.<方法>", params)`。出错时后台回 `{ failed: 原因 }`，页面的 `call()` 再把它抛出来（写的时候宿主还会把处理函数抛的错吞成 `err.internal`；接口 2.3 起宿主会把原因带给页面，两样都认）。后台改了连接广播 `infra.changed`，有新调用广播 `infra.logged`（300ms 合一次）。

| 方法（前缀 `infra.`） | 参数 | 返回 |
| --- | --- | --- |
| `list` | — | `{ connections }`：每条带 `address`、`passwords`（存了哪几个，不回值） |
| `sshHosts` | — | `{ hosts }`：`~/.ssh/config` 里的别名 |
| `save` | `{ connection, passwords: { read?, op? } }` | `{ connection }`；密码空串或不给 = 不改，`null` = 清掉 |
| `patch` | `{ id, mode?, disabled? }` | `{ connection }` |
| `remove` | `{ id }` | 连同密码一起删 |
| `test` | `{ id }`，或 `{ draft, passwords }`（没存的；空密码用已存的） | `{ ok, ms, facts, warnings, error? }` |
| `logDays` / `log` / `logDetail` / `logClear` | `{ day, conn?, failedOnly? }` 等 | 调用记录 |

## 开发与调试

```bash
npm test                  # 单测（拼命令、注入、白名单、SQL 判定、接线）
npm run build             # 编到 dist/（产物提交进仓库，Deskmate 直接装）
npm run fixture           # 起本机靶场：MySQL 8、Redis 7、Alpine / Debian 两个容器（只用本机已有的镜像）
npm run it                # 对着靶场跑全部工具
npm run mutate            # 变异验证（加 -- --it 把靶场测试也算上）
npm run fixture:down
node scripts/call.mjs fixture/connections.json db_status '{"connection":"db"}'           # 单调一个工具，看 AI 拿到的原文
node scripts/call.mjs fixture/connections.json server_health '{"connection":"box"}' --docker   # 服务器工具经 docker exec 跑
```

在 Deskmate 仓库里：`make plugin-check P=<本仓库>` 无头开一遍插件页并量后台闲着的开销。

靶场里没有 sshd：服务器工具的脚本经 `docker exec` 跑，和 ssh 发过去的是同一条命令；真 ssh（连接复用、`ssh -W` 隧道）没在靶场里测。
