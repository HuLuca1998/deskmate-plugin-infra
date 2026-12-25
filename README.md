# Deskmate 服务器与数据插件（infra）

让 agent 安全地查服务器、MySQL 和 Redis。设计见 Deskmate 仓库 `docs/adr-032-服务器与数据插件.md`，产品决定见 `docs/product.md` 第 148 条。

- **默认只读**：读的工具（22 个）装好就能用，不问；只读工具永远不写。
- **可操作按连接打开**：`server_exec`（任意 ssh 命令）、`db_execute`（任意 SQL，用操作账号）、`redis_command`（任意 Redis 命令，危险的仍拦）只在打开了「可操作」的连接上能用，调用前问主人。前两个在清单 `alwaysAsk` 里，**没有「总是允许」**。
- **agent 能替主人管连接**（Deskmate product.md 第 151 条）：`infra_add` / `infra_update` / `infra_remove` / `infra_test` 都不免问。`infra_update`、`infra_remove` 在 `alwaysAsk` 里（每次都问，没有「总是允许」）；`infra_add`、`infra_test` 主人可以点「总是允许」。agent 加的连接一律只读，「可操作」只能由主人在插件页里打开；密码只进钥匙串，结果和调用记录里都不出现。agent 把连接改指别处（主机、端口、隧道、账号、加密）时，存着的密码清掉等主人重填。
- **按项目给**：连接在插件页里加，在 Deskmate 的「项目设置 → 资源」里勾这个项目能用哪些。没勾的，这个项目的对话里看不见，按名字点也回「没有这个连接」。
- **插件页**：连接按种类分组；添加、编辑在居中弹窗里（新建时顶上切类型，Esc、点遮罩关，填过的先问一句），删除和清空记录用写字的确认框。客户端里右下角压着外壳的悬浮栏，列表底下按宿主给的 `--deskmate-corner-inset` 让开。
- **留痕**：每次调用记在插件页的「调用记录」里（参数、回给 AI 的结果、耗时、成没成），按天存、留 30 天，文件只有主人读得到（0600）。能改东西的工具动手前先记一行：命令发出去了、这头却没等到结果的，显示成「还没有回音」。
  连接自己的密码不出现在参数、结果和记录里；**AI 从服务器上读到的内容原样记录**（`cat .env`、查询结果里有什么就是什么）。几处顺手打了码，是体面不是边界：`docker inspect`（含 `server_query` 跑的）只给环境变量的名字，`docker compose config` 和命令行里名字像密码的值、URL 里的密码打码，`redis_command` 的 `CONFIG GET requirepass`、`ACL LIST` 的密码和哈希隐藏。
- **加密**：MySQL / Redis 连接的 `tls` 有四档——`off` 不加密（缺省）；`prefer` 服务器支持就加密（只有 MySQL，页面新建时的默认）；`require` 必须加密但**不验证证书**（自签证书照连，对面是不是那台服务器并不确定，所以这种连接上不发明文密码）；`verify` 必须加密并**验证证书**：要是本机（Node）信任的 CA 签的、证书上的名字对得上连接里填的主机（填 IP 就要证书里有这个 IP），验不过就停在握手、什么都不发。经 SSH 隧道时对的是隧道那头看到的主机名。
- **零依赖**：SSH 用系统的 `ssh`（读 `~/.ssh/config`、ssh-agent、`known_hosts`，连接复用）；MySQL 协议和 Redis RESP 自己写。

需要 Deskmate 插件接口 3.0（`engines.deskmate: ^3.0`）：插件没有常驻进程，是一组命令（`dist/main.js` 导出 `commands`），有调用时宿主才起进程，跑完留 30 秒就退。用到 `ctx.secrets`（存密码）、`ctx.resources`（按项目勾）、清单的 `tools`、`alwaysAsk`、`on`。

## 工具

| 种类 | 只读（免问） | 操作（问主人） |
| --- | --- | --- |
| 共用 | `infra_list` | |
| 管连接（每次问主人） | `infra_test`（连一次，查账号权限） | `infra_add` `infra_update` `infra_remove` |
| 服务器 | `server_info` `server_health` `server_ps` `server_ports` `server_ls` `server_read` `server_grep` `server_find` `server_journal` `docker_ps` `docker_logs` `docker_inspect` `docker_stats` `server_query`（只读命令白名单，参数是 argv） | `server_exec` |
| MySQL | `db_tables` `db_schema` `db_query` `db_status` | `db_execute` |
| Redis | `redis_info` `redis_scan` `redis_get` | `redis_command` |

护栏：服务器那头 `timeout` + `nice` + `ionice` + `head -c`，标准输入接 `/dev/null`（`server_exec` 不加 `nice` / `ionice`：它拉起来的进程会一直带着）；SQL 语句白名单 + `START TRANSACTION READ ONLY` + 限时（到点 `KILL QUERY` 自己那条）+ 限行，单行超过 8MB 断开；Redis 永远不用 `KEYS`，大键只取一段，单个回复超过 8MB 断开。连接和握手都有时限（直连 10 秒、经隧道 20 秒）。

几条要知道的：

- **`db_query`** 只收 `SELECT` / `SHOW` / `DESC` / `EXPLAIN` / `TABLE` / `VALUES` / `HELP` / `WITH … SELECT`，一次最多 10 条；`/*! … */` 可执行注释、`INTO`、`FOR UPDATE`、`SLEEP` / `GET_LOCK` / `LOAD_FILE` 这类有副作用的函数、控制字符一律拒绝；优化器提示 `/*+ … */` 不发给服务器。开只读事务前先看会话的 `sql_mode`：带 `NO_BACKSLASH_ESCAPES` / `ANSI_QUOTES`（引号和反斜杠换了意思）就在本会话关掉并读回确认，关不掉就不跑。
- **钉了库的连接**：SQL 里每一处 `甲.乙` 都要说得清「甲」是钉的库、系统库（`information_schema` / `performance_schema` / `sys`），或这条语句里声明过的表名 / 别名；说不清就拒绝。库名照原样比大小写；数字开头的名字要用反引号引。
- **`db_execute` 不是一个事务**：每条语句各自提交，要全有或全无就自己写 `START TRANSACTION` / `COMMIT`。超时的报错里带着已经执行（已经生效）的那几条，和「正在跑的那条杀没杀成」。
- **`server_query`** 的程序是白名单；`curl` / `openssl` / `systemctl` / `date` / `ip` / `top` / `ping` 的参数也是白名单，其余几个程序按黑名单拦能写、能执行、不会结束的参数（清单在 `src/query-rules.ts`）。`cat` / `head` / `grep` 这类只读普通文件，设备、管道、`/proc/kmsg` 不读。`docker` 不走 sudo（见下）。
- **`redis_scan`** 没扫完会回一个 `cursor`，带着它再调一次接着扫；没扫完之前不能下「没有这个键」的结论。

## 给插件用的账号（真边界）

插件的闸门挡得住 AI 写错，挡不住 AI 用自带的 shell 绕过插件。**只读真正靠账号**：

**SSH**：单独一个只读用户，不进 `docker` 组（docker 组等于 root）。要看容器就用 sudoers 只放行这几条：

```
# /etc/sudoers.d/deskmate-readonly
deskmate-ro ALL=(root) NOPASSWD: /usr/bin/docker ps *, /usr/bin/docker logs *, /usr/bin/docker inspect *, /usr/bin/docker stats --no-stream *
```

`docker_*` 这几个工具在 `docker` 直接用不了时自动试 `sudo -n docker`；`server_query ["docker", …]` 不走 sudo，照上面这样配的账号用它调 docker 会报权限不够，用 `docker_ps` / `docker_logs` / `docker_inspect` / `docker_stats`。

插件不会问密码，也不会自动信任新主机：第一次连之前在终端里核对指纹。主机填的是 IP / 域名：`ssh-keyscan <主机> >> ~/.ssh/known_hosts`；填的是 `~/.ssh/config` 里的别名：`ssh <别名>` 连一次、核对后输 yes（`ssh-keyscan` 不读 ssh 配置）。

另外几条前提：

- 跳板机写在 `~/.ssh/config` 的 `ProxyJump` 里，连接的主机填那个别名；页面里没有跳板的字段。
- 主机只收字母、数字和 `. _ - : @ [ ]`；账号不带 `@主机`。
- 插件起的 ssh 不带你配置里给这台机器配的转发和本地命令（`LocalForward` / `RemoteForward` / `ForwardAgent` / `ForwardX11` / `LocalCommand` 都关掉）：AI 在那台机器上跑的命令不能拿你的 agent 再跳别处。
- 远端的登录 shell 要是 sh / bash 这一类（csh、fish 跑不了插件的脚本，测试连接会说「跑不了检查脚本」）。
- `server_exec` 里留在后台的进程要把输出改道（`nohup cmd >/dev/null 2>&1 &`），不然这次调用会一直等到超时。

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

插件页的「测试连接」会查账号的权限，标出来的有：服务器读账号是 root、在 docker / lxd / disk / sudo 组里、免密 sudo；MySQL 读账号有读之外的权限（按白名单判，经角色给的会展开来看，展不开照实说）；Redis 读用户能写或说不准——除了看 ACL 规则，还在一个不存在的键上逐条试几条什么也不改的写命令（`SET … XX`、`DEL`、`PEXPIRE` 等，不留键）。服务器上会试一次 `sudo -n`（不在 sudoers 里的账号会在那台机器的安全日志里留一条）。

## 命令

每条命令都可能跑在一个新进程里：连接清单每次从 `ctx.data` 读，密码在 `ctx.secrets`，调用记录是 `dataDir/log/` 下按天的文件，进程里不留跨调用的东西。SSH 的连接复用交给 OpenSSH 自己的 ControlMaster（`ControlPersist=60`），MySQL、Redis 每次现开现关。

- **工具**：29 个工具写在清单的 `tools` 里，被调时跑同名命令，回 MCP 结果（出错是 `isError`，不抛）。这一段由 `npm run build` 从 `src/tools.ts` 生成，不手改；宿主给工具默认等 60 秒，要更久的（`server_exec`、`db_execute` 75 秒，`infra_test` 90 秒）在 `TOOL_TIMEOUTS` 里，构建时写进清单 `commands`。
- **`context`**：对话开场带入，本项目有启用的连接才带。
- **资源清单**：改了连接的命令（`save` / `patch` / `remove`）当场 `ctx.resources.provide` 报一整张，宿主存着；打开插件页（`list`）时也顺手再报一次；`resources` 命令手动重报。
- **`prune`**：清单触发器 `{ "command": "prune", "every": "6h" }`，记录只留 30 天；每次读写记录时也顺手清。

### 管连接的工具

和插件页的 `save` / `patch` / `remove` / `test` 走同一套存储和校验（`src/store.ts`、`src/probe.ts`），改完一样报资源清单、推 `infra.changed`。

- **`infra_add`**：`kind`（`server` / `mysql` / `redis`）、`name`、`host` 必填，MySQL 还要 `user`。服务器认 `port`、`user`、`identity_file`、`op_user`、`op_identity_file`，`host` 可以是 `~/.ssh/config` 里的 Host 别名（跳板写在那里的 `ProxyJump`；别名不在免问的 `infra_list` 里给，加服务器没加成时才附在报错里）；MySQL 认 `port`、`user`、`password`、`database`、`op_user`、`op_password`、`via`、`tls`；Redis 认 `port`、`db`、`user`、`password`、`op_user`、`op_password`、`via`、`tls`。`via` 填本项目里一台服务器的名字。新加的不属于任何项目，结果里会告诉 agent 要主人在项目设置的「资源」里勾上才能用。
- **`infra_update`**：`connection` 是现在的名字，只给要改的字段；`name` 改名，空串清掉可选字段（`password` / `op_password` 给空串是删掉已存的密码），`disabled` 停用或启用。种类不能改。主机、端口、隧道、加密、账号真变了（把原值照抄一遍不算）而没同时给新密码的，存着的那份清掉。
- **`infra_remove`**：连同密码一起删；还有数据库、Redis 经过这台服务器时拒绝（不在本项目的只说条数，不报名字）。
- **`infra_test`**：同插件页的「测试连接」，回事实和警告。
- **边界**：`mode`、`operate` 这类参数一律拒绝，说明只有主人能开；不认的字段、不属于这种连接的字段也拒绝并列出能填的。改、删、测只认本项目勾了的连接，没勾的说「没有」。经过的服务器被主人停用后，经过它的数据库 / Redis 也连不上。调用记录里参数名像密码的（`password`、`op_password`……）值存成 `***`，工具不认的参数只记名字不记值。

### 页面调的

页面用 `ctx.call("infra.<方法>", params)`。命令出错直接抛，宿主把那句话原样带给页面（`PluginApiError`，`message` 就是原因）。命令改了连接推 `infra.changed`，记了新调用推 `infra.logged`（`ctx.emit`，页面开着才收得到）。

| 命令（前缀 `infra.`） | 参数 | 返回 |
| --- | --- | --- |
| `list` | — | `{ connections }`：每条带 `address`、`passwords`（存了哪几个，不回值） |
| `sshHosts` | — | `{ hosts }`：`~/.ssh/config` 里的别名 |
| `save` | `{ connection, passwords: { read?, op? } }` | `{ connection }`；密码空串或不给 = 不改，`null` = 清掉 |
| `patch` | `{ id, mode?, disabled? }` | `{ connection }` |
| `remove` | `{ id }` | 连同密码一起删 |
| `test` | `{ id }`，或 `{ draft, passwords }`（没存的；空密码用已存的） | `{ ok, ms, facts, warnings, error? }`；超时 90 秒 |
| `logDays` / `log` / `logDetail` / `logClear` | `{ day, conn?, failedOnly? }` 等 | 调用记录；`log` 回 `{ entries, more }`，一天最多给 2000 条，`more` 是没给的更早的条数 |

## 开发与调试

```bash
npm test                  # 单测：规则函数、协议的编解码、本机 sh 里真跑的脚本、内存里的假 MySQL / Redis / ssh（src/testing/），不连任何真服务器
npm run build             # 编到 dist/（产物提交进仓库，Deskmate 直接装），并从源码重写清单的 tools
npm run fixture           # 起本机靶场：MySQL 8、Redis 7、Alpine / Debian 两个容器（只用本机已有的镜像）
npm run it                # 对着靶场跑全部工具
npm run mutate            # 变异验证：逐处改坏、测试必须变红（约 150 处，十来分钟；-- --only=<名字里的一段> 只跑一部分，-- --it 把靶场测试也算上）
npm run fixture:down
node scripts/call.mjs fixture/connections.json db_status '{"connection":"db"}'           # 单调一个工具，看 AI 拿到的原文
node scripts/call.mjs fixture/connections.json server_health '{"connection":"box"}' --docker   # 服务器工具经 docker exec 跑
```

在 Deskmate 仓库里：`make plugin-check P=<本仓库>` 无头开一遍插件页，并看没人用时插件进程有没有退。

靶场里没有 sshd：服务器工具的脚本经 `docker exec` 跑，和 ssh 发过去的是同一条命令；真 ssh（连接复用、`ssh -W` 隧道）没在靶场里测。

TLS 的测试要系统里有 `openssl` 命令（现生成一张测试 CA 和证书，不进仓库）；没有就跳过那几条。仓库没有类型检查的脚本：`tsconfig.json` 是给 `tsc --noEmit` 用的，本机有 TypeScript 时可以跑。
