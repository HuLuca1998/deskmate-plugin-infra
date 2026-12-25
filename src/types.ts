/**
 * 连接的形状（adr-032 §4）。密码不在这里：存在 ctx.secrets，键是 `pw.<连接 id>.<read|op>`。
 */

export type Kind = "server" | "mysql" | "redis";
/** 只读 / 可操作；默认只读（product.md 第 148 条） */
export type Mode = "read" | "operate";

interface Base {
  id: string;
  kind: Kind;
  /** AI 用它指定连接：小写字母数字和 - _，同种里不重名 */
  name: string;
  /** 给 AI 看的备注：这台是干嘛的、项目在哪个目录 */
  note: string;
  mode: Mode;
  disabled: boolean;
  createdAt: number;
  updatedAt: number;
}

export interface ServerConn extends Base {
  kind: "server";
  /** 主机名、IP 或 ~/.ssh/config 里的别名 */
  host: string;
  port?: number;
  user?: string;
  /** 私钥路径；不填走 ssh-agent 和 ~/.ssh/config */
  identityFile?: string;
  /** 可操作时另用的账号；不填用同一个 */
  opUser?: string;
  opIdentityFile?: string;
}

/**
 * off 不加密；prefer 服务器支持就加密（只有 MySQL 有这一档）；require 必须加密、不验证证书；
 * verify 必须加密并验证证书（本机信任的 CA 签的、名字对得上主机）
 */
export type Tls = "off" | "prefer" | "require" | "verify";

export interface MysqlConn extends Base {
  kind: "mysql";
  host: string;
  port: number;
  database?: string;
  /** 读账号 */
  user: string;
  /** 操作账号；可操作时 db_execute 用它 */
  opUser?: string;
  /** 经过哪台服务器（服务器连接的 id），用 ssh -W 打隧道 */
  via?: string;
  tls: Tls;
}

export interface RedisConn extends Base {
  kind: "redis";
  host: string;
  port: number;
  db: number;
  /** ACL 用户；空是 default */
  user?: string;
  opUser?: string;
  via?: string;
  tls: Tls;
}

export type Conn = ServerConn | MysqlConn | RedisConn;

/** 工具调用的来处（宿主的 origin）：resources 是本项目勾了的连接 id */
export interface Origin {
  session?: string;
  project?: string;
  resources: string[];
}

export const KIND_LABEL: Record<Kind, string> = {
  server: "服务器",
  mysql: "MySQL",
  redis: "Redis",
};

export class InputError extends Error {}
