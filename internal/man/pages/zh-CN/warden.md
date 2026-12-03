# warden — 本地优先的蓝队威胁情报工作台

Warden 是一个单文件 Go 二进制，为蓝队研判维护一份本地威胁情报库。它把公开
IOC 情报源当作惰性文本下载，写入内嵌的 SQLite（WAL 模式），并离线回答三个问题：

1. 这个精确指标以前是否出现过？
2. 它是否与已知基础设施相关（同注册域、同 /24 网段、同 URI 路径）？
3. 有哪些情报源独立确认过它？最后一次观测是什么时候？

Warden 绝不会解析、访问或扫描它存储的指标。情报富化是单独的显式动作，
会把指标发送给第三方 API，使用前请阅读隐私说明。

## 用法

      warden [全局选项] <命令> [命令选项]

## 命令

      serve      启动 Web 控制台与 REST API
      sync       把全部启用的情报源同步进 SQLite
      lookup     研判单个指标、文件或原始日志片段
      stats      查看本地情报库 KPI 与情报源健康度
      patterns   查看注册域、/24 网段与 URI 路径聚类
      feeds      列出情报源目录与同步状态
      enrich     被动情报富化（公开 API 与可选商业 API）
      export     导出指标为 JSON、CSV 或 STIX 2.1
      db         数据库维护
      config     查看、初始化或修改配置
      doctor     诊断环境、数据库与连通性
      update     检查新版本
      man        阅读本手册
      version    版本、构建信息与路径
      help       分组帮助总览

## 文件位置

      ~/.config/warden/config.yaml   配置文件（0600）
      ~/.config/warden/warden.db     SQLite 情报库（同目录有 WAL 边车文件）
      ~/.config/warden/backups/      数据库备份

macOS 下根目录是 `~/Library/Application Support/warden`；Windows 下是
`%AppData%\warden`。可用 `WARDEN_HOME` 整体改位置。

## 首次运行

      warden sync
      warden serve
      # 浏览器打开 http://127.0.0.1:8080

## 退出码

      0    成功
      1    运行时错误
      2    用法错误
      3    查询未命中
      130  用户中断

## 参见

      warden man serve
      warden man sync
      warden man lookup
      warden man configuration
