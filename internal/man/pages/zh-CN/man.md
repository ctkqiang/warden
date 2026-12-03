# man — 离线手册

每个手册页都以中英双语编进二进制，不依赖系统的 `man` 数据库，因此在
Termux、Windows 或最小化容器里同样可用。

## 用法

      warden man [页面]
      warden man --list
      warden man serve --lang zh-CN

## 选项

      --list            列出手册页
      --lang en|zh-CN   手册语言（默认跟随 CLI 语言）

## 示例

      warden man serve
      warden man --list
      warden man configuration --lang zh-CN
