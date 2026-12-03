# lookup — 研判指标、文件或原始日志片段

自动还原解武装输入（hxxp://、evil[.]com），先查精确命中，再评估三类模式证据：
同注册域、同 /24 网段、复用 URI 路径。退出码 3 表示未命中（便于脚本判断）。

## 用法

      warden lookup <指标...> [--stdin] [--file path] [--enrich] [--limit 100] [--json]

## 选项

      --stdin            从标准输入读取指标或日志行
      --file <path>      从文件读取指标或日志行
      --enrich           对未命中指标执行被动富化
      --limit <n>        最多研判多少个指标
      --json             输出稳定的 JSON

## 示例

      warden lookup hxxp://evil[.]com/gate.php
      cat access.log | warden lookup --stdin
      warden lookup 47.98.12.34 --enrich

## 参见

      warden man patterns
      warden man enrich
