# patterns — 查看注册域、/24 网段与 URI 路径聚类

攻击者会轮换子域、IP 与主机名，这些聚类能穿透轮换。评分 0-100，
等级按簇规模分为低危/中危/高危。

## 用法

      warden patterns [--kind root_domain|ip_prefix_24|url_path] [--limit 25] [--json]

## 示例

      warden patterns
      warden patterns --kind root_domain --limit 50
      warden patterns --json

## 参见

      warden man lookup
