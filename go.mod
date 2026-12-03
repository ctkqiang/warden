module github.com/ctkqiang/warden

// 1.23 是「够新」与「装得上」的交点：modernc.org/sqlite v1.38.x 与
// golang.org/x/net v0.43.x 的下限都是 1.23；再高会让 Termux 与发行版
// 自带 Go 的用户装不动，再低则纯 Go SQLite 驱动版本要被迫回退。
go 1.23.0

require (
	golang.org/x/sys v0.33.0 // indirect
	golang.org/x/term v0.32.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)
