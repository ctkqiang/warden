module github.com/ctkqiang/warden

// 1.23 是「够新」与「装得上」的交点：modernc.org/sqlite v1.38.x 与
// golang.org/x/net v0.43.x 的下限都是 1.23；再高会让 Termux 与发行版
// 自带 Go 的用户装不动，再低则纯 Go SQLite 驱动版本要被迫回退。
go 1.26.0

require (
	golang.org/x/net v0.63.0
	golang.org/x/term v0.48.0
	gopkg.in/yaml.v3 v3.0.1
	modernc.org/sqlite v1.63.0
)

require (
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	modernc.org/libc v1.80.1 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)
