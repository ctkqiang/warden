module github.com/ctkqiang/warden

// 1.23 是「够新」与「装得上」的交点：modernc.org/sqlite v1.38.x 与
// golang.org/x/net v0.43.x 的下限都是 1.23；再高会让 Termux 与发行版
// 自带 Go 的用户装不动，再低则纯 Go SQLite 驱动版本要被迫回退。
go 1.25.0

require (
	golang.org/x/net v0.55.0
	golang.org/x/term v0.43.0
	gopkg.in/yaml.v3 v3.0.1
	modernc.org/sqlite v1.38.2
)

require (
	github.com/dustin/go-humanize v1.0.1 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.20 // indirect
	github.com/ncruces/go-strftime v0.1.9 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	golang.org/x/exp v0.0.0-20250620022241-b7579e27df2b // indirect
	golang.org/x/sys v0.45.0 // indirect
	golang.org/x/text v0.37.0 // indirect
	modernc.org/libc v1.66.3 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.11.0 // indirect
)
