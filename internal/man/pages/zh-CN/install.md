# install — 安装与首次运行

## go install

      go install github.com/ctkqiang/warden@latest

## 预编译二进制

发布资产：darwin/amd64、darwin/arm64、linux/amd64、linux/arm64、
linux/arm（armv7）、windows/amd64、windows/arm64、freebsd/amd64、
android/arm64（Termux）。可用 `checksums.txt` 校验。

## Termux

      pkg install golang
      go install github.com/ctkqiang/warden@latest
      warden sync && warden serve

## 首次运行

      warden sync      # 下载公开 IOC 情报源
      warden serve     # http://127.0.0.1:8080

数据位于各操作系统的配置目录，可用 `WARDEN_HOME` 覆盖。
