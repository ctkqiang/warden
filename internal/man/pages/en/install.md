# install — Installation and first run

## go install

      go install github.com/ctkqiang/warden@latest

## Prebuilt binaries

Release assets: darwin/amd64, darwin/arm64, linux/amd64, linux/arm64,
linux/arm (armv7), windows/amd64, windows/arm64, freebsd/amd64,
android/arm64 (Termux). Verify with `checksums.txt`.

## Termux

      pkg install golang
      go install github.com/ctkqiang/warden@latest
      warden sync && warden serve

## First run

      warden sync      # download public IOC feeds
      warden serve     # http://127.0.0.1:8080

Data lives in the per-OS config directory; override with `WARDEN_HOME`.
