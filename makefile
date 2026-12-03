# Warden — 本地优先的蓝队威胁情报工作台
#
# 裸跑 `make` 不构建，而是列出所有可用命令：这是一个会长期增加子命令的
# 项目，让 README 与 Makefile 各维护一份命令清单迟早会漂移。
.PHONY: all help build install rebuild clean clean-all tidy \
	format fmt-check vet test test-cover check bench lint \
	run serve sync lookup stats feeds patterns doctor version env \
	cross-build termux install-termux release-checksums db-reset

.DEFAULT_GOAL := help

APP_NAME   := warden
MAIN_PATH  := ./cmd/warden
BUILD_PATH := build

# GO 可被外部覆盖（CI 里用 pinned 工具链：make check GO=go1.23.4）。
GO      ?= go
GOFLAGS ?=
GOARM   ?=

# 版本号来自 git tag；未打 tag 的本地构建得到 v0.0.0-<提交>，banner 显示 dev。
VERSION ?= $(shell git describe --tags --exact-match 2>/dev/null || echo dev)
LDFLAGS := -X github.com/ctkqiang/warden/internal/constants.BuildVersion=$(VERSION)
# -s -w 是链接器参数，必须经 -ldflags 传入；-trimpath 才是 go build 自己的参数。
BUILD_FLAGS := -trimpath -ldflags "-s -w $(LDFLAGS)"

# 颜色：make 输出也会进 CI 日志，保留 ANSI 但不做花哨排版。
C_RESET := \033[0m
C_CYAN  := \033[36m
C_GREEN := \033[32m
C_RED   := \033[31m
C_GRAY  := \033[90m

RUN := $(GO) run $(MAIN_PATH)
DATA_HOME ?= $(HOME)/.config/warden

all: build

# ---------------------------------------------------------------- 帮助

help:
	@printf "\n  $(C_CYAN)Warden$(C_RESET) — local-first blue-team IOC workbench\n"
	@printf "  $(C_GRAY)version: %s · go: %s$(C_RESET)\n\n" "$(VERSION)" "$$($(GO) version | awk '{print $$3}')"
	@printf "  $(C_GREEN)build$(C_RESET)              编译当前平台二进制到 $(BUILD_PATH)/$(APP_NAME)\n"
	@printf "  $(C_GREEN)install$(C_RESET)            安装到 GOBIN\n"
	@printf "  $(C_GREEN)rebuild$(C_RESET)            clean + build\n"
	@printf "  $(C_GREEN)run$(C_RESET)                等价于 go run ./cmd/warden\n"
	@printf "  $(C_GREEN)test$(C_RESET)               go test -race ./...\n"
	@printf "  $(C_GREEN)test-cover$(C_RESET)         覆盖率报告写入 $(BUILD_PATH)/coverage.html\n"
	@printf "  $(C_GREEN)vet$(C_RESET) / $(C_GREEN)fmt-check$(C_RESET) / $(C_GREEN)check$(C_RESET)   质量门禁\n"
	@printf "  $(C_GREEN)cross-build$(C_RESET)        全平台交叉编译（零 CGO）\n"
	@printf "  $(C_GREEN)termux$(C_RESET)             Termux (android/arm64) 构建\n"
	@printf "  $(C_GREEN)install-termux$(C_RESET)     安装到 $$PREFIX/bin（需在 Termux 内执行）\n"
	@printf "  $(C_GREEN)release-checksums$(C_RESET)  生成 $(BUILD_PATH)/checksums.txt\n"
	@printf "  $(C_GREEN)serve$(C_RESET)              启动本地控制台（默认 127.0.0.1:8080）\n"
	@printf "  $(C_GREEN)sync$(C_RESET)               立即同步全部启用的情报源\n"
	@printf "  $(C_GREEN)doctor$(C_RESET)             环境与连通性诊断\n"
	@printf "  $(C_GREEN)db-reset$(C_RESET)           删除本地情报库（会先确认）\n"
	@printf "  $(C_GREEN)env$(C_RESET)                打印构建相关环境\n\n"
	@printf "  $(C_GRAY)数据目录: $(DATA_HOME)（可用 WARDEN_HOME 覆盖）$(C_RESET)\n\n"

# ---------------------------------------------------------------- 构建

build:
	@set -e; \
	start=$$(date +%s); \
	mkdir -p $(BUILD_PATH); \
	CGO_ENABLED=0 $(GO) build $(BUILD_FLAGS) -o $(BUILD_PATH)/$(APP_NAME) $(MAIN_PATH); \
	size=$$(wc -c < "$(BUILD_PATH)/$(APP_NAME)" | tr -d ' '); \
	elapsed=$$(( $$(date +%s) - start )); \
	printf "  $(C_GREEN)✓$(C_RESET) %s  $(C_GRAY)%s · %s bytes · %ss$(C_RESET)\n" \
		"$(BUILD_PATH)/$(APP_NAME)" "$(VERSION)" "$$size" "$$elapsed"

install:
	CGO_ENABLED=0 $(GO) install $(BUILD_FLAGS) $(MAIN_PATH)
	@printf "  $(C_GREEN)✓$(C_RESET) installed %s $(C_GRAY)$(VERSION) → $$($(GO) env GOPATH)/bin$(C_RESET)\n" "$(APP_NAME)"

rebuild: clean build

clean:
	@rm -r $(BUILD_PATH) 2>/dev/null || true
	@printf "  $(C_GREEN)✓$(C_RESET) $(BUILD_PATH)/ cleaned\n"

clean-all: clean
	@rm -f coverage.out coverage.html
	@$(GO) clean -testcache
	@printf "  $(C_GREEN)✓$(C_RESET) test cache cleaned\n"

tidy:
	$(GO) mod tidy
	@printf "  $(C_GREEN)✓$(C_RESET) go mod tidy\n"

env:
	@$(GO) version
	@printf "  GOOS=%s GOARCH=%s CGO_ENABLED=%s\n" "$$($(GO) env GOOS)" "$$($(GO) env GOARCH)" "$$($(GO) env CGO_ENABLED)"
	@printf "  build path : $(BUILD_PATH)\n  data dir   : $(DATA_HOME)\n  version    : $(VERSION)\n"

# ---------------------------------------------------------------- 质量门禁

format:
	$(GO) fmt ./...
	@printf "  $(C_GREEN)✓$(C_RESET) go fmt ./...\n"

# 只读检查：CI 与提交前用，列出未格式化文件并失败。
fmt-check:
	@files=$$(gofmt -l .); \
	if [ -n "$$files" ]; then \
		printf "  $(C_RED)✗$(C_RESET) gofmt needed:\n$$files\n"; \
		exit 1; \
	fi; \
	printf "  $(C_GREEN)✓$(C_RESET) gofmt clean\n"

vet:
	$(GO) vet ./...
	@printf "  $(C_GREEN)✓$(C_RESET) go vet ./...\n"

test:
	$(GO) test -race -count=1 $(GOFLAGS) ./...

test-cover:
	@mkdir -p $(BUILD_PATH)
	@$(GO) test -race -count=1 -coverprofile=$(BUILD_PATH)/coverage.out ./...
	@$(GO) tool cover -func=$(BUILD_PATH)/coverage.out | tail -1
	@$(GO) tool cover -html=$(BUILD_PATH)/coverage.out -o $(BUILD_PATH)/coverage.html
	@printf "  $(C_GREEN)✓$(C_RESET) open %s\n" "$(BUILD_PATH)/coverage.html"

bench:
	@$(GO) test -run '^$$' -bench . -benchmem ./...

# 一条命令跑完提交前全量检查：格式 → vet → 测试。
check: fmt-check vet test
	@printf "  $(C_GREEN)✓$(C_RESET) all checks passed\n"

lint: check

# ---------------------------------------------------------------- 运行

run:
	$(RUN) $(ARGS)

serve:
	$(RUN) serve $(ARGS)

sync:
	$(RUN) sync $(ARGS)

lookup:
	$(RUN) lookup $(ARGS)

stats:
	$(RUN) stats $(ARGS)

feeds:
	$(RUN) feeds $(ARGS)

patterns:
	$(RUN) patterns $(ARGS)

doctor:
	$(RUN) doctor $(ARGS)

version:
	$(RUN) version

db-reset:
	@printf "  $(C_RED)此操作会删除本地情报库$(C_RESET)（$(DATA_HOME)/warden.db）\n"
	@printf "  确认请输入 yes: "; read answer; \
	if [ "$$answer" = "yes" ]; then \
		rm -f "$(DATA_HOME)/warden.db" "$(DATA_HOME)/warden.db-wal" "$(DATA_HOME)/warden.db-shm"; \
		printf "  $(C_GREEN)✓$(C_RESET) database removed\n"; \
	else \
		printf "  $(C_GRAY)cancelled$(C_RESET)\n"; \
	fi

# ---------------------------------------------------------------- 交叉编译

# 交叉编译矩阵：三大桌面平台 + Termux(android) + FreeBSD，全部 CGO_ENABLED=0。
# Windows 产物带 .exe；armv7 单独设置 GOARM=7，覆盖树莓派等 32 位 ARM 设备。
cross-build:
	@mkdir -p $(BUILD_PATH)
	@start=$$(date +%s); count=0; \
	for target in \
		darwin/amd64 darwin/arm64 \
		linux/amd64 linux/arm64 linux/arm \
		windows/amd64 windows/arm64 \
		freebsd/amd64 \
		android/arm64; do \
		os=$${target%/*}; arch=$${target#*/}; \
		out="$(BUILD_PATH)/$(APP_NAME)-$$os-$$arch"; \
		arm=$$GOARM; \
		[ "$$os" = "windows" ] && out="$$out.exe"; \
		[ "$$arch" = "arm" ] && arm=7; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch GOARM=$$arm \
			$(GO) build $(BUILD_FLAGS) -o "$$out" $(MAIN_PATH) \
			|| { printf "  $(C_RED)✗$(C_RESET) failed: %s\n" "$$target"; exit 1; }; \
		count=$$((count + 1)); \
		printf "  $(C_CYAN)▸$(C_RESET) %s  $(C_GRAY)%s bytes$(C_RESET)\n" "$$out" "$$(wc -c < "$$out" | tr -d ' ')"; \
	done; \
	elapsed=$$(( $$(date +%s) - start )); \
	printf "  $(C_GREEN)✓$(C_RESET) %d targets in %ss\n" "$$count" "$$elapsed"

# Termux / Android：GOOS=android 是 Termux 下 go build 的目标三元组。
# 只产 arm64：32 位 android/arm 需要外部链接器，与零依赖静态二进制冲突。
termux:
	@mkdir -p $(BUILD_PATH)
	@CGO_ENABLED=0 GOOS=android GOARCH=arm64 $(GO) build $(BUILD_FLAGS) \
		-o "$(BUILD_PATH)/$(APP_NAME)-termux-arm64" $(MAIN_PATH)
	@printf "  $(C_CYAN)▸$(C_RESET) $(BUILD_PATH)/$(APP_NAME)-termux-arm64\n"
	@printf "  $(C_GREEN)✓$(C_RESET) copy it to \$$PREFIX/bin/$(APP_NAME)\n"

install-termux: termux
	@cp "$(BUILD_PATH)/$(APP_NAME)-termux-arm64" "$$PREFIX/bin/$(APP_NAME)"
	@chmod 755 "$$PREFIX/bin/$(APP_NAME)"
	@printf "  $(C_GREEN)✓$(C_RESET) installed to \$$PREFIX/bin/$(APP_NAME)\n"

release-checksums:
	@if [ ! -d "$(BUILD_PATH)" ]; then printf "  $(C_RED)✗$(C_RESET) run 'make cross-build' first\n"; exit 1; fi; \
	cd $(BUILD_PATH) && \
	( command -v sha256sum >/dev/null 2>&1 && sha256sum $(APP_NAME)-* > checksums.txt || shasum -a 256 $(APP_NAME)-* > checksums.txt ); \
	printf "  $(C_GREEN)✓$(C_RESET) $(BUILD_PATH)/checksums.txt\n"
