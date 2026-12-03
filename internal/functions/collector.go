package functions

import (
	"log/slog"

	"github.com/ctkqiang/warden/internal/collector"
	"github.com/ctkqiang/warden/internal/db"
	"github.com/ctkqiang/warden/internal/model"
)

// openCollector 打开数据库并构造采集器；调用方负责关闭返回的 store。
func openCollector(config model.Config) (*collector.Manager, *db.Store, error) {
	store, err := openStore()
	if err != nil {
		return nil, nil, err
	}

	manager, err := collector.NewManager(config, store, Current().Lang, slog.Default())
	if err != nil {
		_ = store.Close()

		return nil, nil, runtimeError(err)
	}

	return manager, store, nil
}
