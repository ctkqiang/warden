package model

import (
	"strings"
	"time"
)

// IOType 是 IOC 的一级分类。
//
// 分类刻意保持粗粒度：ioc_type 参与唯一约束，类型越细（比如把 md5 / sha1 /
// sha256 拆成三种）越容易让同一类指标在库里出现两行，去重就会失效。
// 哈希统一归到 hash，具体算法由归一化后的长度决定，检索时仍然精确。
type IOType string

const (
	TypeURL    IOType = "url"
	TypeDomain IOType = "domain"
	TypeIP     IOType = "ip"
	TypeHash   IOType = "hash"
	TypeCVE    IOType = "cve"
)

// AllTypes 是展示与统计的稳定顺序（按可读性排，不按字母序）。
var AllTypes = []IOType{TypeURL, TypeDomain, TypeIP, TypeHash, TypeCVE}

// Valid 判断类型是否在受支持集合内；解析器与 API 都先过这一关，
// 避免脏数据写进带唯一约束的表。
func (t IOType) Valid() bool {
	for _, candidate := range AllTypes {
		if t == candidate {
			return true
		}
	}

	return false
}

// IOC 是一条已入库指标，字段与 SQLite 的 iocs 表一一对应。
//
// Sources 用 JSON 数组存：SQLite 没有数组类型，而「哪些情报源独立命中过」
// 恰恰是判定置信度的核心证据，不能压成一个计数丢掉来源名单。
type IOC struct {
	ID            int64     `json:"id"`
	Type          string    `json:"type"`
	Value         string    `json:"value"`
	RootDomain    string    `json:"root_domain"`
	IPPrefix24    string    `json:"ip_prefix_24"`
	URLPath       string    `json:"url_path"`
	MalwareFamily string    `json:"malware_family"`
	Tags          []string  `json:"tags"`
	Sources       []string  `json:"sources"`
	SourceCount   int       `json:"source_count"`
	SeenCount     int       `json:"seen_count"`
	Confidence    int       `json:"confidence"`
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
}

// Indicator 是解析器产出的待入库指标（还没有 id）。
type Indicator struct {
	Type          IOType
	Value         string
	RootDomain    string
	IPPrefix24    string
	URLPath       string
	MalwareFamily string
	Tags          []string
	Sources       []string
	Confidence    int
	FirstSeen     time.Time
	LastSeen      time.Time
}

// NormalizedKey 返回去重键，仅用于日志与测试断言。
func (i Indicator) NormalizedKey() string {
	return string(i.Type) + "|" + i.Value
}

// HasSource 判断来源是否已在列表中，供增量合并使用。
func HasSource(sources []string, name string) bool {
	for _, source := range sources {
		if strings.EqualFold(source, name) {
			return true
		}
	}

	return false
}

// MergeSources 返回合并后的来源列表：保留既有顺序，追加新来源，保持稳定。
func MergeSources(existing []string, extra string) []string {
	if extra == "" || HasSource(existing, extra) {
		return existing
	}

	merged := make([]string, 0, len(existing)+1)
	merged = append(merged, existing...)

	return append(merged, extra)
}
