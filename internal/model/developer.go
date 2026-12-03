package model

import "strings"

// Developer 是署名信息：banner、version、JSON 报告与 Web UI 的「关于」页共用
// 同一份数据，避免同一个名字在三个地方写得不一样。
type Developer struct {
	Id           *int   `json:"id,omitempty"`
	Name         string `json:"name"`
	Organisation string `json:"organisation"`
	Email        string `json:"email"`
	Weixin       string `json:"weixin"`
	Version      string `json:"version"`
	ProjectUrl   string `json:"projectUrl"`
}

// String 输出开发者信息块，供 `warden version -v` 使用。
func (d Developer) String() string {
	separator := strings.Repeat("=", 52)

	return "\n" + "\n" +
		separator + "\n" +
		"  Name         : " + d.Name + "\n" +
		"  Organisation : " + d.Organisation + "\n" +
		"  Email        : " + d.Email + "\n" +
		"  Weixin       : " + d.Weixin + "\n" +
		"  Version      : " + d.Version + "\n" +
		"  Project      : " + d.ProjectUrl + "\n" +
		separator + "\n"
}
