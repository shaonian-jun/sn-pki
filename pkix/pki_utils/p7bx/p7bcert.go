package p7bx

import "time"

// P7BCertInfo 是 P7b 证书链的摘要信息，由 certx.ParseP7TrustCertInfo 填充。
type P7BCertInfo struct {
	// Cert1stName 一级根名称。
	Cert1stName string `json:"cert1stName"`
	// Cert2stName 二级根名称。
	// 注意：字段名沿用历史拼写「2st」（非 2nd），其 json tag 已是对外契约，
	// 因此保留不改，避免破坏既有接口的序列化结果。
	Cert2stName string `json:"cert2stName"`
	// Cert1stStartTime 一级根签发时间。
	Cert1stStartTime time.Time `json:"cert1stStartTime"`
	// Cert1stEndTime 一级根结束时间。
	Cert1stEndTime time.Time `json:"cert1stEndTime"`
	// CertType 证书算法类型。
	CertType string `json:"certType"`
}

// P7BCertDetail 在摘要信息基础上附带证书别名与格式化后的结束日期。
type P7BCertDetail struct {
	*P7BCertInfo
	// Alias 证书别名。
	Alias string `json:"alias"`
	// Cert1stEndDate 一级根结束日期（字符串形式，区别于 Cert1stEndTime）。
	Cert1stEndDate string `json:"cert1stEndDate"`
}

// Deprecated: 使用 P7BCertInfo。
type P7bCertInfo = P7BCertInfo

// Deprecated: 使用 P7BCertDetail。
type P7bCertDetail = P7BCertDetail
