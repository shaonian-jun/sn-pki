// Package p7bx 定义 P7b 证书链相关的数据结构：请求参数、证书链摘要与明细、
// 以及密钥节点标识。本包只定义 DTO，解析逻辑在 certx 与 pkcs7x 中。
package p7bx

// P7B 是导入 P7b 信任链时的请求参数，字段通过 json tag 与接口绑定。
type P7B struct {
	// CaAlias P7b 名称，必填。
	CaAlias string `json:"caAlias" binding:"required"`
	// CaName CA 名称。
	CaName string `json:"caName"`
	// SuperCA 一级根名称。
	SuperCA string `json:"superCA"`
	// SecondCA 二级根名称。
	SecondCA string `json:"secondCA"`
	// CertType 证书算法类型（ECC / RSA）。
	CertType string `json:"certType"`
	// ValidityDate 校验时间（字符串）。
	ValidityDate string `json:"validityDate"`
	// P7Data P7b 内容（Base64），或请求中的签名值。
	P7Data string `json:"p7Data"`
}

// P7b 是 P7B 的历史名称。
// Deprecated: 使用 P7B（首字母缩写应全大写）。
type P7b = P7B
