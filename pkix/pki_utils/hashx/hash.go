// Package hashx 提供摘要计算：国密 SM3、带盐 MD5，以及按算法名分派的通用摘要。
//
// 返回值统一为原始摘要字节（或小写十六进制字符串），不含编码转换。
package hashx

import (
	"crypto"
	"crypto/md5"
	_ "crypto/sha1"   // 注册 crypto.SHA1，供 crypto.SHA1.New() 使用
	_ "crypto/sha256" // 注册 crypto.SHA256，供 crypto.SHA256.New() 使用
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"

	"github.com/shaonian-jun/sn-utils/utils/bytex"
	"github.com/tjfoc/gmsm/sm3"
)

// SM3Hash 计算 data 的 SM3 摘要，返回 32 字节原始摘要。
func SM3Hash(data []byte) []byte {
	h := sm3.New()
	_, _ = h.Write(data) // hash.Hash.Write 约定不返回错误
	return h.Sum(nil)
}

// SM3HashWithSalt 带盐计算 data 的 SM3 摘要，返回 32 字节原始摘要。
func SM3HashWithSalt(data []byte, salt []byte) []byte {
	h := sm3.New()
	_, _ = h.Write(bytex.Combine(data, salt)) // hash.Hash.Write 约定不返回错误
	return h.Sum(nil)
}

// MD5Hash 计算 data 与 salt 拼接后的 MD5 摘要，返回小写十六进制字符串。
// MD5 不具抗碰撞性，仅适用于非安全场景的校验值；签名请使用 HashDataByAlg。
func MD5Hash(data []byte, salt string) string {
	h := md5.New()
	_, _ = io.WriteString(h, string(data)+salt)
	return fmt.Sprintf("%x", h.Sum(nil))
}

// SM3ToHex 计算 data 的 SM3 摘要，返回小写十六进制字符串（长度 64）。
func SM3ToHex(data []byte) string {
	return hex.EncodeToString(SM3Hash(data))
}

// HashDataByAlg 按算法名计算摘要，供签名/验签统一调用。
// algName 支持 "SHA1"、"SHA256"、"SM3"；crypto.SHA1 / crypto.SHA256 的实现
// 由本文件顶部的空导入显式注册，不再依赖其他包的间接导入。
// 未知算法返回错误而非 nil 摘要，避免调用方继续用空摘要做验签。
func HashDataByAlg(data []byte, algName string) ([]byte, error) {
	var h hash.Hash
	switch algName {
	case "SHA1":
		h = crypto.SHA1.New()
	case "SHA256":
		h = crypto.SHA256.New()
	case "SM3":
		h = sm3.New()
	default:
		return nil, errors.New("unsupported hashAlg " + algName)
	}
	_, _ = h.Write(data)
	return h.Sum(nil), nil
}

// 兼容别名：保留历史导出名，避免破坏既有调用方。
// Deprecated: 使用 SM3Hash。
func Sm3Hash(data []byte) []byte { return SM3Hash(data) }

// Deprecated: 使用 MD5Hash。
func Md5Hash(data []byte, salt string) string { return MD5Hash(data, salt) }

// Deprecated: 使用 SM3ToHex。
func Sm3ToHex(data []byte) string { return SM3ToHex(data) }
