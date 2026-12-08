// Package kmsx 封装密钥与证书请求的对外接口：基于全局密钥的快捷签名验签、
// 对称密钥加解密、密钥对生成与 P10 请求构造/解析。
//
// 快捷接口读取 constantx.PriKeyValue / PubKeyValue，调用前须先完成注入。
package kmsx

import (
	"strings"

	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/asymmx"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/constantx"

	"github.com/sirupsen/logrus"
)

// SignExt 用全局 SM2 私钥对 pro 签名，返回 Base64 签名值。
// 签名失败时返回空串（错误仅记日志），调用方须把空串视为失败。
func SignExt(pro string) string {
	signDataWithSm2, err := asymmx.SignDataWithSm2(constantx.PriKeyValue, constantx.PubKeyValue, []byte(pro))
	if err != nil {
		logrus.Errorf("sign error ,err is [%v]\n", err)
		return ""
	}
	return signDataWithSm2
}

// Verify 验签前会先剥离原文中的 CRLF 与半角空格。
// 该归一化是历史协议约定：签名方若未做同样处理，验签将失败。
// 需要逐字节验签的场景请改用 VerifyExt。
func Verify(pro string, signValue string) bool {
	pro = strings.ReplaceAll(pro, "\r\n", "")
	pro = strings.ReplaceAll(pro, " ", "")

	if err := asymmx.VerifySignDataWithSm2(constantx.PubKeyValue, []byte(pro), signValue); err != nil {
		logrus.Errorf("sign error ,err is [%v]\n", err)
		return false
	}
	return true
}

// VerifyExt 对原文不做任何归一化，按字节验签；与 Verify 的语义差异见上。
func VerifyExt(pro string, signValue string) bool {
	if err := asymmx.VerifySignDataWithSm2(constantx.PubKeyValue, []byte(pro), signValue); err != nil {
		logrus.Errorf("sign error ,err is [%v]\n", err)
		return false
	}
	return true
}
