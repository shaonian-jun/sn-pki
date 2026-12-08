// Package asymmx 提供 SM2 / RSA 的签名与验签，以及 P1 签名封装。
//
// 本包基于 tjfoc/gmsm/sm2（Sm2Sign 需显式传入 rand.Reader 与用户 ID）；
// 证书解析依赖 certbasex，避免与 certx 形成循环依赖。
// 私钥以 Base64 传入：32 字节视为 SM2 私钥标量，否则按 PKCS#1 RSA 私钥解析。
package asymmx

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"

	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/certbasex"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/encodex"
	"github.com/sirupsen/logrus"
	"github.com/tjfoc/gmsm/sm2"
)

// sm2DefaultUserID 为 SM2 签名/验签使用的默认用户标识（GM/T 0009 默认值）。
const sm2DefaultUserID = "1234567812345678"

// digestData 按摘要算法计算摘要，返回 crypto.Hash 标识与摘要字节。
// 仅支持 "SHA1" / "SHA256"；crypto.Hash.New 要求对应实现包已 import 注册。
// 不支持的算法返回错误，避免调用方对 nil hash.Hash 调用 Sum 而 panic。
func digestData(alg string, data []byte) (crypto.Hash, []byte, error) {
	var hashAlg crypto.Hash
	switch alg {
	case "SHA1":
		hashAlg = crypto.SHA1
	case "SHA256":
		hashAlg = crypto.SHA256
	default:
		return 0, nil, fmt.Errorf("unsupported digestAlg [%s]", alg)
	}
	hashObj := hashAlg.New()
	if _, err := hashObj.Write(data); err != nil {
		return 0, nil, fmt.Errorf("计算摘要失败: %w", err)
	}
	return hashAlg, hashObj.Sum(nil), nil
}

// parseSM2PublicKey 解析 65 字节未压缩点或 64 字节裸坐标的 SM2 公钥。
func parseSM2PublicKey(pubKeyBytes []byte) (*sm2.PublicKey, error) {
	var xBytes, yBytes []byte
	switch len(pubKeyBytes) {
	case 65:
		if pubKeyBytes[0] != 0x04 {
			return nil, fmt.Errorf("SM2公钥前缀错误 [%#x]", pubKeyBytes[0])
		}
		xBytes, yBytes = pubKeyBytes[1:33], pubKeyBytes[33:]
	case 64:
		xBytes, yBytes = pubKeyBytes[:32], pubKeyBytes[32:]
	default:
		return nil, fmt.Errorf("SM2公钥长度错误 [%d]", len(pubKeyBytes))
	}
	return &sm2.PublicKey{
		Curve: sm2.P256Sm2(),
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}, nil
}

// encodeSM2Sign 将 r/s 封装为 ASN.1 SEQ 并做 Base64 编码。
func encodeSM2Sign(r, s *big.Int) (string, error) {
	signBytes, err := sm2.SignDigitToSignData(r, s)
	if err != nil {
		return "", fmt.Errorf("SM2签名SEQ结构编码失败: %w", err)
	}
	return encodex.Base64Encode(signBytes)
}

// P1SignData 依据私钥长度自动选择算法：32 字节按 SM2 处理，
// 否则按 PKCS#1 RSA 私钥解析。SM2 分支的公钥从 base64Cert 中读取
// （parseType=30），因为 SM2 私钥只含标量 D，不含公钥点。
// digestAlg 仅对 RSA 分支生效；SM2 分支不读取该参数，
// 由 sm2.Sm2Sign 按其实现计算摘要。
func P1SignData(priKey string, base64Cert string, digestAlg string, oriData []byte) (string, error) {
	priKeyBytes, err := encodex.Base64Decode(priKey)
	if err != nil {
		return "", fmt.Errorf("私钥Base64解码失败: %w", err)
	}
	if len(priKeyBytes) == 32 {
		pubKeyStr, err := certbasex.ParseCertBaseInfo(base64Cert, 30)
		if err != nil {
			return "", fmt.Errorf("解析证书公钥信息失败: %w", err)
		}
		pubKeyBytes, err := encodex.Base64Decode(pubKeyStr)
		if err != nil {
			return "", fmt.Errorf("证书公钥Base64解码失败: %w", err)
		}
		pubKeyObj, err := parseSM2PublicKey(pubKeyBytes)
		if err != nil {
			return "", fmt.Errorf("p1签名失败: %w", err)
		}
		priKeyObj := sm2.PrivateKey{PublicKey: *pubKeyObj, D: new(big.Int).SetBytes(priKeyBytes)}
		r, s, err := sm2.Sm2Sign(&priKeyObj, oriData, []byte(sm2DefaultUserID), rand.Reader)
		if err != nil {
			return "", fmt.Errorf("p1签名失败，SM2签名错误: %w", err)
		}
		return encodeSM2Sign(r, s)
	}

	priKeyObj, err := x509.ParsePKCS1PrivateKey(priKeyBytes)
	if err != nil {
		return "", fmt.Errorf("解析RSA私钥失败: %w", err)
	}
	hashAlg, hashData, err := digestData(digestAlg, oriData)
	if err != nil {
		return "", err
	}
	signBytes, err := rsa.SignPKCS1v15(rand.Reader, priKeyObj, hashAlg, hashData)
	if err != nil {
		return "", fmt.Errorf("p1签名失败，RSA签名错误: %w", err)
	}
	return encodex.Base64Encode(signBytes)
}

// SignDataWithSm2 使用 32 字节 SM2 私钥与给定公钥签名。
func SignDataWithSm2(priKey string, pubKeyStr string, oriData []byte) (string, error) {
	priKeyBytes, err := encodex.Base64Decode(priKey)
	if err != nil {
		return "", fmt.Errorf("私钥Base64解码失败: %w", err)
	}
	if len(priKeyBytes) != 32 {
		return "", fmt.Errorf("SM2私钥长度错误 [%d]", len(priKeyBytes))
	}
	pubKeyBytes, err := encodex.Base64Decode(pubKeyStr)
	if err != nil {
		return "", fmt.Errorf("公钥Base64解码失败: %w", err)
	}
	pubKeyObj, err := parseSM2PublicKey(pubKeyBytes)
	if err != nil {
		return "", fmt.Errorf("SM2公钥解析失败: %w", err)
	}
	priKeyObj := sm2.PrivateKey{PublicKey: *pubKeyObj, D: new(big.Int).SetBytes(priKeyBytes)}
	r, s, err := sm2.Sm2Sign(&priKeyObj, oriData, []byte(sm2DefaultUserID), rand.Reader)
	if err != nil {
		return "", fmt.Errorf("SM2签名错误: %w", err)
	}
	return encodeSM2Sign(r, s)
}

// VerifySignDataWithRSA RSA 验签。
func VerifySignDataWithRSA(pubKeyStr string, oriData []byte, p1Sign string, digestAlg string) (bool, error) {
	pubKeyBytes, err := encodex.Base64Decode(pubKeyStr)
	if err != nil {
		return false, fmt.Errorf("公钥Base64解码失败: %w", err)
	}
	signBytes, err := encodex.Base64Decode(p1Sign)
	if err != nil {
		return false, fmt.Errorf("签名值Base64解码失败: %w", err)
	}
	pubKeyObj, err := x509.ParsePKCS1PublicKey(pubKeyBytes)
	if err != nil {
		return false, fmt.Errorf("RSA公钥解析失败: %w", err)
	}
	hashAlg, hashData, err := digestData(digestAlg, oriData)
	if err != nil {
		return false, err
	}
	if err := rsa.VerifyPKCS1v15(pubKeyObj, hashAlg, hashData, signBytes); err != nil {
		return false, fmt.Errorf("RSA验签失败: %w", err)
	}
	return true, nil
}

// VerifySignDataWithSm2 SM2 验签。
func VerifySignDataWithSm2(pubKeyStr string, oriData []byte, p1Sign string) error {
	pubKeyBytes, err := encodex.Base64Decode(pubKeyStr)
	if err != nil {
		return fmt.Errorf("公钥Base64解码失败: %w", err)
	}
	signBytes, err := encodex.Base64Decode(p1Sign)
	if err != nil {
		return fmt.Errorf("签名值Base64解码失败: %w", err)
	}
	pubKeyObj, err := parseSM2PublicKey(pubKeyBytes)
	if err != nil {
		return fmt.Errorf("SM2公钥解析失败: %w", err)
	}
	r, s, err := sm2.SignDataToSignDigit(signBytes)
	if err != nil {
		return fmt.Errorf("SM2签名SEQ结构转R-S失败: %w", err)
	}
	if !sm2.Sm2Verify(pubKeyObj, oriData, []byte(sm2DefaultUserID), r, s) {
		logrus.Errorf("SM2验证签名失败")
		return errors.New("验证签名失败")
	}
	return nil
}

// SignDataWithRSA RSA 签名。
func SignDataWithRSA(priKey string, digestAlg string, oriData []byte) (string, error) {
	priKeyBytes, err := encodex.Base64Decode(priKey)
	if err != nil {
		return "", fmt.Errorf("私钥Base64解码失败: %w", err)
	}
	priKeyObj, err := x509.ParsePKCS1PrivateKey(priKeyBytes)
	if err != nil {
		return "", fmt.Errorf("解析RSA私钥失败: %w", err)
	}
	hashAlg, hashData, err := digestData(digestAlg, oriData)
	if err != nil {
		return "", err
	}
	signBytes, err := rsa.SignPKCS1v15(rand.Reader, priKeyObj, hashAlg, hashData)
	if err != nil {
		return "", fmt.Errorf("RSA签名错误: %w", err)
	}
	return encodex.Base64Encode(signBytes)
}

// VerifyP1SignByData 从证书读取算法类型（parseType=31）与公钥（parseType=30），
// 分派到 SM2 或 RSA 验签；ECC 走 SM2、RSA 走 PKCS#1 v1.5。
// digestAlg 仅对 RSA 分支生效；未知算法类型返回错误而不是静默跳过验签。
func VerifyP1SignByData(base64Cert string, oriData []byte, p1Sign string, digestAlg string) error {
	certType, err := certbasex.ParseCertBaseInfo(base64Cert, 31)
	if err != nil {
		return fmt.Errorf("解析证书算法类型失败: %w", err)
	}
	pubKeyStr, err := certbasex.ParseCertBaseInfo(base64Cert, 30)
	if err != nil {
		return fmt.Errorf("解析证书公钥失败: %w", err)
	}
	pubKeyBytes, err := encodex.Base64Decode(pubKeyStr)
	if err != nil {
		return fmt.Errorf("证书公钥Base64解码失败: %w", err)
	}
	signBytes, err := encodex.Base64Decode(p1Sign)
	if err != nil {
		return fmt.Errorf("签名值Base64解码失败: %w", err)
	}

	switch certType {
	case "ECC":
		pubKeyObj, err := parseSM2PublicKey(pubKeyBytes)
		if err != nil {
			return fmt.Errorf("SM2公钥解析失败: %w", err)
		}
		r, s, err := sm2.SignDataToSignDigit(signBytes)
		if err != nil {
			return fmt.Errorf("SM2签名SEQ结构转R-S失败: %w", err)
		}
		if !sm2.Sm2Verify(pubKeyObj, oriData, []byte(sm2DefaultUserID), r, s) {
			return errors.New("验证签名失败")
		}
	case "RSA":
		pubKeyObj, err := x509.ParsePKCS1PublicKey(pubKeyBytes)
		if err != nil {
			return fmt.Errorf("RSA公钥解析失败: %w", err)
		}
		hashAlg, hashData, err := digestData(digestAlg, oriData)
		if err != nil {
			return err
		}
		if err := rsa.VerifyPKCS1v15(pubKeyObj, hashAlg, hashData, signBytes); err != nil {
			return fmt.Errorf("RSA验签失败: %w", err)
		}
	default:
		// 原实现对未知算法类型会静默返回 nil，导致验签被跳过。
		return fmt.Errorf("不支持的证书算法类型 [%s]", certType)
	}
	return nil
}
