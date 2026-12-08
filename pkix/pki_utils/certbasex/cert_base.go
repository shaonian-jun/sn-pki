// Package certbasex 提供不依赖上层业务逻辑的证书基础解析能力。
// 抽成独立包是为了切断 certx 与 asymmx 之间的循环依赖：
// asymmx 需要 ParseCertBaseInfo，certx 需要 asymmx.VerifyP1SignByData。
package certbasex

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/kang-sir/gmsm/sm2"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/encodex"
	"github.com/shaonian-jun/sn-utils/utils/bytex"
	"github.com/shaonian-jun/sn-utils/utils/datex"
	"github.com/sirupsen/logrus"
)

// ParseCertificate 根据证书内容创建证书对象。
func ParseCertificate(base64Cert string) (*sm2.Certificate, error) {
	if len(base64Cert) == 0 {
		return nil, errors.New("base64Cert len is zero")
	}
	certBytes, err := encodex.Base64Decode(base64Cert)
	if err != nil {
		errMsg := fmt.Errorf("证书数据Base64解码失败, err[%v], cert=[%s]", err, base64Cert)
		logrus.Error(errMsg)
		return nil, errMsg
	}
	certificate, err := sm2.ParseCertificate(certBytes)
	if err != nil {
		errMsg := fmt.Errorf("证书数据解析失败, err[%v], cert=[%s]", err, base64Cert)
		logrus.Error(errMsg)
		return nil, errMsg
	}
	return certificate, nil
}

// ParseCertBaseInfo 按 parseType 解析证书基本信息。
func ParseCertBaseInfo(base64Cert string, parseType int) (parseRet string, err error) {
	certificate, err := ParseCertificate(base64Cert)
	if err != nil {
		return "", err
	}
	// parseType 是既有的数字编号协议（编号不连续），含义如下：
	//  1 版本，2 序列号(十六进制)，3 签名算法，8 签发者 CN，
	// 11 生效时间，12 失效时间，13 国家，14 组织，15 部门，16 省份，
	// 17 使用者 CN，18 城市，20 签发者 DN，21 使用者 DN，
	// 30 公钥(Base64)，31 公钥算法(ECC / RSA)。
	// 未列出的编号返回错误，避免调用方把空串误判为解析成功。
	switch parseType {
	case 1:
		parseRet = strconv.Itoa(certificate.Version)
	case 2:
		parseRet = fmt.Sprintf("%x", certificate.SerialNumber.Bytes())
	case 3:
		parseRet = certificate.SignatureAlgorithm.String()
	case 8:
		parseRet = certificate.Issuer.CommonName
	case 11:
		parseRet = datex.FormatDate(certificate.NotBefore)
	case 12:
		parseRet = datex.FormatDate(certificate.NotAfter)
	case 13:
		parseRet = firstOrEmpty(certificate.Subject.Country)
	case 14:
		parseRet = firstOrEmpty(certificate.Subject.Organization)
	case 15:
		parseRet = firstOrEmpty(certificate.Subject.OrganizationalUnit)
	case 16:
		parseRet = firstOrEmpty(certificate.Subject.Province)
	case 17:
		parseRet = certificate.Subject.CommonName
	case 18:
		parseRet = firstOrEmpty(certificate.Subject.Locality)
	case 20:
		parseRet = certificate.Issuer.String()
	case 21:
		parseRet = certificate.Subject.String()
	case 30:
		pubKeyBytes, pubErr := marshalPublicKey(certificate.PublicKey)
		if pubErr != nil {
			return "", pubErr
		}
		parseRet, err = encodex.Base64Encode(pubKeyBytes)
	case 31:
		signAlg := certificate.SignatureAlgorithm.String()
		if strings.Contains(signAlg, "SM2") {
			parseRet = "ECC"
		} else if strings.Contains(signAlg, "RSA") {
			parseRet = "RSA"
		}
	default:
		errMsg := fmt.Errorf("证书数据解析失败,不支持的解析项[%d]", parseType)
		logrus.Error(errMsg)
		return "", errMsg
	}
	return parseRet, nil
}

// firstOrEmpty 避免直接取 [0] 在空切片上 panic。
func firstOrEmpty(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

// marshalPublicKey 将证书公钥编码为 65 字节 SM2 点或 PKCS#1 RSA 公钥。
func marshalPublicKey(pubKey any) ([]byte, error) {
	switch key := pubKey.(type) {
	case *ecdsa.PublicKey:
		pubBytes := make([]byte, 64)
		if key.X == nil || key.Y == nil {
			return nil, errors.New("证书SM2公钥坐标为空")
		}
		xBytes, yBytes := key.X.Bytes(), key.Y.Bytes()
		if len(xBytes) > 32 || len(yBytes) > 32 {
			return nil, errors.New("证书SM2公钥坐标长度超过32字节")
		}
		// 坐标统一左补零到 32 字节，否则短坐标会导致拼接出的公钥点错位。
		copy(pubBytes[32-len(xBytes):32], xBytes)
		copy(pubBytes[64-len(yBytes):], yBytes)
		// 0x04 表示未压缩的椭圆曲线点，后接 X||Y 共 64 字节，合计 65 字节。
		return bytex.Combine([]byte{0x04}, pubBytes), nil
	case *rsa.PublicKey:
		return x509.MarshalPKCS1PublicKey(key), nil
	default:
		return nil, fmt.Errorf("不支持的证书公钥类型 [%T]", pubKey)
	}
}
