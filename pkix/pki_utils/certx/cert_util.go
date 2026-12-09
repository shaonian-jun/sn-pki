// Package certx 提供 X.509 证书与 CRL 的业务层能力：证书链验证、
// 有效期与注销状态检查、扩展项解析、P7b 信任根解析。
//
// 基础解析（ParseCertificate / ParseCertBaseInfo）已下沉到 certbasex，
// 本包保留同名导出函数转发，以兼容既有调用方。
package certx

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/bytedance/gopkg/util/logger"
	"github.com/kang-sir/gmsm/sm2"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/asymmx"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/certbasex"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/constantx"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/encodex"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/p7bx"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/pkcs7x"
	"github.com/sirupsen/logrus"
)

// FormatCertContentToBase64Line 按首字节判断证书文件格式，统一转成单行 Base64：
// 0x2D('-') 视为 PEM 文本、0x30 视为 DER 二进制、其余视为 Base64 文本。
// 注意：最后一种分支只做 TrimSpace，输入内部的换行不会被移除。
func FormatCertContentToBase64Line(certBytesFromFile []byte) (base64Cert string, err error) {
	if len(certBytesFromFile) == 0 {
		return "", errors.New("证书文件内容为空，证书格式转换失败")
	}
	firstChar := certBytesFromFile[0]
	var strBuf bytes.Buffer
	if firstChar == 45 { // PEM：逐行丢弃以 '-' 开头的 BEGIN/END 边界行

		bufReader := bufio.NewReader(bytes.NewReader(certBytesFromFile))
		for {
			lineBytes, _, readErr := bufReader.ReadLine()
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				return "", fmt.Errorf("读取证书内容失败: %w", readErr)
			}
			if !strings.HasPrefix(string(lineBytes), "-") {
				strBuf.Write(lineBytes)
			}
		}
		base64Cert = strBuf.String()
	} else if firstChar == 48 { // 0x30 = DER SEQUENCE 标签，整段二进制做 Base64
		base64Cert, err = encodex.Base64Encode(certBytesFromFile)
		if err != nil {
			return "", err
		}
	} else { // 已是 Base64 文本
		base64Cert = string(certBytesFromFile)
	}
	return strings.TrimSpace(base64Cert), nil
}

// ValidateCert 验证证书，按以下顺序执行，任一步失败即返回错误：
//  1. 用 P7b 信任根中 Issuer CN 匹配的父证书验证证书签名；
//  2. 校验父子证书算法类型一致；
//  3. verifyTime 为 true 时检查当前时间是否落在 NotBefore/NotAfter 内；
//  4. crl 非空时解析 CRL，按序列号十六进制串判断是否已注销。
//
// crl 参数须为 Base64 编码；本函数不调用 VerifyCRL 校验 CRL 自身签名。
func ValidateCert(base64Cert string, p7TrustCert string, crl string, verifyTime bool) error {
	certObj, err := ParseCertificate(base64Cert)
	if err != nil {
		return err
	}
	certSign, err := encodex.Base64Encode(certObj.Signature)
	if err != nil {
		return fmt.Errorf("证书签名值编码失败: %w", err)
	}
	var digestAlg string
	switch certObj.SignatureAlgorithm {
	case sm2.SHA1WithRSA:
		digestAlg = "SHA1"
	case sm2.SHA256WithRSA:
		digestAlg = "SHA256"
	case sm2.SM2WithSM3:
		digestAlg = "SM3"
	default:
		return fmt.Errorf("unsupported signAlg [%d]", certObj.SignatureAlgorithm)
	}

	certMap, err := ParseCertsFromP7Trust(p7TrustCert)
	if err != nil {
		return fmt.Errorf("解析P7Trust数据失败: %w", err)
	}
	fatherCert, ok := certMap[certObj.Issuer.CommonName]
	if !ok {
		return errors.New("验证证书失败，证书与信任链不匹配")
	}
	fatherCertStr, err := encodex.Base64Encode(fatherCert.Raw)
	if err != nil {
		return fmt.Errorf("父证书编码失败: %w", err)
	}
	fatherCertAlg, err := ParseCertBaseInfo(fatherCertStr, 31)
	if err != nil {
		return fmt.Errorf("解析P7Trust父证书算法错误: %w", err)
	}
	childCertAlg, err := ParseCertBaseInfo(base64Cert, 31)
	if err != nil {
		return fmt.Errorf("解析待验证证书算法错误: %w", err)
	}
	logrus.Debugf("父证书算法类型=%s, 子证书算法类型=%s", fatherCertAlg, childCertAlg)
	if childCertAlg != fatherCertAlg {
		return errors.New("待验证证书与P7b信任根证书算法不一致")
	}
	if err := asymmx.VerifyP1SignByData(fatherCertStr, certObj.RawTBSCertificate, certSign, digestAlg); err != nil {
		return fmt.Errorf("验证证书签名错误: %w", err)
	}

	if verifyTime {
		now := time.Now()
		if now.Before(certObj.NotBefore) {
			return errors.New("验证证书失败，证书未生效")
		}
		if now.After(certObj.NotAfter) {
			return errors.New("验证证书失败，证书已过期")
		}
	}

	if len(crl) > 0 {
		crlBytes, err := encodex.Base64Decode(crl)
		if err != nil {
			return fmt.Errorf("CRL数据Base64解码错误: %w", err)
		}
		crlInfo, err := ParseCRLInfo(crlBytes)
		if err != nil {
			return fmt.Errorf("解析CRL相关属性错误: %w", err)
		}
		certSn := fmt.Sprintf("%x", certObj.SerialNumber.Bytes())
		if _, ok := crlInfo.RevokedCertsMap[certSn]; ok {
			return errors.New("证书已注销")
		}
	}
	return nil
}

// ParseCertificate 根据证书内容创建证书对象。
// 实现下沉到 certbasex，此处保留导出 API 以兼容既有调用方。
func ParseCertificate(base64Cert string) (*sm2.Certificate, error) {
	return certbasex.ParseCertificate(base64Cert)
}

// ParseCertBaseInfo 按 parseType 解析证书基本信息。
// 实现下沉到 certbasex，此处保留导出 API 以兼容既有调用方。
func ParseCertBaseInfo(base64Cert string, parseType int) (string, error) {
	return certbasex.ParseCertBaseInfo(base64Cert, parseType)
}

// ParseCertExtInfo 解析证书扩展信息。
func ParseCertExtInfo(base64Cert string, oid string) (string, error) {
	certificate, err := ParseCertificate(base64Cert)
	if err != nil {
		return "", err
	}
	for _, extension := range certificate.Extensions {
		if oid != extension.Id.String() {
			continue
		}
		infoBytes := extension.Value
		if len(infoBytes) == 0 {
			return "", fmt.Errorf("证书扩展项[%s]内容为空", oid)
		}
		// 0x0C 是 ASN.1 UTF8String 标签，第 2 字节为长度；
		// 只在长度字段确实存在（len > 2）时剥掉标签与长度取正文。
		if infoBytes[0] == 0x0c && len(infoBytes) > 2 {
			return string(infoBytes[2:]), nil
		}
		return string(infoBytes), nil
	}
	return "", fmt.Errorf("证书数据解析失败,扩展项[%s]不存在", oid)
}

/**
 * 解析证书扩展信息
 */
func ParseCertExtInfoExt(base64Cert string, oid string) (parseRet string, err error) {
	var certificate *sm2.Certificate
	if certificate, err = ParseCertificate(base64Cert); err != nil {
		return "", err
	}
	extensions := certificate.Extensions
	for _, extension := range extensions {
		id := extension.Id.String()
		if oid == id {
			infoBytes := extension.Value
			if infoBytes[0] == 0x0c {
				var slice = infoBytes[2:]
				parseRet = string(slice)
			} else {
				parseRet = string(infoBytes)
			}
			return parseRet, nil
		}
	}
	paramMap := map[string]interface{}{"oid": oid}
	errMsg := fmt.Errorf("证书数据解析失败,扩展项[%+v]不存在", paramMap)
	logger.Error(errMsg)
	return parseRet, errMsg
}

// FormatPKCS7 根据 p7b 内容创建 PKCS7 对象。
func FormatPKCS7(base64P7TrustCert string) (*pkcs7x.PKCS7, error) {
	p7bCertBytes, err := encodex.Base64Decode(base64P7TrustCert)
	if err != nil {
		return nil, fmt.Errorf("p7b信任根证书Base64解码失败: %w", err)
	}
	p7, err := pkcs7x.Parse(p7bCertBytes)
	if err != nil {
		return nil, fmt.Errorf("无效的p7b信任根证书，证书解析失败, err[%v]", err)
	}
	return p7, nil
}

// ParseCertsFromP7Trust 解析 P7b 文件中所有证书对象，key 为证书的 CN。
func ParseCertsFromP7Trust(base64P7TrustCert string) (map[string]*sm2.Certificate, error) {
	p7, err := FormatPKCS7(base64P7TrustCert)
	if err != nil {
		return nil, err
	}
	certMap := make(map[string]*sm2.Certificate, len(p7.Certificates))
	for _, certObj := range p7.Certificates {
		certMap[certObj.Subject.CommonName] = certObj
	}
	return certMap, nil
}

// ParseP7TrustCertInfo 提取 p7b 信任链的简要信息：
// Cert1stName 取 Subject.CN == Issuer.CN 的自签根证书，
// Cert2stName 取由该根证书直接签发的第一张证书；
// 算法类型与有效期时间均取自证书列表的第 1 个元素，而非根证书对象。
func ParseP7TrustCertInfo(base64P7TrustCert string) (*p7bx.P7BCertInfo, error) {
	p7, err := FormatPKCS7(base64P7TrustCert)
	if err != nil {
		return nil, err
	}
	certs := p7.Certificates
	if len(certs) == 0 {
		return nil, errors.New("p7b证书解析失败,未发现证书")
	}

	p7bInfo := &p7bx.P7BCertInfo{}
	for _, certTmp := range certs {
		if certTmp.Subject.CommonName == certTmp.Issuer.CommonName {
			p7bInfo.Cert1stName = certTmp.Subject.CommonName
			break
		}
	}
	for _, certTmp := range certs {
		if p7bInfo.Cert1stName == certTmp.Issuer.CommonName {
			p7bInfo.Cert2stName = certTmp.Subject.CommonName
			break
		}
	}
	signAlg := certs[0].SignatureAlgorithm.String()
	switch {
	case strings.Contains(signAlg, "SM2"):
		p7bInfo.CertType = "ECC"
	case strings.Contains(signAlg, "RSA"):
		p7bInfo.CertType = "RSA"
	}
	p7bInfo.Cert1stStartTime = certs[0].NotBefore
	p7bInfo.Cert1stEndTime = certs[0].NotAfter
	return p7bInfo, nil
}

// IsTimeStampCert 判断签名证书是否为时间戳证书。
func IsTimeStampCert(certBytes []byte) (bool, error) {
	certificate, err := x509.ParseCertificate(certBytes)
	if err != nil {
		return false, fmt.Errorf("证书数据解析失败: %w", err)
	}
	for _, keyUsage := range certificate.ExtKeyUsage {
		if keyUsage == x509.ExtKeyUsageTimeStamping {
			return true, nil
		}
	}
	return false, nil
}

// GetCertSerial 获取证书序列号（十六进制），用于存入 token
func GetCertSerial(base64Cert string) (string, error) {
	certificate, err := ParseCertificate(base64Cert)
	if err != nil {
		return "", err
	}
	return certificate.SerialNumber.Text(16), nil
}

// GetCertOid 从证书扩展项获取 OID 值（优先 RSA OID，其次 SM2 OID）
func GetCertOid(base64Cert string) (string, error) {
	oid, err := ParseCertExtInfoExt(base64Cert, constantx.CertOid)
	if err == nil && len(oid) > 0 {
		return strings.Replace(oid, "\f", "", -1), nil
	}
	oid, err = ParseCertExtInfoExt(base64Cert, constantx.CertSm2Oid)
	if err != nil {
		return "", err
	}
	if len(oid) == 0 {
		return "", fmt.Errorf("证书数据解析失败,扩展项OID为空")
	}
	return strings.Replace(oid, "\f", "", -1), nil
}
