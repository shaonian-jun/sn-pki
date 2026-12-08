package certx

import (
	"crypto/x509/pkix"
	"errors"
	"fmt"

	"github.com/shaonian-jun/sn-utils/utils/datex"

	"github.com/tjfoc/gmsm/x509"
)

// CRLInfo 是 CRL 的简要信息，时间字段为格式化后的字符串。
// RevokedCertsMap 的 key 由 fmt.Sprintf("%x", SerialNumber.Bytes()) 生成，
// 必须与 ValidateCert 中待验证证书序列号的格式化方式一致才能命中。
type CRLInfo struct {
	ThisUpdate      string            // 本次 CRL 更新时间
	NextUpdate      string            // 下次 CRL 更新时间
	RevokedCertsMap map[string]string // 注销证书序列号 -> 注销时间
}

// VerifyCRL 校验 CRL 的签发者签名：从 CRL 的 Issuer CN 在 P7b 信任根中
// 找到父证书，再调用 CheckCRLSignature 验签；验签失败返回错误而非 false,nil。
func VerifyCRL(crlBytes []byte, p7TrustCert string) (bool, error) {
	// 解析CRL
	if len(crlBytes) == 0 {
		return false, errors.New("crlBytes data len is zero")
	}
	crlObj, err := x509.ParseCRL(crlBytes)
	if err != nil {
		return false, fmt.Errorf("parse CertificateList from crlBytes error, err[%v]", err)
	}
	// 获取CRL的CN项
	subjectRDNSeq := crlObj.TBSCertList.Issuer
	issuerSubject := new(pkix.Name)
	issuerSubject.FillFromRDNSequence(&subjectRDNSeq)
	issuerName := issuerSubject.CommonName

	// 解析P7Trust文件
	certMap, err := ParseCertsFromP7Trust(p7TrustCert)
	if err != nil {
		return false, fmt.Errorf("parse Certificates from p7TrustCert error, err[%v]", err)
	}

	// 寻找父证书
	if fatherCert, ok := certMap[issuerName]; ok {
		if err := fatherCert.CheckCRLSignature(crlObj); err != nil {
			return false, fmt.Errorf("CRL签名验证失败, err[%v]", err)
		}
	} else {
		return false, fmt.Errorf("根证书与CRL不匹配，未发现[%s]父证书", issuerName)
	}
	return true, nil
}

// ParseCRLInfo 解析 CRL 的更新时间与注销清单，不校验 CRL 签名。
// 需要验证 CRL 本身可信时，应先调用 VerifyCRL。
func ParseCRLInfo(crlBytes []byte) (CRLInfo, error) {
	var crlInfo CRLInfo
	if len(crlBytes) == 0 {
		return crlInfo, errors.New("crlBytes data len is zero")
	}
	crlObj, err := x509.ParseCRL(crlBytes)
	if err != nil {
		return crlInfo, fmt.Errorf("parse CertificateList from crlBytes error, err[%v]", err)
	}

	thisUpdateTime := datex.FormatDateTime(crlObj.TBSCertList.ThisUpdate)
	nextUpdateTime := datex.FormatDateTime(crlObj.TBSCertList.NextUpdate)
	revokedCerts := crlObj.TBSCertList.RevokedCertificates
	revokedCertMap := make(map[string]string, len(revokedCerts))
	for _, revokedCert := range revokedCerts {
		serialNum := fmt.Sprintf("%x", revokedCert.SerialNumber.Bytes())
		revokedCertMap[serialNum] = datex.FormatDateTime(revokedCert.RevocationTime)
	}
	return CRLInfo{
		ThisUpdate:      thisUpdateTime,
		NextUpdate:      nextUpdateTime,
		RevokedCertsMap: revokedCertMap}, nil
}
