package certbasex

import (
	"fmt"
	"strings"
	"testing"

	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/encodex"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/internal/testutilx"
)

// TestParseCertificate 验证 Base64 DER 证书可被解析，且关键字段正确。
func TestParseCertificate(t *testing.T) {
	der, _, _, err := testutilx.SM2Cert()
	if err != nil {
		t.Fatalf("构造测试证书失败: %v", err)
	}
	cert, err := ParseCertificate(testutilx.Base64(der))
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if cert.Subject.CommonName != "sn-pki-test-sm2-root" {
		t.Fatalf("Subject.CN = %q", cert.Subject.CommonName)
	}
	if cert.SerialNumber.Int64() != 20261208 {
		t.Fatalf("SerialNumber = %s", cert.SerialNumber)
	}
}

// TestParseCertificateRejectsInvalid 非法输入返回错误。
func TestParseCertificateRejectsInvalid(t *testing.T) {
	for _, in := range []string{"", "!!!not-base64", "AAAA", "AA=="} {
		if _, err := ParseCertificate(in); err == nil {
			t.Errorf("ParseCertificate(%q) 应返回错误", in)
		}
	}
}

// TestParseCertBaseInfo 覆盖 parseType 数字编号协议的全部主要分支。
func TestParseCertBaseInfo(t *testing.T) {
	der, _, cert, err := testutilx.SM2Cert()
	if err != nil {
		t.Fatal(err)
	}
	b64 := testutilx.Base64(der)
	cases := []struct {
		parseType int
		want      string
	}{
		{1, fmt.Sprintf("%d", cert.Version)},
		{2, fmt.Sprintf("%x", cert.SerialNumber.Bytes())},
		{8, cert.Issuer.CommonName},
		{13, "CN"},
		{14, "sn-pki-test"},
		{17, "sn-pki-test-sm2-root"},
		{20, cert.Issuer.String()},
		{21, cert.Subject.String()},
	}
	for _, c := range cases {
		got, err := ParseCertBaseInfo(b64, c.parseType)
		if err != nil {
			t.Errorf("parseType=%d: %v", c.parseType, err)
			continue
		}
		if got != c.want {
			t.Errorf("parseType=%d: got %q, want %q", c.parseType, got, c.want)
		}
	}

	// 时间字段格式只需非空且可解析。
	for _, typ := range []int{11, 12, 16, 18} {
		if _, err := ParseCertBaseInfo(b64, typ); err != nil {
			t.Errorf("parseType=%d: %v", typ, err)
		}
	}

	// 签名算法字符串与算法类型。
	if got, err := ParseCertBaseInfo(b64, 3); err != nil || !strings.Contains(got, "SM2") {
		t.Errorf("parseType=3: got %q, err %v", got, err)
	}
	if got, err := ParseCertBaseInfo(b64, 31); err != nil || got != "ECC" {
		t.Errorf("parseType=31: got %q, err %v", got, err)
	}

	// 公钥应为 65 字节未压缩点的 Base64。
	pubStr, err := ParseCertBaseInfo(b64, 30)
	if err != nil {
		t.Fatalf("parseType=30: %v", err)
	}
	pub, err := encodex.Base64Decode(pubStr)
	if err != nil || len(pub) != 65 || pub[0] != 0x04 {
		t.Errorf("公钥编码异常: len=%d, err=%v", len(pub), err)
	}
}

// TestParseCertBaseInfoRejectsUnknownType 未知编号返回错误。
func TestParseCertBaseInfoRejectsUnknownType(t *testing.T) {
	der, _, _, err := testutilx.SM2Cert()
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range []int{0, 4, 99, -1} {
		if _, err := ParseCertBaseInfo(testutilx.Base64(der), typ); err == nil {
			t.Errorf("parseType=%d 应返回错误", typ)
		}
	}
}

// TestFirstOrEmpty 校验空切片防护。
func TestFirstOrEmpty(t *testing.T) {
	if got := firstOrEmpty(nil); got != "" {
		t.Errorf("nil 应返回空串, got %q", got)
	}
	if got := firstOrEmpty([]string{"a", "b"}); got != "a" {
		t.Errorf("got %q, want a", got)
	}
}

// TestMarshalPublicKey 覆盖 ECDSA / RSA / 未知类型三种分支。
func TestMarshalPublicKey(t *testing.T) {
	sm2DER, _, sm2Cert, err := testutilx.SM2Cert()
	if err != nil {
		t.Fatal(err)
	}
	_ = sm2DER
	pub, err := marshalPublicKey(sm2Cert.PublicKey)
	if err != nil {
		t.Fatalf("marshalPublicKey(SM2): %v", err)
	}
	if len(pub) != 65 || pub[0] != 0x04 {
		t.Fatalf("SM2 公钥编码长度 = %d, want 65", len(pub))
	}

	rsaDER, _, rsaCert, err := testutilx.RSACert()
	if err != nil {
		t.Fatal(err)
	}
	_ = rsaDER
	rsaPub, err := marshalPublicKey(rsaCert.PublicKey)
	if err != nil || len(rsaPub) == 0 {
		t.Fatalf("marshalPublicKey(RSA): len=%d, err=%v", len(rsaPub), err)
	}
	if _, err := marshalPublicKey("not-a-key"); err == nil {
		t.Error("未知公钥类型应返回错误")
	}
}
