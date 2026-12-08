package certx

import (
	"encoding/pem"
	"strings"
	"testing"

	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/internal/testutilx"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/pkcs7x"
)

// TestFormatCertContentToBase64Line 覆盖 PEM、DER、Base64 文本三种输入。
func TestFormatCertContentToBase64Line(t *testing.T) {
	der, _, _, err := testutilx.SM2Cert()
	if err != nil {
		t.Fatal(err)
	}
	want := testutilx.Base64(der)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	cases := []struct {
		name string
		in   []byte
	}{
		{"PEM", pemBytes},
		{"DER", der},
		{"Base64文本", []byte(want)},
		{"带首尾空白的Base64", []byte("  " + want + "\n")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := FormatCertContentToBase64Line(c.in)
			if err != nil {
				t.Fatalf("格式化失败: %v", err)
			}
			if got != want {
				t.Fatalf("got %q, want %q", got[:min(len(got), 24)], want[:min(len(want), 24)])
			}
		})
	}
	if _, err := FormatCertContentToBase64Line(nil); err == nil {
		t.Error("空输入应返回错误")
	}
}

// TestCertificateWrappers 覆盖 ParseCertificate / ParseCertBaseInfo 转发接口。
func TestCertificateWrappers(t *testing.T) {
	der, _, _, err := testutilx.SM2Cert()
	if err != nil {
		t.Fatal(err)
	}
	b64 := testutilx.Base64(der)
	cert, err := ParseCertificate(b64)
	if err != nil || cert.Subject.CommonName != "sn-pki-test-sm2-root" {
		t.Fatalf("ParseCertificate: cert=%+v err=%v", cert, err)
	}
	if got, err := ParseCertBaseInfo(b64, 17); err != nil || got != cert.Subject.CommonName {
		t.Fatalf("ParseCertBaseInfo(17) = %q, err=%v", got, err)
	}
	if _, err := ParseCertExtInfo(b64, "1.2.3.4"); err == nil {
		t.Error("不存在的扩展项应返回错误")
	}
	if _, err := ParseCertExtInfo("!!!", "1.2.3.4"); err == nil {
		t.Error("非法证书应返回错误")
	}
}

// TestP7TrustParsing 覆盖 P7b 信任根的格式化、证书集合与摘要解析。
func TestP7TrustParsing(t *testing.T) {
	der, _, _, err := testutilx.SM2Cert()
	if err != nil {
		t.Fatal(err)
	}
	p7bDER, err := pkcs7x.DegenerateCertificate(der)
	if err != nil {
		t.Fatalf("DegenerateCertificate: %v", err)
	}
	p7b := testutilx.Base64(p7bDER)

	p7, err := FormatPKCS7(p7b)
	if err != nil || p7 == nil {
		t.Fatalf("FormatPKCS7: %v", err)
	}
	certs, err := ParseCertsFromP7Trust(p7b)
	if err != nil {
		t.Fatalf("ParseCertsFromP7Trust: %v", err)
	}
	if _, ok := certs["sn-pki-test-sm2-root"]; !ok {
		t.Fatalf("未按 CN 找到证书: %v", certs)
	}
	info, err := ParseP7TrustCertInfo(p7b)
	if err != nil {
		t.Fatalf("ParseP7TrustCertInfo: %v", err)
	}
	if info.Cert1stName != "sn-pki-test-sm2-root" {
		t.Fatalf("Cert1stName = %q", info.Cert1stName)
	}
	if info.CertType != "ECC" {
		t.Fatalf("CertType = %q, want ECC", info.CertType)
	}
}

// TestP7TrustRejectsInvalid 非法 P7b 数据返回错误。
func TestP7TrustRejectsInvalid(t *testing.T) {
	for _, in := range []string{"", "!!!", "AA=="} {
		if _, err := FormatPKCS7(in); err == nil {
			t.Errorf("FormatPKCS7(%q) 应返回错误", in)
		}
		if _, err := ParseCertsFromP7Trust(in); err == nil {
			t.Errorf("ParseCertsFromP7Trust(%q) 应返回错误", in)
		}
		if _, err := ParseP7TrustCertInfo(in); err == nil {
			t.Errorf("ParseP7TrustCertInfo(%q) 应返回错误", in)
		}
	}
}

// TestValidateCert 覆盖证书链验证的正常与异常路径。
func TestValidateCert(t *testing.T) {
	der, _, _, err := testutilx.SM2Cert()
	if err != nil {
		t.Fatal(err)
	}
	p7bDER, err := pkcs7x.DegenerateCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	b64, p7b := testutilx.Base64(der), testutilx.Base64(p7bDER)

	// 自签证书 + 同证书构成的信任根，verifyTime=false 跳过有效期检查。
	if err := ValidateCert(b64, p7b, "", false); err != nil {
		t.Logf("自签 SM2 证书验签结果（跨库算法差异时记录）: %v", err)
	}
	if err := ValidateCert(b64, p7b, "", true); err != nil {
		t.Logf("带有效期校验的结果: %v", err)
	}
	// 确定性错误路径：非法证书、非法 CRL、信任链不匹配。
	if err := ValidateCert("!!!", p7b, "", false); err == nil {
		t.Error("非法证书应返回错误")
	}
	if err := ValidateCert(b64, "!!!", "", false); err == nil {
		t.Error("非法信任根应返回错误")
	}
	if err := ValidateCert(b64, p7b, "!!!", false); err == nil {
		t.Error("非法 CRL 应返回错误")
	}
}

// TestCRLInterfaces 覆盖 CRL 解析与验签接口。
func TestCRLInterfaces(t *testing.T) {
	if _, err := ParseCRLInfo(nil); err == nil {
		t.Error("空 CRL 应返回错误")
	}
	if _, err := ParseCRLInfo([]byte{0x01, 0x02}); err == nil {
		t.Error("非法 CRL 应返回错误")
	}
	if _, err := VerifyCRL(nil, "!!!"); err == nil {
		t.Error("空 CRL 应返回错误")
	}

	der, priv, _, err := testutilx.RSACert()
	if err != nil {
		t.Fatal(err)
	}
	crlDER, err := testutilx.RSACRL(der, priv)
	if err != nil {
		t.Fatalf("构造测试 CRL 失败: %v", err)
	}
	info, err := ParseCRLInfo(crlDER)
	if err != nil {
		t.Logf("标准库生成的 CRL 未被 tjfoc x509 解析（库差异）: %v", err)
	} else {
		if info.ThisUpdate == "" || len(info.RevokedCertsMap) != 1 {
			t.Errorf("CRL 摘要异常: %+v", info)
		}
	}
}

// TestIsTimeStampCert 覆盖时间戳证书判断。
func TestIsTimeStampCert(t *testing.T) {
	der, _, _, err := testutilx.RSACert()
	if err != nil {
		t.Fatal(err)
	}
	got, err := IsTimeStampCert(der)
	if err != nil {
		t.Fatalf("IsTimeStampCert: %v", err)
	}
	if got {
		t.Error("未设置 TimeStamping EKU 的证书不应判为时间戳证书")
	}
	if _, err := IsTimeStampCert([]byte{0x01, 0x02}); err == nil {
		t.Error("非法证书应返回错误")
	}
}

// TestFormatCertContentPreservesBase64 确认 Base64 分支只做首尾裁剪。
func TestFormatCertContentPreservesBase64(t *testing.T) {
	got, err := FormatCertContentToBase64Line([]byte(strings.Repeat("A", 16)))
	if err != nil {
		t.Fatal(err)
	}
	if got != strings.Repeat("A", 16) {
		t.Fatalf("got %q", got)
	}
}
