package kmsx

import (
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"

	gmsm "github.com/kang-sir/gmsm/sm2"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/constantx"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/internal/testutilx"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/pkcs10x"
)

// TestGenKeyPairRSA 覆盖 RSA 密钥对生成与非法长度。
func TestGenKeyPairRSA(t *testing.T) {
	for _, bits := range []int{1024, 2048} {
		pri, pub, err := GenKeyPair(constantx.KeyAlgRSA, bits)
		if err != nil {
			t.Fatalf("GenKeyPair(RSA,%d): %v", bits, err)
		}
		priDER, err := base64.StdEncoding.DecodeString(pri)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x509.ParsePKCS1PrivateKey(priDER); err != nil {
			t.Errorf("生成的私钥不是 PKCS#1: %v", err)
		}
		pubDER, err := base64.StdEncoding.DecodeString(pub)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x509.ParsePKCS1PublicKey(pubDER); err != nil {
			t.Errorf("生成的公钥不是 PKCS#1: %v", err)
		}
	}
	for _, bits := range []int{0, 512, 8192} {
		if _, _, err := GenKeyPair(constantx.KeyAlgRSA, bits); err == nil {
			t.Errorf("RSA 长度 %d 应返回错误", bits)
		}
	}
}

// TestGenKeyPairSM2 覆盖 SM2 密钥对格式：32 字节 D 与 65 字节 0x04||X||Y。
func TestGenKeyPairSM2(t *testing.T) {
	for _, keyType := range []string{"SM2", "sm2"} {
		pri, pub, err := GenKeyPair(keyType, 0)
		if err != nil {
			t.Fatalf("GenKeyPair(%s): %v", keyType, err)
		}
		priDER, err := base64.StdEncoding.DecodeString(pri)
		if err != nil || len(priDER) != 32 {
			t.Fatalf("SM2 私钥长度 = %d, err=%v", len(priDER), err)
		}
		pubDER, err := base64.StdEncoding.DecodeString(pub)
		if err != nil || len(pubDER) != 65 || pubDER[0] != 0x04 {
			t.Fatalf("SM2 公钥格式异常: len=%d, err=%v", len(pubDER), err)
		}
		if _, err := ConvertPublicKey(pub); err != nil {
			t.Errorf("生成的公钥无法被 ConvertPublicKey 解析: %v", err)
		}
	}
	if _, _, err := GenKeyPair("UNKNOWN", 2048); err == nil {
		t.Error("未知算法应返回错误")
	}
}

// TestGenP10RSA 覆盖 P10 生成与按类型解析。
func TestGenP10RSA(t *testing.T) {
	pri, pub, err := testutilx.RSAPrivateKeyPKCS1()
	if err != nil {
		t.Fatal(err)
	}
	dn := pkcs10x.DNAttributes{
		CommonName: "cn.example", Country: "CN", Organization: "Org",
		OrganizationalUnit: "OU", Province: "Beijing", Locality: "Haidian",
	}
	p10, err := GenP10(pri, pub, dn)
	if err != nil {
		t.Fatalf("GenP10: %v", err)
	}
	csrDER, err := base64.StdEncoding.DecodeString(p10)
	if err != nil {
		t.Fatal(err)
	}
	// GenP10 使用 kang-sir/gmsm/sm2 生成 CSR（不含 [0] attributes 字段），
	// 因此必须用同一套解析器验证；标准库 x509.ParseCertificateRequest 不兼容该格式。
	if _, err := gmsm.ParseCertificateRequest(csrDER); err != nil {
		t.Fatalf("生成的 CSR 无法解析: %v", err)
	}
	gotPub, err := ParseP10ByType(p10, 1)
	if err != nil || gotPub != pub {
		t.Errorf("ParseP10ByType(1) = %q, err=%v", gotPub, err)
	}
	gotDN, err := ParseP10ByType(p10, 2)
	if err != nil || !strings.Contains(gotDN, "cn.example") {
		t.Errorf("ParseP10ByType(2) = %q, err=%v", gotDN, err)
	}
	if _, err := ParseP10ByType(p10, 99); err == nil {
		t.Error("未知解析类型应返回错误")
	}
	if _, err := ParseP10ByType("!!!", 1); err == nil {
		t.Error("非法 P10 数据应返回错误")
	}
}

// TestGenP10SM2 覆盖 SM2 分支至少能生成可 Base64 解码的 CSR。
func TestGenP10SM2(t *testing.T) {
	pri, pub, err := testutilx.SM2KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	p10, err := GenP10(pri, pub, pkcs10x.DNAttributes{CommonName: "sm2.example"})
	if err != nil {
		t.Fatalf("GenP10(SM2): %v", err)
	}
	if _, err := base64.StdEncoding.DecodeString(p10); err != nil {
		t.Fatalf("P10 非合法 Base64: %v", err)
	}
}

// TestGenP10RejectsInvalidKeys 非法密钥返回错误。
func TestGenP10RejectsInvalidKeys(t *testing.T) {
	for _, pair := range [][2]string{{"!!!", "!!!"}, {"AA==", "AA=="}} {
		if _, err := GenP10(pair[0], pair[1], pkcs10x.DNAttributes{}); err == nil {
			t.Errorf("GenP10(%q) 应返回错误", pair[0])
		}
	}
}

// TestPKCS1PKCS8Conversion 覆盖两种私钥格式互转及历史别名。
func TestPKCS1PKCS8Conversion(t *testing.T) {
	pri, _, err := testutilx.RSAPrivateKeyPKCS1()
	if err != nil {
		t.Fatal(err)
	}
	p8, err := PKCS1RSAPrivateKeyToPKCS8(pri)
	if err != nil {
		t.Fatalf("PKCS1 -> PKCS8: %v", err)
	}
	back, err := PKCS8RSAPrivateKeyToPKCS1(p8)
	if err != nil {
		t.Fatalf("PKCS8 -> PKCS1: %v", err)
	}
	if back != pri {
		t.Fatal("转换往返后私钥不一致")
	}
	if v, err := Pkcs1RSAPriKey2Pkcs8(pri); err != nil || v != p8 {
		t.Errorf("历史别名 Pkcs1RSAPriKey2Pkcs8 不等价: %v", err)
	}
	if v, err := Pkcs8RSAPriKey2Pkcs1(p8); err != nil || v != pri {
		t.Errorf("历史别名 Pkcs8RSAPriKey2Pkcs1 不等价: %v", err)
	}
	if _, err := PKCS1RSAPrivateKeyToPKCS8("AA=="); err == nil {
		t.Error("非法 PKCS#1 私钥应返回错误")
	}
	if _, err := PKCS8RSAPrivateKeyToPKCS1("AA=="); err == nil {
		t.Error("非法 PKCS#8 私钥应返回错误")
	}
}

// TestConvertPublicKey 覆盖 65/64 字节公钥与非法输入。
func TestConvertPublicKey(t *testing.T) {
	_, pub, err := testutilx.SM2KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ConvertPublicKey(pub)
	if err != nil || key.X == nil || key.Y == nil {
		t.Fatalf("ConvertPublicKey: %v", err)
	}
	pubDER, err := base64.StdEncoding.DecodeString(pub)
	if err != nil {
		t.Fatal(err)
	}
	bare := base64.StdEncoding.EncodeToString(pubDER[1:])
	if _, err := ConvertPublicKey(bare); err != nil {
		t.Errorf("64 字节裸坐标公钥解析失败: %v", err)
	}
	for _, bad := range []string{"", "!!!", "AA==", base64.StdEncoding.EncodeToString(make([]byte, 65))} {
		if _, err := ConvertPublicKey(bad); err == nil {
			t.Errorf("非法公钥 %q 应返回错误", bad[:min(len(bad), 6)])
		}
	}
}

// TestSignExtVerify 覆盖基于全局密钥的快捷签名验签接口。
func TestSignExtVerify(t *testing.T) {
	pri, pub, err := testutilx.SM2KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	oldPri, oldPub := constantx.PriKeyValue, constantx.PubKeyValue
	constantx.PriKeyValue, constantx.PubKeyValue = pri, pub
	t.Cleanup(func() { constantx.PriKeyValue, constantx.PubKeyValue = oldPri, oldPub })

	sign := SignExt("hello")
	if sign == "" {
		t.Fatal("SignExt 返回空签名")
	}
	if !Verify("hello", sign) {
		t.Error("Verify 校验合法签名失败")
	}
	if !VerifyExt("hello", sign) {
		t.Error("VerifyExt 校验合法签名失败")
	}
	if Verify("hello", "!!!") {
		t.Error("非法签名应校验失败")
	}
	// Verify 会剥离空格，VerifyExt 不会，两者语义不同。
	if !Verify("hello ", sign) {
		t.Error("Verify 应剥离尾部空格后验签成功")
	}
	if VerifyExt("hello ", sign) {
		t.Error("VerifyExt 不应剥离空格")
	}
}

// TestFixed32Bytes 校验坐标左补零与非法输入。
func TestFixed32Bytes(t *testing.T) {
	if _, err := fixed32Bytes(nil); err == nil {
		t.Error("nil 坐标应返回错误")
	}
	if _, err := fixed32Bytes(new(big.Int).Lsh(big.NewInt(1), 256)); err == nil {
		t.Error("超过 32 字节的坐标应返回错误")
	}
	got, err := fixed32Bytes(big.NewInt(1))
	if err != nil || len(got) != 32 || got[31] != 1 {
		t.Errorf("fixed32Bytes(1) = % X, err=%v", got, err)
	}
}
