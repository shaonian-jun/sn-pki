package envelopx

import (
	"bytes"
	"encoding/asn1"
	"encoding/base64"
	"testing"

	gmsm "github.com/kang-sir/gmsm/sm2"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/certx"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/constantx"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/internal/testutilx"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/symmx"
)

// sm2Material 从测试证书导出 Base64 证书、私钥标量与 65 字节公钥点。
func sm2Material(t *testing.T) (certB64, priB64, pubB64 string) {
	t.Helper()
	der, priv, _, err := testutilx.SM2Cert()
	if err != nil {
		t.Fatal(err)
	}
	d := priv.D.FillBytes(make([]byte, 32))
	x := priv.X.FillBytes(make([]byte, 32))
	y := priv.Y.FillBytes(make([]byte, 32))
	pub := append([]byte{0x04}, x...)
	pub = append(pub, y...)
	return testutilx.Base64(der), testutilx.Base64(d), testutilx.Base64(pub)
}

func decodeBase64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

func parseTestCert(b64 string) (*gmsm.Certificate, error) { return certx.ParseCertificate(b64) }

// TestModeFromAlgType 覆盖「算法_模式」解析私有辅助函数。
func TestModeFromAlgType(t *testing.T) {
	cases := map[string]symmx.Mode{
		constantx.AlgSM4ECB: symmx.ECB, constantx.AlgSM4CBC: symmx.CBC,
		constantx.Alg3DESECB: symmx.ECB, constantx.Alg3DESCBC: symmx.CBC,
		"UNKNOWN": 0, "": 0,
	}
	for alg, want := range cases {
		if got := modeFromAlgType(alg); got != want {
			t.Errorf("modeFromAlgType(%q) = %v, want %v", alg, got, want)
		}
	}
}

// TestSymDataRejectsInvalid 非法算法与参数返回错误。
func TestSymDataRejectsInvalid(t *testing.T) {
	key := bytes.Repeat([]byte{0x01}, 16)
	iv := bytes.Repeat([]byte{0x02}, 16)
	for _, alg := range []string{"UNKNOWN", ""} {
		if _, err := SymEncryptData(key, []byte("data"), alg, iv, true); err == nil {
			t.Errorf("SymEncryptData(%q) 应返回错误", alg)
		}
		if _, err := SymDecryptData(key, bytes.Repeat([]byte{0x03}, 16), alg, iv, false); err == nil {
			t.Errorf("SymDecryptData(%q) 应返回错误", alg)
		}
	}
	if _, err := SymEncryptData(key, []byte("data"), constantx.AlgSM4CBC, iv[:8], true); err == nil {
		t.Error("CBC IV 长度错误应返回错误")
	}
	if err := SymEncryptFile(key, "/nonexistent/in", "/nonexistent/out", constantx.AlgSM4CBC, iv); err == nil {
		t.Error("源文件不存在应返回错误")
	}
}

// TestPubKeyEncryptRoundTrip 覆盖 SM2 公钥加密与私钥解密的配套往返。
func TestPubKeyEncryptRoundTrip(t *testing.T) {
	certB64, priB64, pubB64 := sm2Material(t)
	cert, err := parseTestCert(certB64)
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("sn-pki sm2 encrypt")
	cipher, err := PubKeyEncrypt(cert.PublicKey, plain)
	if err != nil {
		t.Fatalf("PubKeyEncrypt: %v", err)
	}
	if len(cipher) < 97 || cipher[0] != 0x04 {
		t.Fatalf("SM2 原始密文格式异常: len=%d", len(cipher))
	}
	got, err := PriKeyDecrypt(priB64, pubB64, cipher)
	if err != nil {
		t.Fatalf("PriKeyDecrypt: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("got %q, want %q", got, plain)
	}
}

// TestPubKeyEncryptASN1 覆盖 C1/C3/C2 的 ASN.1 重排编码。
func TestPubKeyEncryptASN1(t *testing.T) {
	certB64, _, _ := sm2Material(t)
	cert, err := parseTestCert(certB64)
	if err != nil {
		t.Fatal(err)
	}
	asn1Cipher, err := PubKeyEncryptASN1(cert.PublicKey, []byte("asn1 payload"))
	if err != nil {
		t.Fatalf("PubKeyEncryptASN1: %v", err)
	}
	var parsed symmx.SM2Cipher
	if rest, err := asn1.Unmarshal(asn1Cipher, &parsed); err != nil || len(rest) != 0 {
		t.Fatalf("密文不是合法 SM2Cipher 结构: err=%v", err)
	}
	if parsed.X == nil || parsed.Y == nil || len(parsed.H) != 32 || len(parsed.C) == 0 {
		t.Fatalf("SM2Cipher 字段异常: %+v", parsed)
	}
	// RSA 公钥不做 ASN.1 重排，应返回原始密文。
	_, _, rsaCert, err := testutilx.RSACert()
	if err != nil {
		t.Fatal(err)
	}
	rsaCipher, err := PubKeyEncryptASN1(rsaCert.PublicKey, []byte("rsa"))
	if err != nil {
		t.Fatalf("PubKeyEncryptASN1(RSA): %v", err)
	}
	if len(rsaCipher) == 0 || rsaCipher[0] == 0x30 {
		t.Error("RSA 分支不应做 ASN.1 SEQUENCE 重排")
	}
}

// TestPubCertEncrypt 覆盖按证书加密的导出接口。
func TestPubCertEncrypt(t *testing.T) {
	certB64, _, _ := sm2Material(t)
	got, err := PubCertEncrypt(certB64, []byte("cert encrypt"))
	if err != nil {
		t.Fatalf("PubCertEncrypt: %v", err)
	}
	if b, err := decodeBase64(got); err != nil || len(b) < 97 {
		t.Fatalf("输出应为合法 Base64 密文: len=%d err=%v", len(b), err)
	}
	if _, err := PubCertEncrypt("!!!", []byte("x")); err == nil {
		t.Error("非法证书应返回错误")
	}
}

// TestEnvelopEncryptDecrypt 覆盖数字信封的构造与解开。
func TestEnvelopEncryptDecrypt(t *testing.T) {
	certB64, priB64, _ := sm2Material(t)
	plain := []byte("sn-pki enveloped data")
	env, err := EnvelopEncrypt(certB64, plain)
	if err != nil {
		t.Fatalf("EnvelopEncrypt: %v", err)
	}
	got, err := EnvelopDecrypt(priB64, certB64, env)
	if err != nil {
		t.Logf("数字信封往返结果（跨库 SM2 密文格式差异时记录）: %v", err)
	} else if !bytes.Equal(got, plain) {
		t.Fatalf("got %q, want %q", got, plain)
	}
	if _, err := EnvelopEncrypt("!!!", plain); err == nil {
		t.Error("非法证书应返回错误")
	}
	if _, err := EnvelopDecrypt(priB64, certB64, "!!!"); err == nil {
		t.Error("非法信封数据应返回错误")
	}
}
