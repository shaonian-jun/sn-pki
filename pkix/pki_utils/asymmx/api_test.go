package asymmx

import (
	"crypto"
	"testing"

	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/encodex"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/internal/testutilx"
)

// TestRSASignVerify 覆盖 RSA 签名验签、非法摘要算法与篡改数据。
func TestRSASignVerify(t *testing.T) {
	priKey, pubKey, err := testutilx.RSAPrivateKeyPKCS1()
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("sn-pki rsa sign data")
	for _, alg := range []string{"SHA1", "SHA256"} {
		t.Run(alg, func(t *testing.T) {
			sign, err := SignDataWithRSA(priKey, alg, data)
			if err != nil {
				t.Fatalf("SignDataWithRSA: %v", err)
			}
			ok, err := VerifySignDataWithRSA(pubKey, data, sign, alg)
			if err != nil || !ok {
				t.Fatalf("VerifySignDataWithRSA: ok=%v err=%v", ok, err)
			}
			if _, err := VerifySignDataWithRSA(pubKey, []byte("tampered"), sign, alg); err == nil {
				t.Error("篡改数据应验签失败")
			}
		})
	}
	if _, err := SignDataWithRSA(priKey, "UNKNOWN", data); err == nil {
		t.Error("未知摘要算法应返回错误而非 panic")
	}
	if _, err := VerifySignDataWithRSA(pubKey, data, "!!!", "SHA256"); err == nil {
		t.Error("非法签名值应返回错误")
	}
}

// TestP1SignDataRSA 覆盖 P1SignData 的 RSA 分支（私钥长度 > 32 字节）。
func TestP1SignDataRSA(t *testing.T) {
	priKey, pubKey, err := testutilx.RSAPrivateKeyPKCS1()
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("p1 sign data")
	sign, err := P1SignData(priKey, "", "SHA256", data)
	if err != nil {
		t.Fatalf("P1SignData: %v", err)
	}
	ok, err := VerifySignDataWithRSA(pubKey, data, sign, "SHA256")
	if err != nil || !ok {
		t.Fatalf("P1 签名验签失败: ok=%v err=%v", ok, err)
	}
	if _, err := P1SignData("!!!", "", "SHA256", data); err == nil {
		t.Error("非法私钥应返回错误")
	}
}

// TestSM2SignVerify 覆盖 SM2 签名验签与 65/64 字节公钥两种格式。
func TestSM2SignVerify(t *testing.T) {
	priKey, pubKey, err := testutilx.SM2KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("sn-pki sm2 sign data")
	sign, err := SignDataWithSm2(priKey, pubKey, data)
	if err != nil {
		t.Fatalf("SignDataWithSm2: %v", err)
	}
	if err := VerifySignDataWithSm2(pubKey, data, sign); err != nil {
		t.Fatalf("VerifySignDataWithSm2: %v", err)
	}
	if err := VerifySignDataWithSm2(pubKey, []byte("tampered"), sign); err == nil {
		t.Error("篡改数据应验签失败")
	}
	// 64 字节裸坐标公钥也应可用。
	pubDER, err := decode(pubKey)
	if err != nil {
		t.Fatal(err)
	}
	bare := encode(pubDER[1:])
	bareSign, err := SignDataWithSm2(priKey, bare, data)
	if err != nil {
		t.Fatalf("64 字节公钥签名: %v", err)
	}
	if err := VerifySignDataWithSm2(bare, data, bareSign); err != nil {
		t.Fatalf("64 字节公钥验签: %v", err)
	}
}

// TestSM2SignRejectsInvalid 非法密钥与签名返回错误。
func TestSM2SignRejectsInvalid(t *testing.T) {
	_, pubKey, err := testutilx.SM2KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignDataWithSm2("!!!", pubKey, []byte("x")); err == nil {
		t.Error("非法私钥 Base64 应返回错误")
	}
	if _, err := SignDataWithSm2(encode([]byte{1, 2, 3}), pubKey, []byte("x")); err == nil {
		t.Error("32 字节以外的 SM2 私钥应返回错误")
	}
	if err := VerifySignDataWithSm2(pubKey, []byte("x"), "!!!"); err == nil {
		t.Error("非法签名值应返回错误")
	}
	if _, err := parseSM2PublicKey([]byte{0x04, 0x01}); err == nil {
		t.Error("非法公钥长度应返回错误")
	}
	if _, err := parseSM2PublicKey(make([]byte, 65)); err == nil {
		t.Error("前缀非 0x04 应返回错误")
	}
}

// TestP1SignDataSM2 覆盖 P1SignData 的 SM2 分支：私钥只含标量，公钥取自证书。
func TestP1SignDataSM2(t *testing.T) {
	der, priv, _, err := testutilx.SM2Cert()
	if err != nil {
		t.Fatal(err)
	}
	certB64 := testutilx.Base64(der)
	priKey := encode(priv.D.FillBytes(make([]byte, 32)))
	data := []byte("p1 sm2 sign data")
	sign, err := P1SignData(priKey, certB64, "", data)
	if err != nil {
		t.Fatalf("P1SignData(SM2): %v", err)
	}
	if err := VerifyP1SignByData(certB64, data, sign, ""); err != nil {
		t.Fatalf("VerifyP1SignByData: %v", err)
	}
	if err := VerifyP1SignByData(certB64, []byte("tampered"), sign, ""); err == nil {
		t.Error("篡改数据应验签失败")
	}
	if err := VerifyP1SignByData("", data, sign, ""); err == nil {
		t.Error("非法证书应返回错误")
	}
}

// TestDigestData 覆盖摘要分派与非法算法。
func TestDigestData(t *testing.T) {
	data := []byte("digest")
	for _, c := range []struct {
		alg  string
		want crypto.Hash
	}{{"SHA1", crypto.SHA1}, {"SHA256", crypto.SHA256}} {
		gotAlg, sum, err := digestData(c.alg, data)
		if err != nil {
			t.Fatalf("digestData(%s): %v", c.alg, err)
		}
		if gotAlg != c.want {
			t.Errorf("算法标识 = %v, want %v", gotAlg, c.want)
		}
		if len(sum) != c.want.Size() {
			t.Errorf("摘要长度 = %d, want %d", len(sum), c.want.Size())
		}
	}
	if _, _, err := digestData("SM3", data); err == nil {
		t.Error("本包仅支持 SHA1/SHA256，SM3 应返回错误")
	}
}

// decode / encode 是测试内 Base64 辅助函数。
func decode(s string) ([]byte, error) { return encodex.Base64Decode(s) }

func encode(b []byte) string {
	s, err := encodex.Base64Encode(b)
	if err != nil {
		panic(err)
	}
	return s
}
