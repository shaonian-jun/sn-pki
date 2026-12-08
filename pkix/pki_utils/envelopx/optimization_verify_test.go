// 本文件是加解密、编码、填充、秘密共享与签名链路的回归测试，
// 覆盖优化修复涉及的往返一致性与非法输入不 panic 两类断言。

package envelopx

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"

	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/asymmx"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/constantx"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/encodex"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/pkcs5x"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/shamirx"
)

// TestSymDataRoundTrip 验证 SM4 / 3DES 在 ECB、CBC 下加密再解密可还原原文。
func TestSymDataRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		key  []byte
		iv   []byte
	}{
		{constantx.AlgSM4ECB, bytes.Repeat([]byte{0x01}, 16), nil},
		{constantx.AlgSM4CBC, bytes.Repeat([]byte{0x01}, 16), bytes.Repeat([]byte{0x02}, 16)},
		{constantx.Alg3DESECB, bytes.Repeat([]byte{0x01}, 24), nil},
		{constantx.Alg3DESCBC, bytes.Repeat([]byte{0x01}, 24), bytes.Repeat([]byte{0x02}, 8)},
	}
	plain := []byte("sn-pki symmetric round-trip: 1234567890")
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			enc, err := SymEncryptData(c.key, plain, c.name, c.iv, true)
			if err != nil {
				t.Fatalf("encrypt: %v", err)
			}
			dec, err := SymDecryptData(c.key, enc, c.name, c.iv, true)
			if err != nil {
				t.Fatalf("decrypt: %v", err)
			}
			if !bytes.Equal(plain, dec) {
				t.Fatalf("mismatch: got %q", dec)
			}
		})
	}
}

// TestSymFileRoundTrip 验证文件分块在 12KB、恰好 1 MiB、1 MiB+1 三种边界下往返一致。
func TestSymFileRoundTrip(t *testing.T) {
	for _, size := range []int{12345, constantx.UnitMSize, constantx.UnitMSize + 1} {
		dir := t.TempDir()
		in := filepath.Join(dir, "plain.bin")
		enc := filepath.Join(dir, "enc.bin")
		out := filepath.Join(dir, "out.bin")
		plain := bytes.Repeat([]byte("0123456789abcdef"), size/16+1)[:size]
		if err := os.WriteFile(in, plain, 0o600); err != nil {
			t.Fatal(err)
		}
		key := bytes.Repeat([]byte{0x03}, 16)
		iv := bytes.Repeat([]byte{0x04}, 16)
		if err := SymEncryptFile(key, in, enc, constantx.AlgSM4CBC, iv); err != nil {
			t.Fatalf("size=%d encrypt: %v", size, err)
		}
		if err := SymDecryptFile(key, enc, out, constantx.AlgSM4CBC, iv); err != nil {
			t.Fatalf("size=%d decrypt: %v", size, err)
		}
		got, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(plain, got) {
			t.Fatalf("size=%d mismatch: got %d bytes", size, len(got))
		}
	}
}

// TestBase64DecoderStream 验证流式 Base64 解码可完整还原数据（含非 3 倍数尾部）。
func TestBase64DecoderStream(t *testing.T) {
	data := []byte("abcde-0123456789")
	encoded, err := encodex.Base64Encode(data)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := encodex.Base64DecoderStream(bytes.NewBufferString(encoded), &out); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, out.Bytes()) {
		t.Fatalf("got %q, want %q", out.Bytes(), data)
	}
}

// TestPKCS5InvalidPadding 验证超长填充与填充字节不一致时返回错误，不发生越界。
func TestPKCS5InvalidPadding(t *testing.T) {
	if _, err := pkcs5x.DePackData([]byte{0x01, 0x02, 0x09}); err == nil {
		t.Fatal("expected error for oversized padding")
	}
	if _, err := pkcs5x.DePackData([]byte{0x01, 0x02, 0x02, 0x03}); err == nil {
		t.Fatal("expected error for inconsistent padding")
	}
}

// TestShamirRoundTrip 验证 3-of-5 门限还原，以及空分片/非法分片返回错误。
func TestShamirRoundTrip(t *testing.T) {
	raw := "sn-pki shamir secret 1234567890"
	shares, err := shamirx.Create(3, 5, raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := shamirx.Combine(shares[:3])
	if err != nil {
		t.Fatal(err)
	}
	if got != raw {
		t.Fatalf("got %q, want %q", got, raw)
	}
	if _, err := shamirx.Create(0, 5, raw); err == nil {
		t.Fatal("expected error for minimum=0")
	}
	if _, err := shamirx.Combine(nil); err == nil {
		t.Fatal("expected error for empty shares")
	}
	if _, err := shamirx.Combine([]string{shares[0], "invalid"}); err == nil {
		t.Fatal("expected error for invalid share")
	}
}

// TestRSASignVerify 验证 RSA 签名验签，以及未知摘要算法返回错误而非 panic。
func TestRSASignVerify(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	priKey, err := encodex.Base64Encode(x509.MarshalPKCS1PrivateKey(key))
	if err != nil {
		t.Fatal(err)
	}
	pubKey, err := encodex.Base64Encode(x509.MarshalPKCS1PublicKey(&key.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("rsa sign verify data")
	sign, err := asymmx.SignDataWithRSA(priKey, "SHA256", data)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := asymmx.VerifySignDataWithRSA(pubKey, data, sign, "SHA256")
	if err != nil || !ok {
		t.Fatalf("verify failed: ok=%v err=%v", ok, err)
	}
	if _, err := asymmx.SignDataWithRSA(priKey, "UNKNOWN", data); err == nil {
		t.Fatal("expected error for unsupported digestAlg (previously panicked)")
	}
}
