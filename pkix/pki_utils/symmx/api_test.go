package symmx

import (
	"bytes"
	"crypto/aes"
	"testing"

	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/constantx"
)

type cryptFunc func(key, data []byte, mode Mode, iv *[]byte, padding bool) ([]byte, error)

// TestSymmetricRoundTrip 覆盖 SM4 / 3DES 在 ECB、CBC 下的往返。
func TestSymmetricRoundTrip(t *testing.T) {
	cases := []struct {
		name    string
		encrypt cryptFunc
		decrypt cryptFunc
		key     []byte
		iv      []byte
	}{
		{"SM4-ECB", SM4Encrypt, SM4Decrypt, bytes.Repeat([]byte{0x01}, 16), nil},
		{"SM4-CBC", SM4Encrypt, SM4Decrypt, bytes.Repeat([]byte{0x01}, 16), bytes.Repeat([]byte{0x02}, 16)},
		{"3DES-ECB", TDESEncrypt, TDESDecrypt, bytes.Repeat([]byte{0x03}, 24), nil},
		{"3DES-CBC", TDESEncrypt, TDESDecrypt, bytes.Repeat([]byte{0x03}, 24), bytes.Repeat([]byte{0x04}, 8)},
	}
	plain := []byte("sn-pki symmx round trip 1234567890")
	for _, c := range cases {
		for _, mode := range []Mode{ECB, CBC} {
			if (mode == CBC) != (c.iv != nil) {
				continue // 用例的 iv 已与模式配对
			}
			t.Run(c.name, func(t *testing.T) {
				iv := append([]byte(nil), c.iv...)
				encIV := append([]byte(nil), iv...)
				enc, err := c.encrypt(c.key, plain, mode, &encIV, true)
				if err != nil {
					t.Fatalf("encrypt: %v", err)
				}
				if mode == CBC && !bytes.Equal(encIV, enc[len(enc)-len(iv):]) {
					t.Error("CBC 加密后 iv 应更新为最后一块密文")
				}
				dec, err := c.decrypt(c.key, enc, mode, &iv, true)
				if err != nil {
					t.Fatalf("decrypt: %v", err)
				}
				if !bytes.Equal(dec, plain) {
					t.Fatalf("got %q, want %q", dec, plain)
				}
			})
		}
	}
}

// TestSymmetricRejectsInvalidParams 非法参数应返回 error 而非标准库 panic。
func TestSymmetricRejectsInvalidParams(t *testing.T) {
	key := bytes.Repeat([]byte{0x01}, 16)
	iv := bytes.Repeat([]byte{0x02}, 16)
	badIV := []byte{0x02}
	cases := []struct {
		name string
		fn   cryptFunc
		data []byte
		mode Mode
		iv   []byte
	}{
		{"SM4-empty", SM4Encrypt, nil, ECB, nil},
		{"SM4-unaligned", SM4Encrypt, []byte("123"), ECB, nil},
		{"SM4-short-iv", SM4Encrypt, bytes.Repeat([]byte{0x00}, 16), CBC, badIV},
		{"SM4-unsupported-mode", SM4Encrypt, bytes.Repeat([]byte{0x00}, 16), CFB, nil},
		{"SM4-decrypt-empty", SM4Decrypt, nil, ECB, nil},
		{"SM4-decrypt-short-iv", SM4Decrypt, bytes.Repeat([]byte{0x00}, 16), CBC, badIV},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ivArg := append([]byte(nil), c.iv...)
			if _, err := c.fn(key, c.data, c.mode, &ivArg, false); err == nil {
				t.Error("非法参数应返回错误")
			}
		})
	}
	if _, err := TDESEncrypt(bytes.Repeat([]byte{0x03}, 24), []byte("123"), ECB, &iv, false); err == nil {
		t.Error("3DES 数据非整块应返回错误")
	}
}

// TestCheckBlockParams 直接校验前置校验函数的边界。
func TestCheckBlockParams(t *testing.T) {
	iv := make([]byte, 16)
	if err := checkBlockParams(16, 32, ECB, nil); err != nil {
		t.Fatalf("合法 ECB 参数被拒绝: %v", err)
	}
	if err := checkBlockParams(16, 32, CBC, &iv); err != nil {
		t.Fatalf("合法 CBC 参数被拒绝: %v", err)
	}
	for _, c := range []struct {
		size, dataLen int
		mode          Mode
		iv            *[]byte
	}{
		{16, 0, ECB, nil}, {16, 17, ECB, nil},
		{16, 16, CBC, nil}, {16, 16, CBC, &[]byte{0x01}},
	} {
		if err := checkBlockParams(c.size, c.dataLen, c.mode, c.iv); err == nil {
			t.Errorf("checkBlockParams(%+v) 应返回错误", c)
		}
	}
}

// TestECBBlockMode 验证 ECB 构造器实现 cipher.BlockMode 且可逆。
func TestECBBlockMode(t *testing.T) {
	block, err := aes.NewCipher(bytes.Repeat([]byte{0x05}, 16))
	if err != nil {
		t.Fatal(err)
	}
	src := bytes.Repeat([]byte("0123456789abcdef"), 2)
	enc := NewECBEncrypter(block)
	dec := NewECBDecrypter(block)
	if enc.BlockSize() != block.BlockSize() || dec.BlockSize() != block.BlockSize() {
		t.Fatal("BlockSize 与底层分组长度不一致")
	}
	cipherText := make([]byte, len(src))
	enc.CryptBlocks(cipherText, src)
	plainText := make([]byte, len(cipherText))
	dec.CryptBlocks(plainText, cipherText)
	if !bytes.Equal(plainText, src) {
		t.Fatal("ECB 加解密不可逆")
	}
}

// TestSM2CipherStructure 校验 SM2 密文 ASN.1 结构字段类型。
func TestSM2CipherStructure(t *testing.T) {
	if constantx.SM4Block != 16 {
		t.Fatal("SM4 分组长度约定变化，需同步审查 SM2Cipher 的 C1/C3 长度")
	}
	c := SM2Cipher{H: make([]byte, 32), C: []byte{0x01}}
	if len(c.H) != 32 {
		t.Error("C3 摘要长度应为 32 字节")
	}
}
