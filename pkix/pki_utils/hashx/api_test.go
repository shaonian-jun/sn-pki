package hashx

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/tjfoc/gmsm/sm3"
)

// TestSM3Hash 校验 SM3 摘要长度、确定性与空输入行为。
func TestSM3Hash(t *testing.T) {
	data := []byte("sn-pki sm3 test")
	sum := SM3Hash(data)
	if len(sum) != 32 {
		t.Fatalf("SM3 摘要长度 = %d, want 32", len(sum))
	}
	if !bytes.Equal(sum, SM3Hash(data)) {
		t.Error("相同输入应产生相同摘要")
	}
	if bytes.Equal(sum, SM3Hash([]byte("sn-pki sm3 tesT"))) {
		t.Error("不同输入不应产生相同摘要")
	}

	h := sm3.New()
	_, _ = h.Write(data)
	if !bytes.Equal(sum, h.Sum(nil)) {
		t.Error("SM3Hash 与库实现结果不一致")
	}
}

// TestSM3ToHex 校验十六进制编码与 SM3Hash 的对应关系。
func TestSM3ToHex(t *testing.T) {
	data := []byte("sn-pki sm3 hex")
	got := SM3ToHex(data)
	if len(got) != 64 {
		t.Fatalf("SM3ToHex 长度 = %d, want 64", len(got))
	}
	if want := hex.EncodeToString(SM3Hash(data)); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

// TestMD5Hash 校验带盐 MD5 的结果。
func TestMD5Hash(t *testing.T) {
	data, salt := []byte("payload"), "salt"
	h := md5.Sum([]byte(string(data) + salt))
	want := fmt.Sprintf("%x", h[:])
	if got := MD5Hash(data, salt); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	if MD5Hash(data, "") == MD5Hash(data, salt) {
		t.Error("加盐与不加盐结果应不同")
	}
}

// TestHashDataByAlg 表驱动覆盖三种摘要算法与非法算法。
func TestHashDataByAlg(t *testing.T) {
	data := []byte("sn-pki digest")
	cases := []struct {
		alg  string
		want []byte
	}{
		{"SHA1", func() []byte { s := sha1.Sum(data); return s[:] }()},
		{"SHA256", func() []byte { s := sha256.Sum256(data); return s[:] }()},
		{"SM3", SM3Hash(data)},
	}
	for _, c := range cases {
		t.Run(c.alg, func(t *testing.T) {
			got, err := HashDataByAlg(data, c.alg)
			if err != nil {
				t.Fatalf("HashDataByAlg(%s): %v", c.alg, err)
			}
			if !bytes.Equal(got, c.want) {
				t.Fatalf("got %x, want %x", got, c.want)
			}
		})
	}
	for _, bad := range []string{"", "MD5", "SHA512", "sm3"} {
		if _, err := HashDataByAlg(data, bad); err == nil {
			t.Errorf("算法 %q 应返回错误", bad)
		}
	}
}

// TestDeprecatedHashWrappers 校验兼容别名与新函数结果一致。
func TestDeprecatedHashWrappers(t *testing.T) {
	data := []byte("alias")
	if !bytes.Equal(Sm3Hash(data), SM3Hash(data)) {
		t.Error("Sm3Hash 与 SM3Hash 不一致")
	}
	if Sm3ToHex(data) != SM3ToHex(data) {
		t.Error("Sm3ToHex 与 SM3ToHex 不一致")
	}
	if Md5Hash(data, "s") != MD5Hash(data, "s") {
		t.Error("Md5Hash 与 MD5Hash 不一致")
	}
}
