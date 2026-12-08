package shamirx

import (
	"math/big"
	"strings"
	"testing"
)

// TestCreateCombine 覆盖门限还原、分片格式与非法参数。
func TestCreateCombine(t *testing.T) {
	raw := "sn-pki threshold secret 1234567890"
	shares, err := Create(3, 5, raw)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(shares) != 5 {
		t.Fatalf("分片数 = %d, want 5", len(shares))
	}
	for i, s := range shares {
		if !IsValidShare(s) {
			t.Errorf("第 %d 个分片格式非法", i)
		}
	}
	for _, n := range []int{3, 4, 5} {
		got, err := Combine(shares[:n])
		if err != nil {
			t.Fatalf("Combine(%d): %v", n, err)
		}
		if got != raw {
			t.Fatalf("Combine(%d) = %q, want %q", n, got, raw)
		}
	}
}

// TestCreateRejectsInvalidArgs 非法门限参数返回错误。
func TestCreateRejectsInvalidArgs(t *testing.T) {
	for _, c := range []struct{ minimum, shares int }{
		{0, 5}, {1, 0}, {-1, 3}, {6, 5},
	} {
		if _, err := Create(c.minimum, c.shares, "secret"); err == nil {
			t.Errorf("Create(%d, %d) 应返回错误", c.minimum, c.shares)
		}
	}
	if _, err := Create(2, 3, ""); err == nil {
		t.Error("空密钥应返回错误")
	}
}

// TestCombineRejectsInvalidShares 非法分片返回错误而不是 panic。
func TestCombineRejectsInvalidShares(t *testing.T) {
	shares, err := Create(2, 3, "secret")
	if err != nil {
		t.Fatal(err)
	}
	cases := [][]string{
		nil,
		{},
		{"invalid"},
		{shares[0], "invalid"},
		{shares[0], shares[1][:88] + shares[1]}, // 长度不一致
	}
	for _, c := range cases {
		if _, err := Combine(c); err == nil {
			t.Errorf("Combine(%v) 应返回错误", c)
		}
	}
}

// TestIsValidShare 校验 88 字符分组与数值范围。
func TestIsValidShare(t *testing.T) {
	shares, err := Create(2, 3, "x")
	if err != nil {
		t.Fatal(err)
	}
	if !IsValidShare(shares[0]) {
		t.Error("合法分片被判为非法")
	}
	for _, bad := range []string{"", "abc", strings.Repeat("A", 87), strings.Repeat("!", 88)} {
		if IsValidShare(bad) {
			t.Errorf("非法分片 %q 被判为合法", bad[:min(len(bad), 8)])
		}
	}
}

// TestIntByteHelpers 校验 256 位整数分片与重组辅助函数。
func TestIntByteHelpers(t *testing.T) {
	data := []byte("0123456789abcdefABCDEF0123456789abcdef0123456789abc") // 跨两个 32 字节块
	parts, err := splitByteToInt(data)
	if err != nil {
		t.Fatalf("splitByteToInt: %v", err)
	}
	if len(parts) < 2 {
		t.Fatalf("期望至少 2 个整数块, got %d", len(parts))
	}
	merged, err := mergeIntToByte(parts)
	if err != nil {
		t.Fatalf("mergeIntToByte: %v", err)
	}
	if string(merged) != string(data) {
		t.Fatalf("往返不一致: got %q, want %q", merged, data)
	}
	if _, err := mergeIntToByte([]*big.Int{nil}); err == nil {
		t.Error("nil 分片应返回错误")
	}
	if _, err := mergeIntToByte([]*big.Int{new(big.Int).Lsh(big.NewInt(1), 300)}); err == nil {
		t.Error("超过 64 位十六进制字符的分片应返回错误")
	}
}

// TestBase64IntegerEncoding 校验大整数与 44 字符 Base64 的互逆。
func TestBase64IntegerEncoding(t *testing.T) {
	for _, v := range []*big.Int{big.NewInt(0), big.NewInt(1), new(big.Int).Lsh(big.NewInt(1), 255)} {
		encoded := toBase64(v)
		if len(encoded) != 44 {
			t.Fatalf("编码长度 = %d, want 44", len(encoded))
		}
		if got := fromBase64(encoded); got.Cmp(v) != 0 {
			t.Fatalf("fromBase64 = %s, want %s", got, v)
		}
	}
	if fromBase64("!!!").Sign() >= 0 {
		t.Error("非法 Base64 应返回负值哨兵")
	}
}

// TestPolynomialHelpers 校验多项式求值、去重与模逆。
func TestPolynomialHelpers(t *testing.T) {
	poly := []*big.Int{big.NewInt(7), big.NewInt(3), big.NewInt(2)} // 2x^2 + 3x + 7
	if got := evaluatePolynomial(poly, big.NewInt(5)); got.Cmp(big.NewInt(72)) != 0 {
		t.Fatalf("evaluatePolynomial = %s, want 72", got)
	}
	if !inNumbers([]*big.Int{big.NewInt(1), big.NewInt(2)}, big.NewInt(2)) {
		t.Error("inNumbers 未命中")
	}
	inv := modInverse(big.NewInt(3))
	if new(big.Int).Mul(inv, big.NewInt(3)).Mod(new(big.Int).Mul(inv, big.NewInt(3)), prime).Cmp(big.NewInt(1)) != 0 {
		t.Error("模逆不满足 3 * inv ≡ 1 (mod prime)")
	}
	if prime == nil || prime.Sign() <= 0 {
		t.Fatal("prime 应在包初始化时完成解析")
	}
}
