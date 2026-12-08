package constantx

import (
	"strings"
	"testing"
)

// TestSizeConstants 校验分块与分组长度常量。
func TestSizeConstants(t *testing.T) {
	if UnitMSize != 1<<20 {
		t.Fatalf("UnitMSize = %d, want %d", UnitMSize, 1<<20)
	}
	if SM4Block != 16 {
		t.Fatalf("SM4Block = %d, want 16", SM4Block)
	}
	if TDESBlock != 24 {
		t.Fatalf("TDESBlock = %d, want 24（既有填充约定）", TDESBlock)
	}
}

// TestAlgorithmIdentifiers 校验算法标识与「算法_模式」命名约定。
func TestAlgorithmIdentifiers(t *testing.T) {
	cases := []struct {
		value  string
		suffix string
	}{
		{Alg3DESECB, "ECB"}, {Alg3DESCBC, "CBC"},
		{AlgSM4ECB, "ECB"}, {AlgSM4CBC, "CBC"},
	}
	for _, c := range cases {
		if !strings.HasSuffix(c.value, c.suffix) {
			t.Errorf("算法标识 %q 未以 %q 结尾", c.value, c.suffix)
		}
	}
	if !strings.HasPrefix(Alg3DESECB, KeyAlg3DES) ||
		!strings.HasPrefix(AlgSM4CBC, KeyAlgSM4) {
		t.Error("算法标识前缀应与 KeyAlg* 一致")
	}
	if KeyAlgSM2 != "SM2" || KeyAlgSM4 != "SM4" || KeyAlgRSA != "RSA" {
		t.Error("KeyAlgSM2 / KeyAlgSM4 / KeyAlgRSA 取值不符合约定")
	}
}

// TestDeprecatedAliases 确认历史命名与规范命名取值一致，保证兼容别名有效。
func TestDeprecatedAliases(t *testing.T) {
	cases := []struct {
		old, name string
	}{
		{KeyAlgSm2, KeyAlgSM2},
		{KeyAlgSm4, KeyAlgSM4},
		{RSA, KeyAlgRSA},
	}
	for _, c := range cases {
		if c.old != c.name {
			t.Errorf("兼容别名 %q != 规范名 %q", c.old, c.name)
		}
	}
	if Sm4Block != SM4Block {
		t.Errorf("Sm4Block = %d, want %d", Sm4Block, SM4Block)
	}
}

// TestSymbolConstants 校验常用分隔符字面量。
func TestSymbolConstants(t *testing.T) {
	cases := map[string]string{
		Colon: ":", Comma: ",", And: "&", Question: "?", Eq: "=",
		Dot: ".", Underline: "_", VerticalBar: "|", RN: "\r\n",
		BackslashN: "\n", Slash: "/", Delimiter: ";", Wildcard: "*",
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("符号常量 %q 与预期 %q 不符", got, want)
		}
	}
	if len(RN) != 2 || len(SquareBracket) != 2 {
		t.Error("复合符号常量的长度不符合预期")
	}
}
