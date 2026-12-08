// 本文件验证 BER -> DER 转换的幂等性与截断输入的容错性：
// 合法 DER 应原样返回；畸形长度/标签必须返回错误而不是 panic。

package pkcs7x

import (
	"bytes"
	"testing"
)

// TestBer2DerIdempotent 验证合法 DER 输入经 ber2der 后字节保持不变。
func TestBer2DerIdempotent(t *testing.T) {
	// DER: SEQUENCE { INTEGER 1 }
	der := []byte{0x30, 0x03, 0x02, 0x01, 0x01}
	got, err := ber2der(der)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, der) {
		t.Fatalf("got % X, want % X", got, der)
	}
}

// TestBer2DerRejectsTruncatedInput 验证四类截断/畸形 BER 输入均返回错误。
func TestBer2DerRejectsTruncatedInput(t *testing.T) {
	// 长格式长度声明 2 字节，但实际不足，应返回错误而非 panic
	for _, input := range [][]byte{
		{0x30, 0x82, 0x01},
		{0x30, 0x81},
		{0x30},
		{0x1f, 0x80},
	} {
		if _, err := ber2der(input); err == nil {
			t.Fatalf("expected error for truncated input % X", input)
		}
	}
}
