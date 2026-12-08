package encodex

import (
	"bytes"
	"strings"
	"testing"
)

// TestBase64EncodeDecode 覆盖编解码往返与空输入错误路径。
func TestBase64EncodeDecode(t *testing.T) {
	for _, data := range [][]byte{
		{0x01},
		[]byte("abc"),  // 3 字节，无填充
		[]byte("abcd"), // 触发尾部填充
		bytes.Repeat([]byte{0xAB}, 1024),
	} {
		encoded, err := Base64Encode(data)
		if err != nil {
			t.Fatalf("Base64Encode(%d bytes): %v", len(data), err)
		}
		decoded, err := Base64Decode(encoded)
		if err != nil {
			t.Fatalf("Base64Decode: %v", err)
		}
		if !bytes.Equal(data, decoded) {
			t.Fatalf("往返不一致: len %d -> %d", len(data), len(decoded))
		}
	}
}

// TestBase64RejectsEmpty 空输入应返回错误而不是空串。
func TestBase64RejectsEmpty(t *testing.T) {
	if _, err := Base64Encode(nil); err == nil {
		t.Error("Base64Encode(nil) 应返回错误")
	}
	if _, err := Base64Encode([]byte{}); err == nil {
		t.Error("Base64Encode(空切片) 应返回错误")
	}
	if _, err := Base64Decode(""); err == nil {
		t.Error("Base64Decode(\"\") 应返回错误")
	}
	if _, err := Base64Decode("not-base64!!"); err == nil {
		t.Error("非法 Base64 应返回错误")
	}
}

// TestBase64EncodeStreamClose 验证流式编码器必须 Close，
// 否则末尾不足 3 字节的分组会丢失。
func TestBase64EncodeStreamClose(t *testing.T) {
	for _, data := range [][]byte{
		[]byte("a"), []byte("ab"), []byte("abc"), []byte("abcd"),
	} {
		got, err := base64EncodeStreamReByte(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("base64EncodeStreamReByte: %v", err)
		}
		want := Base64EncodeOrFatal(t, data)
		if got != want {
			t.Errorf("流式编码 %q: got %q, want %q", data, got, want)
		}
	}
}

// Base64EncodeOrFatal 是测试内的辅助函数。
func Base64EncodeOrFatal(t *testing.T, data []byte) string {
	t.Helper()
	s, err := Base64Encode(data)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestBase64DecoderStream 验证流式解码往返与非法输入错误。
func TestBase64DecoderStream(t *testing.T) {
	data := []byte("abcde-0123456789")
	encoded := Base64EncodeOrFatal(t, data)
	var out bytes.Buffer
	if err := Base64DecoderStream(strings.NewReader(encoded), &out); err != nil {
		t.Fatalf("Base64DecoderStream: %v", err)
	}
	if !bytes.Equal(data, out.Bytes()) {
		t.Fatalf("got %q, want %q", out.Bytes(), data)
	}
	var bad bytes.Buffer
	if err := Base64DecoderStream(strings.NewReader("!!!not-base64"), &bad); err == nil {
		t.Error("非法 Base64 流应返回错误")
	}
}

// TestConversionKey 验证逐字节异或与长度校验。
func TestConversionKey(t *testing.T) {
	small := []byte{0x01, 0x02, 0x03}
	big := []byte{0xFF, 0xFE, 0xFD, 0xFC}
	got, err := conversionKey(small, big)
	if err != nil {
		t.Fatalf("conversionKey: %v", err)
	}
	want := []byte{0xFE, 0xFC, 0xFE}
	if !bytes.Equal(got, want) {
		t.Fatalf("got % X, want % X", got, want)
	}
	if _, err := conversionKey([]byte{1, 2, 3, 4}, big[:3]); err == nil {
		t.Error("bigKey 短于 smallKey 时应返回错误而非越界 panic")
	}
	if got, err := conversionKey(nil, nil); err != nil || len(got) != 0 {
		t.Errorf("空输入应返回空结果: got %v, err %v", got, err)
	}
}
