package pkcs5x

import (
	"bytes"
	"testing"
)

// TestPackDePackRoundTrip 表驱动覆盖对齐与非对齐长度。
func TestPackDePackRoundTrip(t *testing.T) {
	for _, c := range []struct {
		name     string
		data     []byte
		blockLen int
	}{
		{"empty", []byte{}, 8},
		{"short", []byte("a"), 16},
		{"exact-block", bytes.Repeat([]byte{0x41}, 16), 16},
		{"multi-block", bytes.Repeat([]byte("0123456789abcdef"), 3), 16},
		{"tdes-compat", []byte("payload"), 24},
	} {
		t.Run(c.name, func(t *testing.T) {
			packed, err := PackData(c.data, c.blockLen)
			if err != nil {
				t.Fatalf("PackData: %v", err)
			}
			if len(packed)%c.blockLen != 0 {
				t.Fatalf("填充后长度 %d 不是 %d 的整数倍", len(packed), c.blockLen)
			}
			if len(c.data) > 0 && len(packed) == len(c.data) && c.name == "exact-block" {
				t.Error("已对齐时也应补一整块")
			}
			got, err := DePackData(packed)
			if err != nil {
				t.Fatalf("DePackData: %v", err)
			}
			if !bytes.Equal(got, c.data) {
				t.Fatalf("往返不一致: got %q, want %q", got, c.data)
			}
		})
	}
}

// TestPackDataRejectsInvalidBlockLen 非法块长返回错误。
func TestPackDataRejectsInvalidBlockLen(t *testing.T) {
	for _, n := range []int{0, -1, -8} {
		if _, err := PackData([]byte("x"), n); err == nil {
			t.Errorf("blockLen=%d 应返回错误", n)
		}
	}
}

// TestDePackDataRejectsInvalidPadding 畸形填充返回错误而不是越界 panic。
func TestDePackDataRejectsInvalidPadding(t *testing.T) {
	cases := [][]byte{
		nil,
		{},
		{0x00},
		{0x01, 0x02, 0x09},       // 填充长度超过数据长度
		{0x01, 0x02, 0x02, 0x03}, // 填充字节不一致
	}
	for _, c := range cases {
		if _, err := DePackData(c); err == nil {
			t.Errorf("DePackData(% X) 应返回错误", c)
		}
	}
}
