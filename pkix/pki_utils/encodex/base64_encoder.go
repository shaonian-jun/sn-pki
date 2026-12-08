// Package encodex 提供 Base64 编解码（含流式接口）与密钥逐字节异或派生。
//
// 流式编码务必显式关闭 encoder：base64.NewEncoder 会缓存不足 3 字节的
// 尾部数据，未 Close 会静默丢弃末尾字节。
package encodex

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"github.com/sirupsen/logrus"
)

// Base64Encode 对非空字节切片做标准 Base64 编码；空输入视为错误而非空串。
func Base64Encode(dataBytes []byte) (string, error) {
	if len(dataBytes) == 0 {
		return "", errors.New("base64Encode error, data len is zero")
	}
	return base64.StdEncoding.EncodeToString(dataBytes), nil
}

// Base64Decode 对非空字符串做标准 Base64 解码。
func Base64Decode(base64Str string) ([]byte, error) {
	if len(base64Str) == 0 {
		return nil, errors.New("invalid base64 string, data len is zero")
	}
	return base64.StdEncoding.DecodeString(base64Str)
}

// base64EncodeStreamReByte 将 reader 中的全部数据编码为 Base64 字符串。
func base64EncodeStreamReByte(reader io.Reader) (string, error) {
	var buf bytes.Buffer
	if err := base64EncodeStream(reader, &buf); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// base64EncodeStream 流式 Base64 编码。
// 必须调用 encoder.Close()，否则末尾不足 3 字节的分组不会被写出。
func base64EncodeStream(reader io.Reader, writer io.Writer) error {
	encoder := base64.NewEncoder(base64.StdEncoding, writer)
	// io.Copy 失败时仍要 Close，避免 encoder 持有的缓冲区资源泄漏；
	// 此时编码结果已无效，Close 的错误不必覆盖原始错误。
	copyLen, err := io.Copy(encoder, reader)
	if err != nil {
		_ = encoder.Close()
		return fmt.Errorf("base64EncodeStream copy error: %w", err)
	}
	// Close 负责冲刷末尾不足 3 字节的分组，其错误必须向上返回。
	if err := encoder.Close(); err != nil {
		return fmt.Errorf("base64EncodeStream close error: %w", err)
	}
	logrus.Debugf("base64Stream read total length %d", copyLen)
	return nil
}

// Base64DecoderStream 流式解码 Base64 数据并写入 writer。
func Base64DecoderStream(reader io.Reader, writer io.Writer) error {
	decoder := base64.NewDecoder(base64.StdEncoding, reader)
	if _, err := io.Copy(writer, decoder); err != nil {
		return fmt.Errorf("Base64DecoderStream error: %w", err)
	}
	return nil
}

// conversionKey 按 smallKey 长度逐字节异或；bigKey 不足时返回错误，避免越界 panic。
func conversionKey(smallKey []byte, bigKey []byte) ([]byte, error) {
	if len(bigKey) < len(smallKey) {
		return nil, fmt.Errorf("conversionKey: bigKey length %d < smallKey length %d", len(bigKey), len(smallKey))
	}
	newKey := make([]byte, len(smallKey))
	for i := range newKey {
		newKey[i] = smallKey[i] ^ bigKey[i]
	}
	return newKey, nil
}
