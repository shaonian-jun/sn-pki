package shamirx

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
)

// prime 在包初始化时固定，避免各函数重复赋值以及 nil 指针 panic。
var prime, _ = new(big.Int).SetString(DefaultPrimeStr, 10)

// random 返回 (0, prime-1) 区间内的随机数。
func random() (*big.Int, error) {
	bound := new(big.Int).Sub(prime, big.NewInt(1))
	result, err := rand.Int(rand.Reader, bound)
	if err != nil {
		return nil, fmt.Errorf("shamir: 生成随机数失败: %w", err)
	}
	return result, nil
}

// splitByteToInt 将字节序列切分为 256 位大整数，末片右补零。
func splitByteToInt(secret []byte) ([]*big.Int, error) {
	hexData := hex.EncodeToString(secret)
	count := int(math.Ceil(float64(len(hexData)) / 64.0))
	result := make([]*big.Int, count)
	for i := 0; i < count; i++ {
		chunk := hexData[i*64:]
		if len(chunk) > 64 {
			chunk = chunk[:64]
		}
		chunk += strings.Repeat("0", 64-len(chunk))
		value, ok := new(big.Int).SetString(chunk, 16)
		if !ok {
			return nil, fmt.Errorf("shamir: 无法解析第 %d 个分片", i)
		}
		result[i] = value
	}
	return result, nil
}

// mergeIntToByte 将大整数数组还原为字节序列，并去掉尾部补零。
func mergeIntToByte(secret []*big.Int) ([]byte, error) {
	var hexData strings.Builder
	for _, value := range secret {
		if value == nil {
			return nil, errors.New("shamir: 分片为空")
		}
		chunk := fmt.Sprintf("%x", value)
		if len(chunk) > 64 {
			return nil, fmt.Errorf("shamir: 分片长度超过64个十六进制字符: %d", len(chunk))
		}
		hexData.WriteString(strings.Repeat("0", 64-len(chunk)))
		hexData.WriteString(chunk)
	}
	result, err := hex.DecodeString(hexData.String())
	if err != nil {
		return nil, fmt.Errorf("shamir: 十六进制解码失败: %w", err)
	}
	return bytes.TrimRight(result, "\x00"), nil
}

// evaluatePolynomial 以逆序系数计算多项式在 value 处的值。
func evaluatePolynomial(polynomial []*big.Int, value *big.Int) *big.Int {
	last := len(polynomial) - 1
	result := new(big.Int).Set(polynomial[last])
	for s := last - 1; s >= 0; s-- {
		result.Mul(result, value)
		result.Add(result, polynomial[s])
		result.Mod(result, prime)
	}
	return result
}

// inNumbers 判断 value 是否在数组中。
func inNumbers(numbers []*big.Int, value *big.Int) bool {
	for _, n := range numbers {
		if n.Cmp(value) == 0 {
			return true
		}
	}
	return false
}

// toBase64 将 256 位大整数编码为固定 44 字符的 URL-safe Base64。
func toBase64(number *big.Int) string {
	return base64.URLEncoding.EncodeToString(number.FillBytes(make([]byte, 32)))
}

// fromBase64 解码 Base64 分片，失败时返回 -1。
func fromBase64(number string) *big.Int {
	bytedata, err := base64.URLEncoding.DecodeString(number)
	if err != nil {
		return big.NewInt(-1)
	}
	result, ok := new(big.Int).SetString(hex.EncodeToString(bytedata), 16)
	if !ok {
		return big.NewInt(-1)
	}
	return result
}

// modInverse 计算 number 在 prime 域上的乘法逆元。
func modInverse(number *big.Int) *big.Int {
	copy := new(big.Int).Set(number)
	copy.Mod(copy, prime)
	pcopy := new(big.Int).Set(prime)
	x := new(big.Int)
	y := new(big.Int)
	copy.GCD(x, y, pcopy, copy)
	result := new(big.Int).Set(prime)
	result.Add(result, y)
	result.Mod(result, prime)
	return result
}
