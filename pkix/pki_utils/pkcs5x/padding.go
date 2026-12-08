// Package pkcs5x 实现分组密码使用的 PKCS#5 / PKCS#7 填充与去填充。
//
// 填充值等于补充的字节数；数据已对齐时仍补足一整块，以保证去填充可判定。
// 去填充必须先完整校验长度与每个填充字节，否则畸形密文会造成切片越界。
package pkcs5x

import (
	"errors"
	"fmt"

	"github.com/shaonian-jun/sn-utils/utils/bytex"
)

// PackData 按 blockLen 对数据做 PKCS#5/PKCS#7 填充。
func PackData(oriData []byte, blockLen int) ([]byte, error) {
	if blockLen <= 0 {
		return nil, fmt.Errorf("PackData error, invalid blockLen %d", blockLen)
	}
	// 填充长度落在 1..blockLen：数据已对齐时仍补一整块，
	// 使去填充时末字节总能无歧义地表示填充长度。
	fillNum := blockLen - len(oriData)%blockLen
	fillBytes := make([]byte, fillNum)
	for i := range fillBytes {
		fillBytes[i] = byte(fillNum)
	}
	return bytex.Combine(oriData, fillBytes), nil
}

// DePackData 校验并移除填充。
// 原实现未校验填充值，非法填充会导致 packData[:len-fillNum] 产生负数索引并 panic。
func DePackData(packData []byte) ([]byte, error) {
	packDataLen := len(packData)
	if packDataLen == 0 {
		return nil, errors.New("DePackData error, empty data")
	}
	fillNum := int(packData[packDataLen-1])
	if fillNum <= 0 || fillNum > packDataLen {
		return nil, fmt.Errorf("DePackData error, invalid padding length %d", fillNum)
	}
	// 逐字节核对全部填充字节，仅校验末字节会放过畸形填充。
	for _, b := range packData[packDataLen-fillNum:] {
		if int(b) != fillNum {
			return nil, errors.New("DePackData error, inconsistent padding bytes")
		}
	}
	return packData[:packDataLen-fillNum], nil
}
