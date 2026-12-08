// Package symmx 提供分组密码底层封装：SM4 / 3DES 的 ECB、CBC 加解密，
// 标准库未内置的 ECB 工作模式，以及 SM2 密文的 ASN.1 结构。
//
// 加解密函数只处理一次调用传入的整块数据；按 constantx.UnitMSize 分块、
// 填充、Base64 与文件流处理由上层 envelopx 负责。
// CBC 模式的 iv 是指针：函数执行后会更新为本轮最后一块密文，
// 使调用方能在连续分块之间维持 CBC 链接。
package symmx

import (
	"fmt"
	"math/big"
)

// Mode 分组密码工作模式。SM4Encrypt / TDESEncrypt 当前只实现 ECB 与 CBC，
// 其余三种为保留枚举值，传入时会返回「unsupported mode」错误。
type Mode int

const (
	ECB Mode = 1 // 电子密码本：各块独立加密，不需要 IV
	CBC Mode = 2 // 密码块链接：IV 长度须等于分组长度
	CFB Mode = 3 // 密文反馈（保留，未实现）
	OFB Mode = 4 // 输出反馈（保留，未实现）
	CTR Mode = 5 // 计数器模式（保留，未实现）
)

// SM2Cipher 是 SM2 密文 C1||C3||C2 的 ASN.1 结构（GM/T 0009）：
// X、Y 为临时椭圆曲线点 C1 的两个坐标，H 为 32 字节摘要 C3，C 为密文 C2。
// 由 envelopx.PubCertEncrypt 与 pkcs7x 的加解密封装共用。
type SM2Cipher struct {
	X *big.Int // C1 的 X 坐标（32 字节）
	Y *big.Int // C1 的 Y 坐标（32 字节）
	H []byte   // C3，SM3 摘要，固定 32 字节
	C []byte   // C2，与明文等长的密文
}

// checkBlockParams 在调用 CryptBlocks / NewCBCEncrypter / NewCBCDecrypter 之前校验参数。
// 标准库在这些参数非法时直接 panic，此处统一转为 error 返回。
func checkBlockParams(blockSize, dataLen int, mode Mode, iv *[]byte) error {
	if dataLen == 0 || dataLen%blockSize != 0 {
		return fmt.Errorf("data length %d must be a positive multiple of block size %d", dataLen, blockSize)
	}
	if mode == CBC {
		ivLen := 0
		if iv != nil {
			ivLen = len(*iv)
		}
		if ivLen != blockSize {
			return fmt.Errorf("CBC iv length %d, want %d", ivLen, blockSize)
		}
	}
	return nil
}
