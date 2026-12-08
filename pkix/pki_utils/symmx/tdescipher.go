package symmx

import (
	"crypto/cipher"
	"crypto/des"
	"fmt"

	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/constantx"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/pkcs5x"
)

// TDESEncrypt 用 keyBytes（24 字节）加密 plainBytes，mode 仅支持 ECB / CBC。
// CBC 下 iv 会被更新为本轮最后一块密文，供分块链式加密续接。
func TDESEncrypt(keyBytes []byte, plainBytes []byte, mode Mode, iv *[]byte, isPadding bool) ([]byte, error) {
	dealDataBytes := plainBytes
	if isPadding {
		// 兼容性约定：填充块长沿用 constantx.TDESBlock（24，即 3DES 密钥长度），
		// 而非 3DES 分组长度 8；改为 8 会使既有密文无法解密。
		packData, err := pkcs5x.PackData(plainBytes, constantx.TDESBlock)
		if err != nil {
			return nil, fmt.Errorf("data pkcs5Padding error, err[%v]", err)
		}
		dealDataBytes = packData
	}
	block, err := des.NewTripleDESCipher(keyBytes)
	if err != nil {
		return nil, fmt.Errorf("TDESCipher init fail, err[%v]", err)
	}
	// 标准库 CryptBlocks / NewCBCEncrypter 对非法长度直接 panic，此处先转为 error。
	if err := checkBlockParams(block.BlockSize(), len(dealDataBytes), mode, iv); err != nil {
		return nil, fmt.Errorf("TDESEncrypt: %w", err)
	}
	cipherData := make([]byte, len(dealDataBytes))
	switch mode {
	case ECB:
		NewECBEncrypter(block).CryptBlocks(cipherData, dealDataBytes)
	case CBC:
		cipher.NewCBCEncrypter(block, *iv).CryptBlocks(cipherData, dealDataBytes)
		// CBC 的 IV 长度必须等于分组长度(8)，不能取 TDESBlock(24，密钥长度)。
		*iv = cipherData[len(cipherData)-block.BlockSize():]
	default:
		return nil, fmt.Errorf("TDESEncrypt fail, unsupported mode:[%v]", mode)
	}
	return cipherData, nil
}

// TDESDecrypt 解密 cipherBytes；参数约束与 TDESEncrypt 对称。
// isPadding 为 true 时按同一填充约定去填充；CBC 下 iv 更新为最后一块密文。
func TDESDecrypt(keyBytes []byte, cipherBytes []byte, mode Mode, iv *[]byte, isPadding bool) ([]byte, error) {
	block, err := des.NewTripleDESCipher(keyBytes)
	if err != nil {
		return nil, fmt.Errorf("TDESCipher init fail, err[%v]", err)
	}
	if err := checkBlockParams(block.BlockSize(), len(cipherBytes), mode, iv); err != nil {
		return nil, fmt.Errorf("TDESDecrypt: %w", err)
	}
	plainDataBytes := make([]byte, len(cipherBytes))
	switch mode {
	case ECB:
		NewECBDecrypter(block).CryptBlocks(plainDataBytes, cipherBytes)
	case CBC:
		cipher.NewCBCDecrypter(block, *iv).CryptBlocks(plainDataBytes, cipherBytes)
		*iv = cipherBytes[len(cipherBytes)-block.BlockSize():]
	default:
		return nil, fmt.Errorf("TDESDecrypt fail, unsupported mode:[%v]", mode)
	}
	if isPadding {
		plainDataBytes, err = pkcs5x.DePackData(plainDataBytes)
		if err != nil {
			return nil, fmt.Errorf("TDESDecrypt dePackData error, err[%v]", err)
		}
	}
	return plainDataBytes, nil
}
