package symmx

import (
	"crypto/cipher"
	"fmt"

	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/constantx"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/pkcs5x"

	"github.com/tjfoc/gmsm/sm4"
)

// SM4Encrypt 用 keyBytes（16 字节）加密 plainBytes，mode 仅支持 ECB / CBC。
// isPadding 为 true 时先按 SM4 分组长 16 做 PKCS#5 填充；
// CBC 下 iv 会被更新为本轮最后一块密文，供下一次分块加密续接。
func SM4Encrypt(keyBytes []byte, plainBytes []byte, mode Mode, iv *[]byte, isPadding bool) ([]byte, error) {
	dealDataBytes := plainBytes
	if isPadding {
		// 调用方按分块传入数据时，只在最后一块置 isPadding=true。
		packData, err := pkcs5x.PackData(plainBytes, constantx.SM4Block)
		if err != nil {
			return nil, fmt.Errorf("data pkcs5Padding error, err[%v]", err)
		}
		dealDataBytes = packData
	}
	block, err := sm4.NewCipher(keyBytes)
	if err != nil {
		return nil, fmt.Errorf("SM4Cipher init fail, err[%v]", err)
	}
	// 先校验数据长度与 IV，避免标准库 CryptBlocks / NewCBCEncrypter 直接 panic。
	if err := checkBlockParams(block.BlockSize(), len(dealDataBytes), mode, iv); err != nil {
		return nil, fmt.Errorf("SM4Encrypt: %w", err)
	}
	cipherData := make([]byte, len(dealDataBytes))
	switch mode {
	case ECB:
		NewECBEncrypter(block).CryptBlocks(cipherData, dealDataBytes)
	case CBC:
		cipher.NewCBCEncrypter(block, *iv).CryptBlocks(cipherData, dealDataBytes)
		// CBC 下一块的 IV 等于上一块密文，长度取 block.BlockSize()（SM4 为 16）。
		*iv = cipherData[len(cipherData)-block.BlockSize():]
	case CFB:
		blockMode := cipher.NewCFBEncrypter(block, *iv)
		blockMode.XORKeyStream(cipherData, dealDataBytes)

	case OFB:
		stream := cipher.NewOFB(block, *iv)
		stream.XORKeyStream(cipherData, dealDataBytes)

	case CTR:
		stream := cipher.NewCTR(block, *iv)
		stream.XORKeyStream(cipherData, dealDataBytes)
	default:
		return nil, fmt.Errorf("SM4Encrypt fail, unsupported mode:[%v]", mode)
	}
	return cipherData, nil
}

// SM4Decrypt 解密 cipherBytes；参数约束与 SM4Encrypt 对称。
// isPadding 为 true 时校验并移除 PKCS#5 填充，非法填充返回错误而非 panic。
// CBC 下 iv 更新为本轮最后一块「密文」（不是明文），须与加密端保持同序。
func SM4Decrypt(keyBytes []byte, cipherBytes []byte, mode Mode, iv *[]byte, isPadding bool) ([]byte, error) {
	block, err := sm4.NewCipher(keyBytes)
	if err != nil {
		return nil, fmt.Errorf("SM4Cipher init fail, err[%v]", err)
	}
	if err := checkBlockParams(block.BlockSize(), len(cipherBytes), mode, iv); err != nil {
		return nil, fmt.Errorf("SM4Decrypt: %w", err)
	}
	plainDataBytes := make([]byte, len(cipherBytes))
	switch mode {
	case ECB:
		NewECBDecrypter(block).CryptBlocks(plainDataBytes, cipherBytes)
	case CBC:
		cipher.NewCBCDecrypter(block, *iv).CryptBlocks(plainDataBytes, cipherBytes)
		*iv = cipherBytes[len(cipherBytes)-block.BlockSize():]
	case CFB:
		blockMode := cipher.NewCFBDecrypter(block, *iv)
		blockMode.XORKeyStream(plainDataBytes, cipherBytes)
	case OFB:
		stream := cipher.NewOFB(block, *iv)
		stream.XORKeyStream(plainDataBytes, cipherBytes)
	case CTR:
		stream := cipher.NewCTR(block, *iv)
		stream.XORKeyStream(plainDataBytes, cipherBytes)
	default:
		return nil, fmt.Errorf("SM4Decrypt fail, unsupported mode:[%v]", mode)
	}
	if isPadding {
		plainDataBytes, err = pkcs5x.DePackData(plainDataBytes)
		if err != nil {
			return nil, fmt.Errorf("SM4Decrypt dePackData error, err[%v]", err)
		}
	}
	return plainDataBytes, nil
}
