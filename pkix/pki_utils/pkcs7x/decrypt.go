// 本文件实现 EnvelopedData 与「签名带信封」结构的解密：
// 用接收方私钥解开内容加密密钥（CEK），再按内容算法解密正文。
// SM2 分支需先把 ASN.1 的 C1/C3/C2 结构还原为 0x04||C1||C3||C2 原始密文。

package pkcs7x

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/symmx"

	"github.com/kang-sir/gmsm/sm2"
	"github.com/tjfoc/gmsm/sm4"
)

// ErrUnsupportedAlgorithm tells you when our quick dev assumptions have failed
var ErrUnsupportedAlgorithm = errors.New("pkcs7: cannot decrypt data: only RSA, DES, DES-EDE3, AES-256-CBC and AES-128-GCM supported")

// ErrNotEncryptedContent is returned when attempting to Decrypt data that is not encrypted data
var ErrNotEncryptedContent = errors.New("pkcs7: content data is a decryptable data type")

// Decrypt 解密 EnvelopedData：按 cert 的签发者与序列号匹配 RecipientInfo，
// 用 pkey 解开 EncryptedKey 得到内容密钥，再解密 EncryptedContentInfo。
// pkey 仅支持 *rsa.PrivateKey 与 *sm2.PrivateKey，其余返回 ErrUnsupportedAlgorithm。
func (p7 *PKCS7) Decrypt(cert *sm2.Certificate, pkey crypto.PrivateKey) ([]byte, error) {
	data, ok := p7.raw.(envelopedData)
	if !ok {
		return nil, ErrNotEncryptedContent
	}
	recipient := selectRecipientForCertificate(data.RecipientInfos, cert)
	if recipient.EncryptedKey == nil {
		return nil, errors.New("pkcs7: no enveloped recipient for provided certificate")
	}
	switch pkey := pkey.(type) {
	case *rsa.PrivateKey:
		var contentKey []byte
		contentKey, err := rsa.DecryptPKCS1v15(rand.Reader, pkey, recipient.EncryptedKey)
		if err != nil {
			return nil, err
		}
		return data.EncryptedContentInfo.decrypt(contentKey)
	case *sm2.PrivateKey:
		// 做密文格式转换
		var sm2Cipher symmx.SM2Cipher
		if _, err := asn1.Unmarshal(recipient.EncryptedKey, &sm2Cipher); err != nil {
			return nil, errors.New("sm2Envelop decrypt fail, unsupported sm2Cipher format, cipher must is sequence format")
		}
		var cipherBytes = []byte{0x04}
		cipherBytes = append(cipherBytes, sm2Cipher.X.Bytes()...)
		cipherBytes = append(cipherBytes, sm2Cipher.Y.Bytes()...)
		cipherBytes = append(cipherBytes, sm2Cipher.H...)
		cipherBytes = append(cipherBytes, sm2Cipher.C...)

		var contentKey []byte
		contentKey, err := sm2.Decrypt(pkey, cipherBytes)
		if err != nil {
			return nil, err
		}
		return data.EncryptedContentInfo.decrypt(contentKey)

	}
	return nil, ErrUnsupportedAlgorithm
}

// DecryptJitSignEnv 解密「签名带信封」（SignedAndEnvelopedData）结构。
// 与 Decrypt 的差异：固定取第 1 个 RecipientInfo；SM2 分支解出的明文
// 前 32 字节是 SM3 摘要，需剥离后才返回原文；长度不足 32 时返回错误。
func (p7 *PKCS7) DecryptJitSignEnv(priKey crypto.PrivateKey) ([]byte, error) {
	signEnvData, ok := p7.raw.(signEnvelopedData)
	if !ok {
		return nil, ErrNotEncryptedContent
	}
	if len(signEnvData.RecipientInfos) == 0 {
		return nil, errors.New("pkcs7: no enveloped recipient for provided certificate")
	}
	recipient := signEnvData.RecipientInfos[0]
	/*selectRecipientForCertificate(signEnvData.RecipientInfos, cert)
	if recipient.EncryptedKey == nil {
		// 使用默认的接收者
		recipient = signEnvData.RecipientInfos[0]
	}*/
	switch priKey := priKey.(type) {
	case *rsa.PrivateKey:
		var contentKey []byte
		contentKey, err := rsa.DecryptPKCS1v15(rand.Reader, priKey, recipient.EncryptedKey)
		if err != nil {
			return nil, err
		}
		return signEnvData.EncryptedContentInfo.decrypt(contentKey)
	case *sm2.PrivateKey:
		// 做密文格式转换
		var sm2Cipher symmx.SM2Cipher
		if _, err := asn1.Unmarshal(recipient.EncryptedKey, &sm2Cipher); err != nil {
			return nil, errors.New("sm2Envelop decrypt fail, unsupported sm2Cipher format, cipher must is sequence format")
		}
		var cipherBytes = []byte{0x04}
		cipherBytes = append(cipherBytes, sm2Cipher.X.Bytes()...)
		cipherBytes = append(cipherBytes, sm2Cipher.Y.Bytes()...)
		cipherBytes = append(cipherBytes, sm2Cipher.H...)
		cipherBytes = append(cipherBytes, sm2Cipher.C...)

		var contentKey []byte
		contentKey, err := sm2.Decrypt(priKey, cipherBytes)
		if err != nil {
			return nil, err
		}
		plainData, err := signEnvData.EncryptedContentInfo.decryptWithPadding(contentKey, false)
		if err != nil {
			return nil, err
		}
		// 前 32 字节为 SM3 摘要，去掉后才是原文
		if len(plainData) < 32 {
			return nil, errors.New("pkcs7: decrypted content is shorter than SM3 digest")
		}
		return plainData[32:], nil
	}
	return nil, ErrUnsupportedAlgorithm
}

// DecryptUsingPSK decrypts encrypted data using caller provided
// pre-shared secret
func (p7 *PKCS7) DecryptUsingPSK(key []byte) ([]byte, error) {
	data, ok := p7.raw.(encryptedData)
	if !ok {
		return nil, ErrNotEncryptedContent
	}
	return data.EncryptedContentInfo.decrypt(key)
}

func (eci encryptedContentInfo) decryptWithPadding(key []byte, needUnpad bool) ([]byte, error) {
	alg := eci.ContentEncryptionAlgorithm.Algorithm
	if !alg.Equal(OIDEncryptionAlgorithmDESCBC) &&
		!alg.Equal(OIDEncryptionAlgorithmDESEDE3CBC) &&
		!alg.Equal(OIDEncryptionAlgorithmAES256CBC) &&
		!alg.Equal(OIDEncryptionAlgorithmAES128CBC) &&
		!alg.Equal(OIDEncryptionAlgorithmAES128GCM) &&
		!alg.Equal(OIDEncryptionAlgorithmAES256GCM) &&
		!alg.Equal(OIDEncryptionAlgorithmSM4) &&
		!alg.Equal(OIDEncryptionAlgorithmSM4CBC) {
		fmt.Printf("Unsupported Content Encryption Algorithm: %s\n", alg)
		return nil, ErrUnsupportedAlgorithm
	}

	// EncryptedContent can either be constructed of multple OCTET STRINGs
	// or _be_ a tagged OCTET STRING
	var cyphertext []byte
	if eci.EncryptedContent.IsCompound {
		// Complex case to concat all of the children OCTET STRINGs
		var buf bytes.Buffer
		cypherbytes := eci.EncryptedContent.Bytes
		for len(cypherbytes) > 0 {
			var part []byte
			rest, err := asn1.Unmarshal(cypherbytes, &part)
			if err != nil {
				return nil, fmt.Errorf("pkcs7: 解析分块密文失败: %w", err)
			}
			buf.Write(part)
			cypherbytes = rest
		}
		cyphertext = buf.Bytes()
	} else {
		// Simple case, the bytes _are_ the cyphertext
		cyphertext = eci.EncryptedContent.Bytes
	}

	var block cipher.Block
	var err error

	switch {
	case alg.Equal(OIDEncryptionAlgorithmDESCBC):
		block, err = des.NewCipher(key)
	case alg.Equal(OIDEncryptionAlgorithmDESEDE3CBC):
		block, err = des.NewTripleDESCipher(key)
	case alg.Equal(OIDEncryptionAlgorithmAES256CBC), alg.Equal(OIDEncryptionAlgorithmAES256GCM):
		fallthrough
	case alg.Equal(OIDEncryptionAlgorithmAES128GCM), alg.Equal(OIDEncryptionAlgorithmAES128CBC):
		block, err = aes.NewCipher(key)
	case alg.Equal(OIDEncryptionAlgorithmSM4) || alg.Equal(OIDEncryptionAlgorithmSM4CBC):
		block, err = sm4.NewCipher(key)
	}

	if err != nil {
		return nil, err
	}

	if alg.Equal(OIDEncryptionAlgorithmAES128GCM) || alg.Equal(OIDEncryptionAlgorithmAES256GCM) {
		params := aesGCMParameters{}
		paramBytes := eci.ContentEncryptionAlgorithm.Parameters.Bytes

		_, err := asn1.Unmarshal(paramBytes, &params)
		if err != nil {
			return nil, err
		}

		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}

		if len(params.Nonce) != gcm.NonceSize() {
			return nil, errors.New("pkcs7: encryption algorithm parameters are incorrect")
		}
		if params.ICVLen != gcm.Overhead() {
			return nil, errors.New("pkcs7: encryption algorithm parameters are incorrect")
		}

		plaintext, err := gcm.Open(nil, params.Nonce, cyphertext, nil)
		if err != nil {
			return nil, err
		}

		return plaintext, nil
	}

	iv := eci.ContentEncryptionAlgorithm.Parameters.Bytes
	ivLen := len(iv)
	var mode cipher.BlockMode
	if ivLen == 0 {
		mode = symmx.NewECBDecrypter(block)
	} else if ivLen == block.BlockSize() {
		mode = cipher.NewCBCDecrypter(block, iv)
	} else {
		return nil, errors.New("pkcs7: encryption algorithm parameters are malformed")
	}
	plaintext := make([]byte, len(cyphertext))
	mode.CryptBlocks(plaintext, cyphertext)
	if !needUnpad {
		return plaintext, nil
	}
	if plaintext, err = unpad(plaintext, mode.BlockSize()); err != nil {
		return nil, err
	}
	return plaintext, nil
}

//func (eci encryptedContentInfo) decrypt(key []byte) ([]byte, error) {
//	alg := eci.ContentEncryptionAlgorithm.Algorithm
//	if !alg.Equal(OIDEncryptionAlgorithmDESCBC) &&
//		!alg.Equal(OIDEncryptionAlgorithmDESEDE3CBC) &&
//		!alg.Equal(OIDEncryptionAlgorithmAES256CBC) &&
//		!alg.Equal(OIDEncryptionAlgorithmAES128CBC) &&
//		!alg.Equal(OIDEncryptionAlgorithmAES128GCM) &&
//		!alg.Equal(OIDEncryptionAlgorithmAES256GCM) &&
//		!alg.Equal(OIDEncryptionAlgorithmSM4CBC) {
//		logrus.Infof("Unsupported Content Encryption Algorithm: %s\n", alg)
//		return nil, ErrUnsupportedAlgorithm
//	}
//
//	// EncryptedContent can either be constructed of multple OCTET STRINGs
//	// or _be_ a tagged OCTET STRING
//	var cyphertext []byte
//	if eci.EncryptedContent.IsCompound {
//		// Complex case to concat all of the children OCTET STRINGs
//		var buf bytes.Buffer
//		cypherbytes := eci.EncryptedContent.Bytes
//		for {
//			var part []byte
//			cypherbytes, _ = asn1.Unmarshal(cypherbytes, &part)
//			buf.Write(part)
//			if cypherbytes == nil {
//				break
//			}
//		}
//		cyphertext = buf.Bytes()
//	} else {
//		// Simple case, the bytes _are_ the cyphertext
//		cyphertext = eci.EncryptedContent.Bytes
//	}
//
//	var block cipher.Block
//	var err error
//
//	switch {
//	case alg.Equal(OIDEncryptionAlgorithmDESCBC):
//		block, err = des.NewCipher(key)
//	case alg.Equal(OIDEncryptionAlgorithmDESEDE3CBC):
//		block, err = des.NewTripleDESCipher(key)
//	case alg.Equal(OIDEncryptionAlgorithmAES256CBC), alg.Equal(OIDEncryptionAlgorithmAES256GCM):
//		fallthrough
//	case alg.Equal(OIDEncryptionAlgorithmAES128GCM), alg.Equal(OIDEncryptionAlgorithmAES128CBC):
//		block, err = aes.NewCipher(key)
//	case alg.Equal(OIDEncryptionAlgorithmSM4CBC):
//		block, err = sm4.NewCipher(key)
//	}
//
//	if err != nil {
//		return nil, err
//	}
//
//	if alg.Equal(OIDEncryptionAlgorithmAES128GCM) || alg.Equal(OIDEncryptionAlgorithmAES256GCM) {
//		params := aesGCMParameters{}
//		paramBytes := eci.ContentEncryptionAlgorithm.Parameters.Bytes
//
//		_, err := asn1.Unmarshal(paramBytes, &params)
//		if err != nil {
//			return nil, err
//		}
//
//		gcm, err := cipher.NewGCM(block)
//		if err != nil {
//			return nil, err
//		}
//
//		if len(params.Nonce) != gcm.NonceSize() {
//			return nil, errors.New("pkcs7: encryption algorithm parameters are incorrect")
//		}
//		if params.ICVLen != gcm.Overhead() {
//			return nil, errors.New("pkcs7: encryption algorithm parameters are incorrect")
//		}
//
//		plaintext, err := gcm.Open(nil, params.Nonce, cyphertext, nil)
//		if err != nil {
//			return nil, err
//		}
//
//		return plaintext, nil
//	}
//
//	iv := eci.ContentEncryptionAlgorithm.Parameters.Bytes
//	if len(iv) != block.BlockSize() {
//		return nil, errors.New("pkcs7: encryption algorithm parameters are malformed")
//	}
//	mode := cipher.NewCBCDecrypter(block, iv)
//	plaintext := make([]byte, len(cyphertext))
//	mode.CryptBlocks(plaintext, cyphertext)
//	if plaintext, err = unpad(plaintext, mode.BlockSize()); err != nil {
//		return nil, err
//	}
//	return plaintext, nil
//}

func (eci encryptedContentInfo) decrypt(key []byte) ([]byte, error) {
	return eci.decryptWithPadding(key, true)
}

func unpad(data []byte, blocklen int) ([]byte, error) {
	if blocklen < 1 {
		return nil, fmt.Errorf("invalid blocklen %d", blocklen)
	}
	if len(data)%blocklen != 0 || len(data) == 0 {
		return nil, fmt.Errorf("invalid data len %d", len(data))
	}

	// the last byte is the length of padding
	padlen := int(data[len(data)-1])

	// check padding integrity, all bytes should be the same
	pad := data[len(data)-padlen:]
	for _, padbyte := range pad {
		if padbyte != byte(padlen) {
			return nil, errors.New("invalid padding")
		}
	}

	return data[:len(data)-padlen], nil
}

func selectRecipientForCertificate(recipients []recipientInfo, cert *sm2.Certificate) recipientInfo {
	for _, recp := range recipients {
		if isCertMatchForIssuerAndSerial(cert, recp.IssuerAndSerialNumber) {
			return recp
		}
	}
	return recipientInfo{}
}
