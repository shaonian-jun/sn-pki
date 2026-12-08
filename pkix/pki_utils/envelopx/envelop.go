// Package envelopx 是加解密的门面包：对称数据/文件加解密、数字信封（PKCS#7
// EnvelopedData）、公钥加密与私钥解密。
//
// 对称运算按 constantx.UnitMSize（1 MiB）分块，逐块调用 symmx；
// CBC 模式下 iv 在块间链式传递，只在最后一块做 PKCS#5 填充。
// 算法由 algType 字符串（如 "SM4_CBC"）指定，取值见 constantx。
package envelopx

import (
	"bufio"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"fmt"
	"io"
	"math/big"
	"os"
	"strings"

	"github.com/kang-sir/gmsm/sm2"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/certx"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/constantx"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/encodex"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/kmsx"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/pkcs7x"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/symmx"
	"github.com/shaonian-jun/sn-utils/utils/bytex"
	"github.com/shaonian-jun/sn-utils/utils/filex"
	"github.com/sirupsen/logrus"
)

// EnvelopEncrypt 生成数字信封并返回 Base64：按证书签名算法选择内容加密算法
// （SM2 证书 -> SM4-CBC，RSA 证书 -> 3DES-CBC），再交由 pkcs7x 构造
// EnvelopedData。不支持的签名算法直接返回错误。
func EnvelopEncrypt(base64Cert string, plainData []byte) (string, error) {
	certObj, err := certx.ParseCertificate(base64Cert)
	if err != nil {
		return "", err
	}
	envEncrypter := pkcs7x.EnvelopEncrypter{}
	signAlg := certObj.SignatureAlgorithm.String()
	switch {
	case strings.Contains(signAlg, constantx.KeyAlgSM2):
		envEncrypter.ContentEncryptionAlgorithm = pkcs7x.EncryptionAlgorithmSM4CBC
	case strings.Contains(signAlg, constantx.KeyAlgRSA):
		envEncrypter.ContentEncryptionAlgorithm = pkcs7x.EncryptionAlgorithmTripleDESCBC
	default:
		return "", fmt.Errorf("unsupported cert signAlg type %s", signAlg)
	}
	cipherBytes, err := envEncrypter.Encrypt(plainData, []*sm2.Certificate{certObj})
	if err != nil {
		return "", err
	}
	return encodex.Base64Encode(cipherBytes)
}

// EnvelopDecrypt 解开数字信封：envelopedData 为 Base64，priKey 为 Base64 私钥。
// 32 字节私钥按 SM2 标量 D 处理（公钥坐标留空，由 pkcs7x 解密时补齐），
// 其余按 RSA PKCS#1 私钥解析。
func EnvelopDecrypt(priKey string, base64Cert string, envelopedData string) ([]byte, error) {
	envelopedBytes, err := encodex.Base64Decode(envelopedData)
	if err != nil {
		return nil, err
	}
	envP7Obj, err := pkcs7x.Parse(envelopedBytes)
	if err != nil {
		return nil, fmt.Errorf("解析数字信封结构错误, err[%v]", err)
	}
	certObj, err := certx.ParseCertificate(base64Cert)
	if err != nil {
		return nil, err
	}
	priKeyBytes, err := encodex.Base64Decode(priKey)
	if err != nil {
		return nil, err
	}
	var priKeyObj crypto.PrivateKey
	if len(priKeyBytes) == 32 {
		pubKeyObj := sm2.PublicKey{Curve: sm2.P256Sm2()}
		priKeyObj = &sm2.PrivateKey{PublicKey: pubKeyObj, D: new(big.Int).SetBytes(priKeyBytes)}
	} else {
		priKeyObj, err = sm2.ParsePKCS1PrivateKey(priKeyBytes)
		if err != nil {
			return nil, fmt.Errorf("数字信封解密失败，RSA私钥转换错误, err[%v]", err)
		}
	}
	return envP7Obj.Decrypt(certObj, priKeyObj)
}

// modeFromAlgType 从「算法_模式」标识解析工作模式。
// 未知后缀返回 0（Mode 零值），由调用方的 switch default 分支统一报「不支持」错误。
func modeFromAlgType(algType string) symmx.Mode {
	switch {
	case strings.HasSuffix(algType, "ECB"):
		return symmx.ECB
	case strings.HasSuffix(algType, "CBC"):
		return symmx.CBC
	default:
		return 0
	}
}

// SymEncryptData 单次对称加密。algType 取 constantx 的 Alg* 常量，
// 末尾 "ECB" / "CBC" 决定工作模式；CBC 时 iv 长度须等于分组长度。
// isPadding 为 true 时做 PKCS#5 填充（多块调用时只应在最后一块置 true）。
// 注意：此处 iv 按值传入，函数内更新的链式 IV 不会回写给调用方；
// 需要跨块续接请使用 SymEncryptFile / SymDecryptFile。
func SymEncryptData(symKey []byte, plainData []byte, algType string, iv []byte, isPadding bool) ([]byte, error) {
	mode := modeFromAlgType(algType)
	switch algType {
	case constantx.Alg3DESECB, constantx.Alg3DESCBC:
		cipherBytes, err := symmx.TDESEncrypt(symKey, plainData, mode, &iv, isPadding)
		if err != nil {
			return nil, fmt.Errorf("TDESEncrypt加密失败[algType=%s], err[%v]", algType, err)
		}
		return cipherBytes, nil
	case constantx.AlgSM4ECB, constantx.AlgSM4CBC:
		cipherBytes, err := symmx.SM4Encrypt(symKey, plainData, mode, &iv, isPadding)
		if err != nil {
			return nil, fmt.Errorf("SM4Encrypt加密失败[algType=%s], err[%v]", algType, err)
		}
		return cipherBytes, nil
	default:
		return nil, fmt.Errorf("SymEncryptData fail, unsupported algType=[%s]", algType)
	}
}

// SymDecryptData 单次对称解密，参数语义与 SymEncryptData 对称。
// isPadding 为 true 时校验并移除填充；非法填充返回错误。
func SymDecryptData(symKey []byte, cipherData []byte, algType string, iv []byte, isPadding bool) ([]byte, error) {
	mode := modeFromAlgType(algType)
	switch algType {
	case constantx.Alg3DESECB, constantx.Alg3DESCBC:
		plainBytes, err := symmx.TDESDecrypt(symKey, cipherData, mode, &iv, isPadding)
		if err != nil {
			return nil, fmt.Errorf("TDESDecrypt解密失败[algType=%s], err[%v]", algType, err)
		}
		return plainBytes, nil
	case constantx.AlgSM4ECB, constantx.AlgSM4CBC:
		plainBytes, err := symmx.SM4Decrypt(symKey, cipherData, mode, &iv, isPadding)
		if err != nil {
			return nil, fmt.Errorf("SM4Decrypt解密失败[algType=%s], err[%v]", algType, err)
		}
		return plainBytes, nil
	default:
		return nil, fmt.Errorf("SymDecryptData fail, unsupported algType=[%s]", algType)
	}
}

// symFileTransform 按 algType 对单个数据块做加解密。
func symFileTransform(encrypt bool, symKey, data []byte, algType string, mode symmx.Mode, iv *[]byte, padding bool) ([]byte, error) {
	switch {
	case strings.HasPrefix(algType, constantx.KeyAlg3DES):
		if encrypt {
			return symmx.TDESEncrypt(symKey, data, mode, iv, padding)
		}
		return symmx.TDESDecrypt(symKey, data, mode, iv, padding)
	case strings.HasPrefix(algType, constantx.KeyAlgSM4):
		if encrypt {
			return symmx.SM4Encrypt(symKey, data, mode, iv, padding)
		}
		return symmx.SM4Decrypt(symKey, data, mode, iv, padding)
	default:
		return nil, fmt.Errorf("unsupported algType [%s]", algType)
	}
}

// symFileProcess 按 1MB 分块处理文件：非末块不做填充，末块做填充。
// CBC 模式下 iv 在块间由底层算法链式更新。
func symFileProcess(inFile, outFile string, symKey []byte, algType string, iv []byte, encrypt bool) error {
	src, err := os.Open(inFile)
	if err != nil {
		return fmt.Errorf("打开源文件[%s]失败: %w", inFile, err)
	}
	defer src.Close()
	if info, statErr := src.Stat(); statErr == nil {
		logrus.Infof("symFileProcess inFile=[%s], size=[%v]", inFile, filex.FormatFileSize(info.Size()))
	}

	dst, err := os.Create(outFile)
	if err != nil {
		return fmt.Errorf("创建目标文件[%s]失败: %w", outFile, err)
	}
	defer dst.Close()

	mode := modeFromAlgType(algType)

	reader := bufio.NewReader(src)
	writer := bufio.NewWriter(dst)
	var block []byte
	for {
		// 每次只补足到 1 MiB，使单个 bufio.Read 的短读不会破坏分块边界。
		buf := make([]byte, constantx.UnitMSize-len(block))
		n, readErr := reader.Read(buf)
		block = bytex.Combine(block, buf[:n])
		if readErr != nil && readErr != io.EOF {
			return fmt.Errorf("读取源文件[%s]失败: %w", inFile, readErr)
		}

		// 满 1 MiB 或读到 EOF 才处理一块；!full 表示这是末块，
		// 因此 padding 参数只在末块为 true，中间块保持原始数据长度。
		full := len(block) == constantx.UnitMSize
		if full || readErr == io.EOF {
			out, cryptErr := symFileTransform(encrypt, symKey, block, algType, mode, &iv, !full)
			if cryptErr != nil {
				return fmt.Errorf("文件分块处理失败[algType=%s]: %w", algType, cryptErr)
			}
			if _, writeErr := writer.Write(out); writeErr != nil {
				return fmt.Errorf("写入目标文件[%s]失败: %w", outFile, writeErr)
			}
			if flushErr := writer.Flush(); flushErr != nil {
				return fmt.Errorf("刷新目标文件[%s]失败: %w", outFile, flushErr)
			}
			block = nil
			if readErr == io.EOF && !full {
				break
			}
			continue
		}
	}
	return nil
}

// SymEncryptFile 以 1 MiB 分块加密 inFile 到 outFile。
// 仅末块填充；CBC 的 iv 在块间自动按上一块密文链式更新。
func SymEncryptFile(symKey []byte, inFile string, outFile string, algType string, iv []byte) error {
	return symFileProcess(inFile, outFile, symKey, algType, iv, true)
}

// SymDecryptFile 以 1 MiB 分块解密 inFile 到 outFile，须与加密端使用
// 相同的 algType 与初始 iv，且加密文件须由 SymEncryptFile 生成。
func SymDecryptFile(symKey []byte, inFile string, outFile string, algType string, iv []byte) error {
	return symFileProcess(inFile, outFile, symKey, algType, iv, false)
}

// PubKeyEncrypt 非对称加密，支持 RSA / SM2(ecdsa 或 sm2 公钥)。
func PubKeyEncrypt(pubKey any, plainData []byte) ([]byte, error) {
	switch key := pubKey.(type) {
	case *rsa.PublicKey:
		return rsa.EncryptPKCS1v15(rand.Reader, key, plainData)
	case *ecdsa.PublicKey:
		return sm2.Encrypt(&sm2.PublicKey{X: key.X, Y: key.Y, Curve: key.Curve}, plainData)
	case *sm2.PublicKey:
		return sm2.Encrypt(key, plainData)
	default:
		return nil, fmt.Errorf("unsupported pubKey type [%T]", pubKey)
	}
}

// PubKeyEncryptASN1 在 PubKeyEncrypt 之后把 SM2 密文 C1||C3||C2 重排编码为
// symmx.SM2Cipher 的 ASN.1 结构。
//
// 行为差异（既有约定）：仅当 pubKey 为 *ecdsa.PublicKey 时做 ASN.1 重排；
// *sm2.PublicKey 与 *rsa.PublicKey 直接返回原始密文。调用方需按公钥类型
// 选择对应的解密方式，否则会出现格式不匹配。
func PubKeyEncryptASN1(pubKey any, plainData []byte) ([]byte, error) {
	cipherBytes, err := PubKeyEncrypt(pubKey, plainData)
	if err != nil {
		return nil, err
	}
	if _, ok := pubKey.(*ecdsa.PublicKey); !ok {
		return cipherBytes, nil
	}
	// SM2 密文格式: 0x04 || C1(64) || C3(32) || C2(n)，至少 97 字节。
	if len(cipherBytes) < 97 || cipherBytes[0] != 0x04 {
		return nil, fmt.Errorf("invalid SM2 cipher data, length=%d", len(cipherBytes))
	}
	sm2Cipher := symmx.SM2Cipher{
		X: new(big.Int).SetBytes(cipherBytes[1:33]),
		Y: new(big.Int).SetBytes(cipherBytes[33:65]),
		H: cipherBytes[65:97],
		C: cipherBytes[97:],
	}
	asn1Bytes, err := asn1.Marshal(sm2Cipher)
	if err != nil {
		return nil, fmt.Errorf("SM2Cipher ASN.1 编码失败: %w", err)
	}
	return asn1Bytes, nil
}

// PubCertEncrypt 从证书取公钥加密数据，返回 Base64 密文。
// 证书公钥通常为 *ecdsa.PublicKey，因此会走 PubKeyEncryptASN1 的 ASN.1 重排分支。
func PubCertEncrypt(base64Cert string, plainData []byte) (string, error) {
	certObj, err := certx.ParseCertificate(base64Cert)
	if err != nil {
		return "", err
	}
	cipherBytes, err := PubKeyEncryptASN1(certObj.PublicKey, plainData)
	if err != nil {
		return "", err
	}
	return encodex.Base64Encode(cipherBytes)
}

// PriKeyDecrypt 用 Base64 的 SM2 私钥标量与公钥还原 sm2.PrivateKey 并解密。
// cipherValue 须为 SM2 原始 C1||C3||C2 密文；若来自 PubKeyEncryptASN1，
// 需先按 symmx.SM2Cipher 做 ASN.1 解码还原。
func PriKeyDecrypt(priKey, pubKey string, cipherValue []byte) ([]byte, error) {
	publicKey, err := kmsx.ConvertPublicKey(pubKey)
	if err != nil {
		return nil, fmt.Errorf("密钥转换对象失败: %w", err)
	}
	priKeyValue, err := encodex.Base64Decode(priKey)
	if err != nil {
		return nil, fmt.Errorf("私钥Base64解码失败: %w", err)
	}
	priKeyObj := &sm2.PrivateKey{
		PublicKey: *publicKey,
		D:         new(big.Int).SetBytes(priKeyValue),
	}
	return sm2.Decrypt(priKeyObj, cipherValue)
}
