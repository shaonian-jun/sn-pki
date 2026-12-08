package kmsx

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/kang-sir/gmsm/sm2"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/constantx"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/encodex"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/pkcs10x"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/pkcs7x"
	"github.com/shaonian-jun/sn-utils/utils/bytex"
)

// pkcs8 是 PKCS#8 PrivateKeyInfo 的最小 ASN.1 结构，
// 用于 RSA 私钥 PKCS#1 <-> PKCS#8 的封装转换（PrivateKey 字段原样存放 PKCS#1 字节）。
type pkcs8 struct {
	Version    int
	Algo       pkix.AlgorithmIdentifier
	PrivateKey []byte
}

// fixed32Bytes 将大整数左补零为固定 32 字节，避免 copy 出现负索引导致 panic。
func fixed32Bytes(v *big.Int) ([]byte, error) {
	if v == nil {
		return nil, errors.New("SM2坐标为空")
	}
	b := v.Bytes()
	if len(b) > 32 {
		return nil, fmt.Errorf("SM2坐标长度超过32字节: %d", len(b))
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out, nil
}

// GenKeyPair 生成密钥对，返回 (Base64 私钥, Base64 公钥, error)。
// RSA：keyLength 仅允许 1024/2048/3072/4096，编码为 PKCS#1。
// SM2：私钥为 32 字节标量 D，公钥为 0x04||X(32)||Y(32) 共 65 字节；
// 生成的点须在 P256Sm2 曲线上，最多重试 100 次，否则返回错误。
// keyType 取 constantx 的 KeyAlgSm2 / RSA，大小写不敏感（SM2 分支）。
func GenKeyPair(keyType string, keyLength int) (string, string, error) {
	if constantx.KeyAlgRSA == keyType && (keyLength == 1024 || keyLength == 2048 || keyLength == 3072 || keyLength == 4096) {
		key, err := rsa.GenerateKey(rand.Reader, keyLength)
		if err != nil {
			return "", "", fmt.Errorf("生成RSA密钥对失败: %w", err)
		}
		priKey, err := encodex.Base64Encode(x509.MarshalPKCS1PrivateKey(key))
		if err != nil {
			return "", "", err
		}
		pubKey, err := encodex.Base64Encode(x509.MarshalPKCS1PublicKey(&key.PublicKey))
		if err != nil {
			return "", "", err
		}
		return priKey, pubKey, nil
	}

	if strings.EqualFold(constantx.KeyAlgSM2, keyType) {
		var key *sm2.PrivateKey
		for attempt := 0; attempt < 100; attempt++ {
			candidate, err := sm2.GenerateKey()
			if err != nil {
				return "", "", fmt.Errorf("生成SM2密钥对失败: %w", err)
			}
			if candidate.IsOnCurve(candidate.X, candidate.Y) {
				key = candidate
				break
			}
		}
		if key == nil {
			return "", "", errors.New("生成SM2密钥对失败：连续100次生成的点不在曲线上")
		}
		dB, err := fixed32Bytes(key.D)
		if err != nil {
			return "", "", err
		}
		xB, err := fixed32Bytes(key.X)
		if err != nil {
			return "", "", err
		}
		yB, err := fixed32Bytes(key.Y)
		if err != nil {
			return "", "", err
		}
		pubKeyBytes := bytex.Combine([]byte{0x04}, xB, yB)
		priKey, err := encodex.Base64Encode(dB)
		if err != nil {
			return "", "", err
		}
		pubKey, err := encodex.Base64Encode(pubKeyBytes)
		if err != nil {
			return "", "", err
		}
		return priKey, pubKey, nil
	}

	return "", "", fmt.Errorf("创建密钥对失败,参数错误,keyType=%s,keyLength=%d", keyType, keyLength)
}

// GenP10 生成 P10（CSR）证书请求并返回 Base64。
// 私钥按长度分派：32 字节 => SM2(SM2WithSM3)，否则 => RSA(SHA1WithRSA)。
// SM2 公钥支持 65 字节（带 0x04 前缀）与 64 字节裸坐标两种格式。
// DN 项由 pkcs10x.X509Name.ToRDNSequence() 做 ASN.1 编码。
func GenP10(priKey string, pubKey string, dnAttributes pkcs10x.DNAttributes) (string, error) {
	priKeyBytes, err := encodex.Base64Decode(priKey)
	if err != nil {
		return "", fmt.Errorf("私钥Base64解码错误: %w", err)
	}
	pubKeyBytes, err := encodex.Base64Decode(pubKey)
	if err != nil {
		return "", fmt.Errorf("公钥Base64解码错误: %w", err)
	}

	certReq := new(sm2.CertificateRequest)
	var priKeyObj crypto.Signer
	if len(priKeyBytes) == 32 {
		certReq.SignatureAlgorithm = sm2.SM2WithSM3
		var xBytes, yBytes []byte
		switch len(pubKeyBytes) {
		case 65:
			xBytes, yBytes = pubKeyBytes[1:33], pubKeyBytes[33:]
		case 64:
			xBytes, yBytes = pubKeyBytes[:32], pubKeyBytes[32:]
		default:
			return "", fmt.Errorf("SM2错误的公钥长度 %d", len(pubKeyBytes))
		}
		pubKeyObj := sm2.PublicKey{
			Curve: sm2.P256Sm2(),
			X:     new(big.Int).SetBytes(xBytes),
			Y:     new(big.Int).SetBytes(yBytes),
		}
		priKeyObj = &sm2.PrivateKey{PublicKey: pubKeyObj, D: new(big.Int).SetBytes(priKeyBytes)}
	} else {
		priKeyObj, err = sm2.ParsePKCS1PrivateKey(priKeyBytes)
		if err != nil {
			return "", fmt.Errorf("私钥既非SM2也非PKCS1 RSA: %w", err)
		}
		certReq.SignatureAlgorithm = sm2.SHA1WithRSA
	}

	x509Name := new(pkcs10x.X509Name)
	x509Name.CommonName = dnAttributes.CommonName
	x509Name.Organization = []string{dnAttributes.Organization}
	x509Name.OrganizationalUnit = []string{dnAttributes.OrganizationalUnit}
	x509Name.Country = []string{dnAttributes.Country}
	x509Name.Province = []string{dnAttributes.Province}
	x509Name.Locality = []string{dnAttributes.Locality}
	certReq.RawSubject, err = asn1.Marshal(x509Name.ToRDNSequence())
	if err != nil {
		return "", fmt.Errorf("DN项ASN.1编码失败: %w", err)
	}

	csrBytes, err := sm2.CreateCertificateRequest(rand.Reader, certReq, priKeyObj)
	if err != nil {
		return "", fmt.Errorf("create csr error: %w", err)
	}
	return encodex.Base64Encode(csrBytes)
}

// ParseP10ByType 解析 Base64 的 P10 请求：parseType=1 返回 Base64 公钥，
// =2 返回 DN 字符串。公钥分支中 RSA 输出 PKCS#1，ECDSA(SM2) 输出
// 0x04||X||Y（坐标经 fixed32Bytes 左补零至 32 字节），其余编号返回错误。
func ParseP10ByType(p10Info string, parseType int) (string, error) {
	csrBytes, err := encodex.Base64Decode(p10Info)
	if err != nil {
		return "", fmt.Errorf("CSR数据进行Base64解码失败: %w", err)
	}
	// 与 GenP10 保持同一套解析器：sm2.CreateCertificateRequest 生成的 CSR
	// 省略 [0] attributes 字段，标准库 x509.ParseCertificateRequest 会因
	// 该字段非 optional 而报 "sequence truncated"。
	certReq, err := sm2.ParseCertificateRequest(csrBytes)
	if err != nil {
		return "", fmt.Errorf("ASN1解析CSR数据失败: %w", err)
	}
	switch parseType {
	case 1:
		var pubKeyBytes []byte
		switch key := certReq.PublicKey.(type) {
		case *rsa.PublicKey:
			pubKeyBytes = x509.MarshalPKCS1PublicKey(key)
		case *ecdsa.PublicKey:
			xBytes, err := fixed32Bytes(key.X)
			if err != nil {
				return "", err
			}
			yBytes, err := fixed32Bytes(key.Y)
			if err != nil {
				return "", err
			}
			pubKeyBytes = bytex.Combine([]byte{0x04}, xBytes, yBytes)
		default:
			return "", fmt.Errorf("不支持的公钥类型 [%T]", certReq.PublicKey)
		}
		return encodex.Base64Encode(pubKeyBytes)
	case 2:
		return certReq.Subject.String(), nil
	default:
		return "", fmt.Errorf("不支持的P10解析类型 [%d]", parseType)
	}
}

// PKCS1RSAPrivateKeyToPKCS8 把 PKCS#1 RSA 私钥封装为 PKCS#8 格式。
func PKCS1RSAPrivateKeyToPKCS8(pkcs1PriKey string) (string, error) {
	p1PriKeyBytes, err := encodex.Base64Decode(pkcs1PriKey)
	if err != nil {
		return "", err
	}
	if _, err := x509.ParsePKCS1PrivateKey(p1PriKeyBytes); err != nil {
		return "", err
	}
	p8PriKey := pkcs8{
		Version: 0,
		Algo: pkix.AlgorithmIdentifier{
			Algorithm:  pkcs7x.OIDEncryptionAlgorithmRSA,
			Parameters: asn1.RawValue{Tag: asn1.TagNull}},
		PrivateKey: p1PriKeyBytes,
	}
	p8PriKeyBytes, err := asn1.Marshal(p8PriKey)
	if err != nil {
		return "", err
	}
	return encodex.Base64Encode(p8PriKeyBytes)
}

// PKCS8RSAPrivateKeyToPKCS1 从 PKCS#8 容器取出 PKCS#1 RSA 私钥。
func PKCS8RSAPrivateKeyToPKCS1(pkcs8PriKey string) (string, error) {
	p8PriKeyBytes, err := encodex.Base64Decode(pkcs8PriKey)
	if err != nil {
		return "", err
	}
	pkcs8PriKeyObj := pkcs8{}
	if _, err := asn1.Unmarshal(p8PriKeyBytes, &pkcs8PriKeyObj); err != nil {
		return "", err
	}
	return encodex.Base64Encode(pkcs8PriKeyObj.PrivateKey)
}

// ConvertPublicKey 将 65 字节未压缩点或 64 字节裸坐标转换为 SM2 公钥。
func ConvertPublicKey(pubKeyString string) (*sm2.PublicKey, error) {
	pubKeyBytes, err := encodex.Base64Decode(pubKeyString)
	if err != nil {
		return nil, fmt.Errorf("公钥Base64解码失败: %w", err)
	}
	var xBytes, yBytes []byte
	switch len(pubKeyBytes) {
	case 65:
		if pubKeyBytes[0] != 0x04 {
			return nil, fmt.Errorf("SM2公钥前缀错误 [%#x]", pubKeyBytes[0])
		}
		xBytes, yBytes = pubKeyBytes[1:33], pubKeyBytes[33:]
	case 64:
		xBytes, yBytes = pubKeyBytes[:32], pubKeyBytes[32:]
	default:
		return nil, fmt.Errorf("SM2错误的公钥长度 %d", len(pubKeyBytes))
	}
	return &sm2.PublicKey{
		Curve: sm2.P256Sm2(),
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}, nil
}

// 兼容别名：保留历史命名，避免破坏既有调用方。

// Deprecated: 使用 PKCS1RSAPrivateKeyToPKCS8。
func Pkcs1RSAPriKey2Pkcs8(pkcs1PriKey string) (string, error) {
	return PKCS1RSAPrivateKeyToPKCS8(pkcs1PriKey)
}

// Deprecated: 使用 PKCS8RSAPrivateKeyToPKCS1。
func Pkcs8RSAPriKey2Pkcs1(pkcs8PriKey string) (string, error) {
	return PKCS8RSAPrivateKeyToPKCS1(pkcs8PriKey)
}
