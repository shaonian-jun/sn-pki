// Package testutilx 为 pkix/pki_utils 下各包的测试动态构造证书、CRL 与密钥素材。
// 该包位于 internal 目录，只能被 pkix/pki_utils/ 下的包引用；仅用于 _test.go，
// 目的是让测试用例不依赖仓库外的固定证书文件。
package testutilx

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"time"

	gmsm "github.com/kang-sir/gmsm/sm2"
)

var (
	testNotBefore = time.Now().Add(-time.Hour)
	testNotAfter  = time.Now().Add(24 * time.Hour)
)

// Base64 返回字节的标准 Base64 编码。
func Base64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// SM2Cert 生成一张自签的 SM2 证书，返回 DER、私钥与已解析的证书对象。
func SM2Cert() (der []byte, priv *gmsm.PrivateKey, cert *gmsm.Certificate, err error) {
	priv, err = gmsm.GenerateKey()
	if err != nil {
		return nil, nil, nil, err
	}
	tmpl := &gmsm.Certificate{
		SerialNumber:          big.NewInt(20261208),
		Subject:               pkix.Name{CommonName: "sn-pki-test-sm2-root", Country: []string{"CN"}, Organization: []string{"sn-pki-test"}},
		NotBefore:             testNotBefore,
		NotAfter:              testNotAfter,
		SignatureAlgorithm:    gmsm.SM2WithSM3,
		KeyUsage:              gmsm.KeyUsageDigitalSignature | gmsm.KeyUsageCertSign | gmsm.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err = gmsm.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err = gmsm.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	return der, priv, cert, nil
}

// SM2KeyPair 返回 Base64 编码的 SM2 私钥标量（32 字节）与 65 字节公钥点，
// 格式与 kmsx.GenKeyPair 的输出一致。
func SM2KeyPair() (priKey, pubKey string, err error) {
	priv, err := gmsm.GenerateKey()
	if err != nil {
		return "", "", err
	}
	d := priv.D.FillBytes(make([]byte, 32))
	x := priv.X.FillBytes(make([]byte, 32))
	y := priv.Y.FillBytes(make([]byte, 32))
	pub := append([]byte{0x04}, x...)
	pub = append(pub, y...)
	return Base64(d), Base64(pub), nil
}

// RSACert 生成一张自签的 RSA 证书，返回 DER、私钥与已解析的证书对象。
func RSACert() (der []byte, priv *rsa.PrivateKey, cert *x509.Certificate, err error) {
	priv, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(20261209),
		Subject:               pkix.Name{CommonName: "sn-pki-test-rsa-root", Country: []string{"CN"}},
		NotBefore:             testNotBefore,
		NotAfter:              testNotAfter,
		SignatureAlgorithm:    x509.SHA256WithRSA,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	return der, priv, cert, nil
}

// RSAPrivateKeyPKCS1 返回 RSA 私钥的 PKCS#1 DER（Base64）与公钥 PKCS#1 DER（Base64）。
func RSAPrivateKeyPKCS1() (priKey, pubKey string, err error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", err
	}
	return Base64(x509.MarshalPKCS1PrivateKey(priv)), Base64(x509.MarshalPKCS1PublicKey(&priv.PublicKey)), nil
}

// RSACRL 用给定 RSA 证书与私钥签发一张含 1 条注销记录的 CRL，返回 DER。
func RSACRL(certDER []byte, priv *rsa.PrivateKey) ([]byte, error) {
	issuer, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now().Add(-time.Minute),
		NextUpdate: time.Now().Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(42), RevocationTime: time.Now().Add(-time.Minute)},
		},
	}
	return x509.CreateRevocationList(rand.Reader, tmpl, issuer, priv)
}
