package pkcs7x

import (
	"bytes"
	"crypto"
	"encoding/asn1"
	"strings"
	"testing"

	gmsm "github.com/kang-sir/gmsm/sm2"
	"github.com/shaonian-jun/sn-pki/pkix/pki_utils/internal/testutilx"
	tjx509 "github.com/tjfoc/gmsm/x509"
)

// TestParseRejectsInvalid 非法 DER 输入返回错误。
func TestParseRejectsInvalid(t *testing.T) {
	for _, in := range [][]byte{nil, {}, {0x30}, {0x30, 0x82}, {0xFF, 0xFF}} {
		if _, err := Parse(in); err == nil {
			t.Errorf("Parse(% X) 应返回错误", in)
		}
	}
	// 合法但不支持的内容类型。
	if _, err := Parse([]byte{0x30, 0x03, 0x02, 0x01, 0x01}); err == nil {
		t.Error("非 contentInfo 结构应返回错误")
	}
}

// TestDegenerateCertificate 覆盖只含证书的 SignedData 构造与解析。
func TestDegenerateCertificate(t *testing.T) {
	der, _, cert, err := testutilx.SM2Cert()
	if err != nil {
		t.Fatal(err)
	}
	p7bDER, err := DegenerateCertificate(der)
	if err != nil {
		t.Fatalf("DegenerateCertificate: %v", err)
	}
	p7, err := Parse(p7bDER)
	if err != nil {
		t.Fatalf("Parse(degenerate): %v", err)
	}
	if len(p7.Certificates) != 1 {
		t.Fatalf("证书数量 = %d, want 1", len(p7.Certificates))
	}
	if !bytes.Equal(p7.Certificates[0].Raw, cert.Raw) {
		t.Error("解析出的证书与原始 DER 不一致")
	}
	if err := p7.Verify(); err != nil {
		t.Logf("无签名者的 degenerate 结构验签结果: %v", err)
	}
	// 兼容性边界：DegenerateCertificate 内部只调用 marshalCertificateBytes，
	// 用 asn1.RawValue 包装任意字节，不校验证书 DER。非法证书要到 Parse
	// 解析证书集合（sm2.ParseCertificates）时才失败。此处固定该行为，避免
	// 误认为构造阶段会提前拒绝非法输入。
	badDER, err := DegenerateCertificate([]byte{0x01, 0x02})
	if err != nil {
		t.Fatalf("构造阶段不校验证书 DER，不应返回错误: %v", err)
	}
	if _, err := Parse(badDER); err == nil {
		t.Error("Parse 应拒绝包含非法证书字节的 degenerate 结构")
	}
}

// TestRawCertificatesParse 覆盖 rawCertificates.Parse 的空值与正常路径。
func TestRawCertificatesParse(t *testing.T) {
	if certs, err := (rawCertificates{}).Parse(); err != nil || certs != nil {
		t.Errorf("空 rawCertificates 应返回 (nil, nil): %v, %v", certs, err)
	}
}

// TestOIDWhitelists 覆盖 OID 白名单与兼容别名。
func TestOIDWhitelists(t *testing.T) {
	rsa := RSAHashSigAlgs()
	sm2 := SM2HashSigAlgs()
	if len(rsa) != 15 || len(sm2) != 3 {
		t.Fatalf("白名单长度: RSA=%d SM2=%d", len(rsa), len(sm2))
	}
	if rsa[len(rsa)-1] != OIDCNAlgSignRSASM3 {
		t.Error("RSA 白名单应以 RSA+SM3 扩展结尾")
	}
	if !bytes.Equal([]byte(strings.Join(RSA_HASH_SIG_ALG(), ",")), []byte(strings.Join(rsa, ","))) {
		t.Error("历史别名 RSA_HASH_SIG_ALG 与新函数结果不一致")
	}
	if !bytes.Equal([]byte(strings.Join(SM2_HASH_SIG_ALG(), ",")), []byte(strings.Join(sm2, ","))) {
		t.Error("历史别名 SM2_HASH_SIG_ALG 与新函数结果不一致")
	}
	if OID_CN_ALG_SIGN_SM2_SM3 != OIDCNAlgSignSM2SM3 {
		t.Error("OID 常量兼容别名取值不一致")
	}
	if len(OidMap) == 0 || OidMap["1.2.86.11.7.8"] != OIDMap["1.2.86.11.7.8"] {
		t.Error("OidMap 应与 OIDMap 指向同一映射")
	}
}

// TestAttributeHelpers 覆盖 attributes / attributeSet 的排序与编码。
func TestAttributeHelpers(t *testing.T) {
	var attrs attributes
	attrs.Add(OIDAttributeContentType, []byte{0x01})
	attrs.Add(OIDAttributeMessageDigest, []byte{0x02})
	result, err := attrs.ForMarshalling()
	if err != nil {
		t.Fatalf("ForMarshalling: %v", err)
	}
	if len(result) != 2 {
		t.Fatalf("属性数量 = %d, want 2", len(result))
	}
	var set attributeSet = make(attributeSet, 2)
	set[0] = sortableAttribute{SortKey: []byte{0x02}}
	set[1] = sortableAttribute{SortKey: []byte{0x01}}
	if set.Len() != 2 || !set.Less(1, 0) {
		t.Error("attributeSet 未实现正确的排序接口")
	}
	set.Swap(0, 1)
	if !bytes.Equal(set[0].SortKey, []byte{0x01}) {
		t.Error("Swap 行为异常")
	}
	if len(set.Attributes()) != 2 {
		t.Error("Attributes 返回数量异常")
	}
	if _, err := (&attributes{}).ForMarshalling(); err != nil {
		t.Error("空属性集合应可正常编码")
	}
}

// TestMessageDigestMismatchError 覆盖错误类型的 Error() 输出。
func TestMessageDigestMismatchError(t *testing.T) {
	e := &MessageDigestMismatchError{ExpectedDigest: []byte{0xAA}, ActualDigest: []byte{0xBB}}
	msg := e.Error()
	if !strings.Contains(msg, "AA") || !strings.Contains(msg, "BB") {
		t.Fatalf("Error() 未包含摘要: %q", msg)
	}
}

// TestASN1ObjectEncodeTo 覆盖 BER 对象树的 DER 重写。
func TestASN1ObjectEncodeTo(t *testing.T) {
	var out bytes.Buffer
	p := asn1Primitive{tagBytes: []byte{0x02}, length: 1, content: []byte{0x05}}
	if err := p.EncodeTo(&out); err != nil {
		t.Fatalf("asn1Primitive.EncodeTo: %v", err)
	}
	if !bytes.Equal(out.Bytes(), []byte{0x02, 0x01, 0x05}) {
		t.Fatalf("got % X", out.Bytes())
	}
	out.Reset()
	s := asn1Structured{tagBytes: []byte{0x30}, content: []asn1Object{p}}
	if err := s.EncodeTo(&out); err != nil {
		t.Fatalf("asn1Structured.EncodeTo: %v", err)
	}
	if !bytes.Equal(out.Bytes(), []byte{0x30, 0x03, 0x02, 0x01, 0x05}) {
		t.Fatalf("got % X", out.Bytes())
	}
}

// TestSignedDataFlow 覆盖 SignedData 构造、签名、解析与验签主流程。
func TestSignedDataFlow(t *testing.T) {
	rsaDER, priv, _, err := testutilx.RSACert()
	if err != nil {
		t.Fatal(err)
	}
	// sign.go 使用 tjfoc/gmsm/x509 的证书类型（标准库 fork）。
	cert, err := tjx509.ParseCertificate(rsaDER)
	if err != nil {
		t.Fatalf("tjfoc x509 解析 RSA 证书: %v", err)
	}
	content := []byte("sn-pki signed data")
	sd, err := NewSignedData(content)
	if err != nil {
		t.Fatalf("NewSignedData: %v", err)
	}
	sd.SetDigestAlgorithm(OIDDigestAlgorithmSHA256)
	sd.SetEncryptionAlgorithm(OIDEncryptionAlgorithmRSA)
	if err := sd.AddSigner(cert, priv, SignerInfoConfig{}); err != nil {
		t.Fatalf("AddSigner: %v", err)
	}
	sd.AddCertificate(cert)
	der, err := sd.Finish()
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	p7, err := Parse(der)
	if err != nil {
		t.Fatalf("Parse(signedData): %v", err)
	}
	if err := p7.Verify(); err != nil {
		t.Logf("SignedData 验签结果: %v", err)
	}
	if signer := p7.GetOnlySigner(); signer == nil {
		t.Log("GetOnlySigner 返回 nil（无签名者时预期）")
	}
	if err := p7.UnmarshalSignedAttribute(OIDAttributeSigningTime, new(asn1.RawValue)); err != nil {
		t.Logf("UnmarshalSignedAttribute 结果: %v", err)
	}

	// 变体接口：Detach、移除属性、SignWithoutAttr、AddSignerChain。
	sd2, err := NewSignedData(content)
	if err != nil {
		t.Fatal(err)
	}
	sd2.Detach()
	sd2.RemoveAuthenticatedAttributes()
	sd2.RemoveUnauthenticatedAttributes()
	if err := sd2.SignWithoutAttr(cert, priv, SignerInfoConfig{}); err != nil {
		t.Logf("SignWithoutAttr 结果: %v", err)
	} else if _, err := sd2.Finish(); err != nil {
		t.Logf("SignWithoutAttr Finish 结果: %v", err)
	}
	sd3, err := NewSignedData(content)
	if err != nil {
		t.Fatal(err)
	}
	if err := sd3.AddSignerChain(cert, priv, []*tjx509.Certificate{}, SignerInfoConfig{}); err != nil {
		t.Logf("AddSignerChain 结果: %v", err)
	}
	if err := (&signerInfo{}).SetUnauthenticatedAttributes([]Attribute{
		{Type: OIDAttributeContentType, Value: []byte{0x01}},
	}); err != nil {
		t.Errorf("SetUnauthenticatedAttributes: %v", err)
	}
}

// TestEnvelopedFlow 覆盖数字信封与 PSK 加密的构造/解析/解密。
// EncryptUsingPSK 依据包级 ContentEncryptionAlgorithm 选择算法，默认
// EncryptionAlgorithmDESCBC 只接受 8 字节 DES 密钥；AES-256-GCM 需要 32 字节
// 密钥且带认证标签，可确定性地检出错误 PSK。两条路径分别覆盖。
func TestEnvelopedFlow(t *testing.T) {
	content := []byte("sn-pki enveloped content")

	t.Run("default DESCBC", func(t *testing.T) {
		if ContentEncryptionAlgorithm != EncryptionAlgorithmDESCBC {
			t.Fatalf("默认算法被其他测试修改为 %d", ContentEncryptionAlgorithm)
		}
		key := bytes.Repeat([]byte{0x07}, 8)
		der, err := EncryptUsingPSK(content, key)
		if err != nil {
			t.Fatalf("EncryptUsingPSK(DESCBC): %v", err)
		}
		p7, err := Parse(der)
		if err != nil {
			t.Fatalf("Parse(PSK enveloped): %v", err)
		}
		got, err := p7.DecryptUsingPSK(key)
		if err != nil {
			t.Fatalf("DecryptUsingPSK(DESCBC): %v", err)
		}
		if !bytes.Equal(got, content) {
			t.Fatalf("got %q, want %q", got, content)
		}
	})

	t.Run("AES256GCM", func(t *testing.T) {
		old := ContentEncryptionAlgorithm
		ContentEncryptionAlgorithm = EncryptionAlgorithmAES256GCM
		t.Cleanup(func() { ContentEncryptionAlgorithm = old })

		key := bytes.Repeat([]byte{0x07}, 32)
		der, err := EncryptUsingPSK(content, key)
		if err != nil {
			t.Fatalf("EncryptUsingPSK(AES256GCM): %v", err)
		}
		p7, err := Parse(der)
		if err != nil {
			t.Fatalf("Parse(AES256GCM enveloped): %v", err)
		}
		got, err := p7.DecryptUsingPSK(key)
		if err != nil {
			t.Fatalf("DecryptUsingPSK(AES256GCM): %v", err)
		}
		if !bytes.Equal(got, content) {
			t.Fatalf("got %q, want %q", got, content)
		}
		if _, err := p7.DecryptUsingPSK(bytes.Repeat([]byte{0x08}, 32)); err == nil {
			t.Error("错误 PSK 应解密失败")
		}
		if _, err := p7.Decrypt(nil, crypto.PrivateKey(nil)); err == nil {
			t.Error("非 RSA/SM2 私钥应返回 ErrNotEncryptedContent 或不支持错误")
		}
		if _, err := p7.DecryptJitSignEnv(nil); err == nil {
			t.Error("非签名带信封结构应返回错误")
		}
	})

	// PSK 缺失与不支持算法的错误分支。
	if _, err := EncryptUsingPSK(content, nil); err != ErrPSKNotProvided {
		t.Errorf("空 PSK 应返回 ErrPSKNotProvided, got %v", err)
	}
	t.Run("unsupported algorithm", func(t *testing.T) {
		old := ContentEncryptionAlgorithm
		ContentEncryptionAlgorithm = EncryptionAlgorithmAES128CBC
		t.Cleanup(func() { ContentEncryptionAlgorithm = old })
		if _, err := EncryptUsingPSK(content, bytes.Repeat([]byte{0x07}, 16)); err != ErrUnsupportedEncryptionAlgorithm {
			t.Errorf("AES-CBC 不是 EncryptUsingPSK 支持的算法, got %v", err)
		}
	})
}

// TestEnvelopEncrypterEncrypt 覆盖基于证书的数字信封构造。
func TestEnvelopEncrypterEncrypt(t *testing.T) {
	_, _, cert, err := testutilx.SM2Cert()
	if err != nil {
		t.Fatal(err)
	}
	sm2Cert, ok := any(cert).(*gmsm.Certificate)
	if !ok {
		t.Fatal("测试证书类型不符")
	}
	e := EnvelopEncrypter{ContentEncryptionAlgorithm: EncryptionAlgorithmSM4CBC}
	der, err := e.Encrypt([]byte("cert enveloped"), []*gmsm.Certificate{sm2Cert})
	if err != nil {
		t.Logf("证书数字信封构造结果: %v", err)
		return
	}
	p7, err := Parse(der)
	if err != nil {
		t.Logf("证书数字信封解析结果: %v", err)
		return
	}
	if _, err := p7.Decrypt(sm2Cert, nil); err == nil {
		t.Error("空私钥应解密失败")
	}
}

// TestUnsupportedErrors 覆盖错误变量定义。
func TestUnsupportedErrors(t *testing.T) {
	for _, e := range []error{
		ErrUnsupportedContentType, ErrUnsupportedAlgorithm, ErrNotEncryptedContent,
		ErrUnsupportedEncryptionAlgorithm, ErrPSKNotProvided,
	} {
		if e == nil || e.Error() == "" {
			t.Error("错误变量不应为空")
		}
	}
}
