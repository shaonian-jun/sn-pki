package pkcs10x

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
)

// TestRDNSequenceUsesSETTag 保证每个 RDN 编码为 ASN.1 SET（0x31），
// 且可被标准库 pkix.RDNSequence 解析。kmsx.GenP10 生成的 CSR 依赖这一约定，
// 若标签退化为 SEQUENCE（0x30），x509.ParseCertificateRequest 会解析失败。
func TestRDNSequenceUsesSETTag(t *testing.T) {
	n := X509Name{Country: []string{"CN"}, CommonName: "cn.example"}
	der, err := asn1.Marshal(n.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	if len(der) < 3 {
		t.Fatalf("DER 过短: % X", der)
	}
	if der[0] != 0x30 {
		t.Fatalf("RDNSequence 外层标签 = %#x, want 0x30", der[0])
	}
	if der[2] != 0x31 {
		t.Fatalf("RDN 标签 = %#x, want 0x31 (SET)；DER = % X", der[2], der)
	}
	var std pkix.RDNSequence
	rest, err := asn1.Unmarshal(der, &std)
	if err != nil {
		t.Fatalf("标准库无法解析生成的 RDNSequence: %v", err)
	}
	if len(rest) != 0 {
		t.Fatalf("存在尾随数据: % X", rest)
	}
	if len(std) != 2 {
		t.Fatalf("RDN 数量 = %d, want 2", len(std))
	}
}
