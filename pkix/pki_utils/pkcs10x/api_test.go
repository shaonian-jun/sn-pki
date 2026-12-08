package pkcs10x

import (
	"encoding/asn1"
	"testing"
)

// TestToRDNSequenceOrder 验证 RDN 顺序、数量与各字段的 ASN.1 标签。
func TestToRDNSequenceOrder(t *testing.T) {
	n := X509Name{
		Country:            []string{"CN"},
		Province:           []string{"Beijing"},
		Locality:           []string{"Haidian"},
		StreetAddress:      []string{"Street-1"},
		PostalCode:         []string{"100000"},
		Organization:       []string{"Org"},
		OrganizationalUnit: []string{"OU"},
		CommonName:         "cn.example",
		SerialNumber:       "SN-001",
	}
	seq := n.ToRDNSequence()
	if len(seq) != 9 {
		t.Fatalf("RDN 数量 = %d, want 9", len(seq))
	}
	wantOIDs := []asn1.ObjectIdentifier{
		oidCountry, oidProvince, oidLocality, oidStreetAddress, oidPostalCode,
		oidOrganization, oidOrganizationalUnit, oidCommonName, oidSerialNumber,
	}
	for i, want := range wantOIDs {
		if !seq[i][0].Type.Equal(want) {
			t.Errorf("第 %d 个 RDN 的 OID = %v, want %v", i, seq[i][0].Type, want)
		}
	}
	if seq[0][0].Value.Tag != asn1.TagPrintableString {
		t.Error("Country 应使用 PrintableString")
	}
	for i := 1; i < len(seq); i++ {
		if seq[i][0].Value.Tag != asn1.TagUTF8String {
			t.Errorf("第 %d 个 RDN 应使用 UTF8String", i)
		}
	}
	if _, err := asn1.Marshal(seq); err != nil {
		t.Fatalf("RDNSequence 应可被 ASN.1 编码: %v", err)
	}
}

// TestToRDNSequenceSkipsEmpty 空字段不产生 RDN。
func TestToRDNSequenceSkipsEmpty(t *testing.T) {
	if got := (X509Name{}).ToRDNSequence(); len(got) != 0 {
		t.Fatalf("空名称应产生空序列, got %d 个 RDN", len(got))
	}
	if got := (X509Name{CommonName: "only-cn"}).ToRDNSequence(); len(got) != 1 {
		t.Fatalf("仅设置 CN 时应产生 1 个 RDN, got %d", len(got))
	}
}

// TestExtraNamesSuppressStandardFields ExtraNames 中已声明的 OID 应跳过标准字段。
func TestExtraNamesSuppressStandardFields(t *testing.T) {
	n := X509Name{
		Country:    []string{"CN"},
		CommonName: "cn.example",
		ExtraNames: []AttributeTypeAndValue{
			{Type: oidCountry, Value: asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte("US")}},
		},
	}
	seq := n.ToRDNSequence()
	if len(seq) != 1 {
		t.Fatalf("Country 被抑制后应只剩 1 个 RDN, got %d", len(seq))
	}
	if !seq[0][0].Type.Equal(oidCommonName) {
		t.Fatal("剩余的 RDN 应为 CommonName")
	}
}

// TestDeprecatedTypeAliases 确认历史类型名仍可用于构造与调用。
func TestDeprecatedTypeAliases(t *testing.T) {
	var n LX509Name
	n.CommonName = "legacy"
	if len(n.ToRDNSequence()) != 1 {
		t.Fatal("LX509Name 别名应等价 X509Name")
	}
	var set X509AttributeSET = []AttributeSEQTypeAndVal{{Type: oidCommonName}}
	if len(set) != 1 {
		t.Error("X509AttributeSET / AttributeSEQTypeAndVal 别名应可用")
	}
}

// TestDNAttributes DN 简化输入结构体字段可用（供 kmsx.GenP10 使用）。
func TestDNAttributes(t *testing.T) {
	d := DNAttributes{CommonName: "cn", Country: "CN", Organization: "O",
		OrganizationalUnit: "OU", Province: "ST", Locality: "L"}
	if d.CommonName != "cn" || d.Country != "CN" || d.Locality != "L" {
		t.Fatal("DNAttributes 字段赋值异常")
	}
}
