// Package pkcs10x 提供 P10（CSR）证书请求所需的 DN 名称结构，
// 负责把可读字段按 X.509 DN 顺序组装为 ASN.1 RDNSequence。
//
// 编码约定：Country 用 PrintableString，其余字段用 UTF8String；
// 若某 OID 已出现在 ExtraNames 中，appendRDNs 会跳过对应的标准字段，
// 避免同一属性被重复写入。
package pkcs10x

import "encoding/asn1"

// X.509 DN 常用属性 OID（2.5.4.*），用于构造 RDN 的 AttributeTypeAndValue。
var (
	oidCountry            = asn1.ObjectIdentifier{2, 5, 4, 6}
	oidOrganization       = asn1.ObjectIdentifier{2, 5, 4, 10}
	oidOrganizationalUnit = asn1.ObjectIdentifier{2, 5, 4, 11}
	oidCommonName         = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidSerialNumber       = asn1.ObjectIdentifier{2, 5, 4, 5}
	oidLocality           = asn1.ObjectIdentifier{2, 5, 4, 7}
	oidProvince           = asn1.ObjectIdentifier{2, 5, 4, 8}
	oidStreetAddress      = asn1.ObjectIdentifier{2, 5, 4, 9}
	oidPostalCode         = asn1.ObjectIdentifier{2, 5, 4, 17}
)

// DNAttributes 是构造 CSR 时传入的简化 DN 项，由 kmsx.GenP10 消费。
type DNAttributes struct {
	CommonName         string // CN，使用者通用名
	Country            string // C，国家
	Organization       string // O，组织
	OrganizationalUnit string // OU，部门
	Province           string // ST，省份
	Locality           string // L，城市
}

// X509Name 是可编码为 RDNSequence 的 DN 名称结构。
// 多值字段用 []string 表示，Names / ExtraNames 用于自定义属性。
type X509Name struct {
	Country, Organization, OrganizationalUnit []string
	Locality, Province                        []string
	StreetAddress, PostalCode                 []string
	SerialNumber, CommonName                  string

	Names      []AttributeTypeAndValue
	ExtraNames []AttributeTypeAndValue
}

// AttributeTypeAndValue 对应 ASN.1 的 AttributeTypeAndValue：类型(OID) + 值。
type AttributeTypeAndValue struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue
}

// X509AttributeSET 对应一个 RDN（相对可分辨名称）内的属性集合（SET OF）。
//
// 命名说明：类型名必须以 "SET" 结尾。encoding/asn1 依据该后缀把 slice 编码为
// ASN.1 SET（标签 0x31）；若改成驼峰式 Set，会被编码为 SEQUENCE（0x30），
// 生成的 DN 将不符合 X.509 且无法被 pkix.RDNSequence / x509.ParseCertificateRequest
// 解析。此处是 Go 命名惯例的功能性例外，不属于可随意「美化」的命名。
type X509AttributeSET []AttributeTypeAndValue

// DNSequence 对应 RDNSequence（SEQUENCE OF RDN），是 ToRDNSequence 的输出。
type DNSequence []X509AttributeSET

// 兼容别名：保留历史命名，避免破坏既有调用方。
// Deprecated: 使用 X509Name。
type LX509Name = X509Name

// Deprecated: 使用 AttributeTypeAndValue。
type AttributeSEQTypeAndVal = AttributeTypeAndValue

// X509AttributeSet 是 X509AttributeSET 的驼峰式兼容别名。
// 注意：实际编码仍由具名类型 X509AttributeSET 的 "SET" 后缀决定。
// Deprecated: 使用 X509AttributeSET。
type X509AttributeSet = X509AttributeSET

// hasOID 判断 oid 是否已存在于属性列表中。
func hasOID(oid asn1.ObjectIdentifier, attrs []AttributeTypeAndValue) bool {
	for _, a := range attrs {
		if a.Type.Equal(oid) {
			return true
		}
	}
	return false
}

// appendRDNs 把同一 OID 的一组值追加为一个 RDN；values 为空或该 OID
// 已在 ExtraNames 中声明时直接返回原序列，保证自定义属性优先且不重复。
func (n X509Name) appendRDNs(in DNSequence, values []asn1.RawValue, oid asn1.ObjectIdentifier) DNSequence {
	if len(values) == 0 || hasOID(oid, n.ExtraNames) {
		return in
	}
	set := make(X509AttributeSET, len(values))
	for i, value := range values {
		set[i] = AttributeTypeAndValue{Type: oid, Value: value}
	}
	return append(in, set)
}

// appendStrings 把一组字符串按指定 ASN.1 标签编码后追加为一个 RDN。
func (n X509Name) appendStrings(in DNSequence, values []string, oid asn1.ObjectIdentifier, tag int) DNSequence {
	if len(values) == 0 {
		return in
	}
	raws := make([]asn1.RawValue, len(values))
	for i, v := range values {
		raws[i] = asn1.RawValue{Tag: tag, Bytes: []byte(v)}
	}
	return n.appendRDNs(in, raws, oid)
}

// ToRDNSequence 按固定顺序把非空字段组装为 RDNSequence：
// C -> ST -> L -> 街道地址 -> 邮政编码 -> O -> OU -> CN -> 序列号。
// Country 使用 PrintableString，其余使用 UTF8String；空字段不产生 RDN。
// TODO：P10 扩展项（Extensions）暂未支持。
func (n X509Name) ToRDNSequence() DNSequence {
	var ret DNSequence
	ret = n.appendStrings(ret, n.Country, oidCountry, asn1.TagPrintableString)
	ret = n.appendStrings(ret, n.Province, oidProvince, asn1.TagUTF8String)
	ret = n.appendStrings(ret, n.Locality, oidLocality, asn1.TagUTF8String)
	ret = n.appendStrings(ret, n.StreetAddress, oidStreetAddress, asn1.TagUTF8String)
	ret = n.appendStrings(ret, n.PostalCode, oidPostalCode, asn1.TagUTF8String)
	ret = n.appendStrings(ret, n.Organization, oidOrganization, asn1.TagUTF8String)
	ret = n.appendStrings(ret, n.OrganizationalUnit, oidOrganizationalUnit, asn1.TagUTF8String)
	if n.CommonName != "" {
		ret = n.appendStrings(ret, []string{n.CommonName}, oidCommonName, asn1.TagUTF8String)
	}
	if n.SerialNumber != "" {
		ret = n.appendStrings(ret, []string{n.SerialNumber}, oidSerialNumber, asn1.TagUTF8String)
	}
	return ret
}
