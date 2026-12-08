// 本文件集中定义签名算法 OID 的字符串字面量与算法白名单，
// 以及行业扩展 OID 到国密标准 OID 的归一映射。
// 与 pkcs7.go 中 asn1.ObjectIdentifier 形式的 OID 定义互为补充。

package pkcs7x

// PKCS#1 / RSA 系列签名与加密算法 OID（字符串形式）。
const (
	rsaEncryption           = "1.2.840.113549.1.1.1"
	md2WithRSAEncryption    = "1.2.840.113549.1.1.2"
	md4WithRSAEncryption    = "1.2.840.113549.1.1.3"
	md5WithRSAEncryption    = "1.2.840.113549.1.1.4"
	sha1WithRSAEncryption   = "1.2.840.113549.1.1.5"
	srsaOAEPEncryptionSET   = "1.2.840.113549.1.1.6"
	idRsaesOaep             = "1.2.840.113549.1.1.7"
	idMgf1                  = "1.2.840.113549.1.1.8"
	idPspecified            = "1.2.840.113549.1.1.9"
	idRsassaPss             = "1.2.840.113549.1.1.10"
	sha256WithRSAEncryption = "1.2.840.113549.1.1.11"
	sha384WithRSAEncryption = "1.2.840.113549.1.1.12"
	sha512WithRSAEncryption = "1.2.840.113549.1.1.13"
	sha224WithRSAEncryption = "1.2.840.113549.1.1.14"

	// OIDCNAlgSignRSASM3 国密体系中 RSA 与 SM3 组合的签名算法 OID。
	OIDCNAlgSignRSASM3 = "1.2.156.10197.1.504"

	// 国密 SM2 签名算法 OID：分别搭配 SM3、SHA1、SHA256 摘要。
	OIDCNAlgSignSM2SM3    = "1.2.156.10197.1.501"
	OIDCNAlgSignSM2SHA1   = "1.2.156.10197.1.502"
	OIDCNAlgSignSM2SHA256 = "1.2.156.10197.1.503"
)

// 兼容别名：保留历史的全大写下划线命名，避免破坏既有调用方。
// Deprecated: 使用对应的 OIDCNAlg* 常量。
const (
	// Deprecated: 使用 OIDCNAlgSignRSASM3。
	OID_CN_ALG_SIGN_RSA_SM3 = OIDCNAlgSignRSASM3
	// Deprecated: 使用 OIDCNAlgSignSM2SM3。
	OID_CN_ALG_SIGN_SM2_SM3 = OIDCNAlgSignSM2SM3
	// Deprecated: 使用 OIDCNAlgSignSM2SHA1。
	OID_CN_ALG_SIGN_SM2_SHA1 = OIDCNAlgSignSM2SHA1
	// Deprecated: 使用 OIDCNAlgSignSM2SHA256。
	OID_CN_ALG_SIGN_SM2_SHA256 = OIDCNAlgSignSM2SHA256
)

// RSAHashSigAlgs 返回 RSA 系列签名算法 OID 白名单（含 RSA+SM3 扩展）。
func RSAHashSigAlgs() []string {
	return []string{
		rsaEncryption,
		md2WithRSAEncryption,
		md4WithRSAEncryption,
		md5WithRSAEncryption,
		sha1WithRSAEncryption,
		srsaOAEPEncryptionSET,
		idRsaesOaep,
		idMgf1,
		idPspecified,
		idRsassaPss,
		sha256WithRSAEncryption,
		sha384WithRSAEncryption,
		sha512WithRSAEncryption,
		sha224WithRSAEncryption,
		OIDCNAlgSignRSASM3,
	}
}

// SM2HashSigAlgs 返回 SM2 系列签名算法 OID 白名单。
func SM2HashSigAlgs() []string {
	return []string{
		OIDCNAlgSignSM2SM3,
		OIDCNAlgSignSM2SHA1,
		OIDCNAlgSignSM2SHA256,
	}
}

// Deprecated: 使用 RSAHashSigAlgs。
func RSA_HASH_SIG_ALG() []string { return RSAHashSigAlgs() }

// Deprecated: 使用 SM2HashSigAlgs。
func SM2_HASH_SIG_ALG() []string { return SM2HashSigAlgs() }

// OIDMap 把各厂商/行业的私有扩展 OID 映射到统一的国密标准 OID。
// key 为原始 OID，value 为归一后的目标 OID；同一目标 OID 在表内分组注释。
var OIDMap = map[string]string{
	// 自定义个人唯一标识（身份证号码）/政务个人唯一标识
	"2.16.840.1.113732.2":      "1.2.156.112562.2.1.1.202",
	"1.2.156.112562.2.1.1.1":   "1.2.156.112562.2.1.1.202",
	"1.2.86.11.7.8":            "1.2.156.112562.2.1.1.202",
	"1.2.156.112562.2.1.2.1":   "1.2.156.112562.2.1.1.202",
	"1.2.156.112562.2.1.1.202": "1.2.156.112562.2.1.1.202",
	// 个人身份证号码
	"1.2.86.11.7.1":            "1.2.156.112562.2.1.1.204",
	"1.2.156.112562.2.1.1.5":   "1.2.156.112562.2.1.1.204",
	"1.2.156.112562.2.1.1.204": "1.2.156.112562.2.1.1.204",
	// 个人社会保险号码
	"1.2.86.11.7.2":            "1.2.156.112562.2.1.1.206",
	"1.2.156.112562.2.1.1.6":   "1.2.156.112562.2.1.1.206",
	"1.2.156.112562.2.1.1.206": "1.2.156.112562.2.1.1.206",
	// 个人主体银行基本帐号
	"1.2.86.11.7.7":            "1.2.156.112562.2.1.1.208",
	"1.2.156.112562.2.1.1.7":   "1.2.156.112562.2.1.1.208",
	"1.2.156.112562.2.1.1.208": "1.2.156.112562.2.1.1.208",
	// 证书实体唯一标识
	"1.2.156.112562.2.1.1.23":  "1.2.156.112562.2.1.1.210",
	"1.2.156.112562.2.1.1.210": "1.2.156.112562.2.1.1.210",
	// 证书唯一标识、金马甲个人证书实体唯一标识符、zt央采个人证书实体唯一标识符
	"1.2.156.112562.2.1.1.29":  "1.2.156.112562.2.1.1.212",
	"1.2.156.112562.2.1.4.1":   "1.2.156.112562.2.1.1.212",
	"1.2.156.112562.2.1.1.212": "1.2.156.112562.2.1.1.212",
	// 证书实体唯一标识符【卫生体系使用】、签章管理员标识esms、证书实体唯一标识符
	"1.2.86.11.7.1.8":          "1.2.156.112562.2.1.1.214",
	"1.2.156.112562.2.1.1.4":   "1.2.156.112562.2.1.1.214",
	"1.2.156.112562.2.1.1.214": "1.2.156.112562.2.1.1.214",
}

// OidMap 是 OIDMap 的历史别名，两者指向同一个 map。
// Deprecated: 使用 OIDMap。
var OidMap = OIDMap
