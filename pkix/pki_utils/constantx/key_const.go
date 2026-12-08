// Package constantx 存放项目共用常量：密钥/算法标识、分组长度、默认密钥，
// 以及字符串分隔符（见 symbol_const.go）。本包只定义值，不含业务逻辑。
//
// 注意：PriKeyValue / PubKeyValue / DefaultSymmKey 是包级可变变量，
// 由调用方在初始化时注入；多 goroutine 并发写会产生数据竞争。
package constantx

// 密钥与算法标识。命名遵循 Go 初始大写缩写惯例（SM2 / SM4 / RSA / 3DES）。
const (
	// UnitMSize 文件流式加解密使用的分块大小：1 MiB。
	UnitMSize int = 1024 * 1024

	// KeyAlgSM2 国密 SM2 非对称算法。
	KeyAlgSM2 string = "SM2"
	// KeyAlgSM4 国密 SM4 分组密码。
	KeyAlgSM4 string = "SM4"
	// KeyAlg3DES 3DES 分组密码。
	KeyAlg3DES string = "3DES"
	// KeyAlgRSA RSA 非对称算法。
	KeyAlgRSA string = "RSA"

	// SM4Block SM4 的分组长度（字节）；CBC 模式下 IV 长度须与之相等。
	SM4Block int = 16

	// TDESBlock 3DES 密钥长度（24 = 3 × 8 字节）。
	//
	// 兼容性说明：该常量当前被 envelopx 当作 PKCS#5 填充块长使用，
	// 而 3DES 的分组长度实际为 8 字节。改为 8 会改变既有密文格式、
	// 破坏历史数据兼容性，因此保持原值，调用方不应把它当作分组长度。
	TDESBlock int = 24
)

// 对称加解密算法标识，与 envelopx.SymEncryptData / SymDecryptData 的
// algType 参数对应；格式为「算法_工作模式」。
const (
	Alg3DESECB string = "3DES_ECB"
	Alg3DESCBC string = "3DES_CBC"
	AlgSM4ECB  string = "SM4_ECB"
	AlgSM4CBC  string = "SM4_CBC"
)

// 兼容别名：保留历史导出名，避免破坏既有调用方。
// Deprecated: 请使用对应的规范命名。
const (
	// Deprecated: 使用 KeyAlgSM2。
	KeyAlgSm2 = KeyAlgSM2
	// Deprecated: 使用 KeyAlgSM4。
	KeyAlgSm4 = KeyAlgSM4
	// Deprecated: 使用 KeyAlgRSA。
	RSA = KeyAlgRSA
	// Deprecated: 使用 SM4Block。
	Sm4Block = SM4Block
)

// 全局密钥（Base64 编码），由调用方在初始化时注入。
// 这些是可变的包级变量，并非编译期常量。
var (
	// PriKeyValue 全局私钥。
	PriKeyValue string
	// PubKeyValue 全局公钥。
	PubKeyValue string
	// DefaultSymmKey 默认对称密钥。
	DefaultSymmKey string
)
