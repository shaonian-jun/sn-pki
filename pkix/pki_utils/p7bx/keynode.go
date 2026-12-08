package p7bx

// Keynode 表示一个密钥节点，分别记录签名密钥与加密密钥的标识。
type Keynode struct {
	Signature Signature // 签名密钥
	Exchange  Exchange  // 加密（密钥交换）密钥
}

// Signature 签名密钥标识，Serialnum 为其序列号。
type Signature struct {
	Serialnum string
}

// Exchange 加密密钥标识，Serialnum 为其序列号。
type Exchange struct {
	Serialnum string
}
