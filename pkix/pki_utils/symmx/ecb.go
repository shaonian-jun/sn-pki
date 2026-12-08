// 本文件实现标准库未提供的 ECB 工作模式，供 SM4 / 3DES 的 ECB 分支使用。
// ECB 对相同明文块总产生相同密文块，不具备语义安全；
// 此处保留实现是为了兼容既有 ECB 数据格式，新数据应优先使用 CBC。

package symmx

import "crypto/cipher"

// ecb 保存底层分组密码及其分组长度，是加密器与解密器的公共内存布局。
type ecb struct {
	block     cipher.Block
	blockSize int
}

// newECB 以 block 的分组长度构造 ECB 模式上下文。
func newECB(block cipher.Block) *ecb {
	return &ecb{block: block, blockSize: block.BlockSize()}
}

// ecbEncrypter 与 ecbDecrypter 通过类型转换复用 ecb 的字段布局，
// 仅 CryptBlocks 的调用方向不同（Encrypt / Decrypt）。
type ecbEncrypter ecb

// NewECBEncrypter 返回基于 b 的 ECB 加密器，实现 cipher.BlockMode。
func NewECBEncrypter(b cipher.Block) cipher.BlockMode {
	return (*ecbEncrypter)(newECB(b))
}

// BlockSize 返回分组长度（字节）。
func (e *ecbEncrypter) BlockSize() int { return e.blockSize }

// CryptBlocks 逐块加密 src 到 dst；遵循 cipher.BlockMode 约定，
// 输入非整块或输出缓冲区过小时直接 panic（调用方由 checkBlockParams 提前校验）。
func (e *ecbEncrypter) CryptBlocks(dst, src []byte) {
	if len(src)%e.blockSize != 0 {
		panic("crypto/cipher: input not full blocks")
	}
	if len(dst) < len(src) {
		panic("crypto/cipher: output smaller than input")
	}
	for len(src) > 0 {
		e.block.Encrypt(dst, src[:e.blockSize])
		src = src[e.blockSize:]
		dst = dst[e.blockSize:]
	}
}

type ecbDecrypter ecb

// NewECBDecrypter 返回基于 b 的 ECB 解密器，实现 cipher.BlockMode。
func NewECBDecrypter(b cipher.Block) cipher.BlockMode {
	return (*ecbDecrypter)(newECB(b))
}

// BlockSize 返回分组长度（字节）。
func (d *ecbDecrypter) BlockSize() int { return d.blockSize }

// CryptBlocks 逐块解密 src 到 dst；输入非整块或输出缓冲区过小时 panic。
func (d *ecbDecrypter) CryptBlocks(dst, src []byte) {
	if len(src)%d.blockSize != 0 {
		panic("crypto/cipher: input not full blocks")
	}
	if len(dst) < len(src) {
		panic("crypto/cipher: output smaller than input")
	}
	for len(src) > 0 {
		d.block.Decrypt(dst, src[:d.blockSize])
		src = src[d.blockSize:]
		dst = dst[d.blockSize:]
	}
}
