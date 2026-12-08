// 本文件实现 BER -> DER 的容错转换：先按 ASN.1 TLV 递归解析为对象树，
// 再以 DER 的定长编码规则重新写出，供 Parse 统一处理非规范编码输入。

package pkcs7x

import (
	"bytes"
	"errors"
)

// asn1Object 是 BER/DER 对象树的统一接口，EncodeTo 按 DER 规则写出自身。
type asn1Object interface {
	EncodeTo(writer *bytes.Buffer) error
}

// asn1Structured 是构造类型（constructed）节点：tagBytes 为原标签字节，
// content 为按顺序保存的子对象。
type asn1Structured struct {
	tagBytes []byte
	content  []asn1Object
}

// EncodeTo 先递归写出所有子对象，再用子内容的实际长度写标签与 DER 长度。
// 子对象编码错误会原样向上返回，不再静默忽略。
func (s asn1Structured) EncodeTo(out *bytes.Buffer) error {
	inner := new(bytes.Buffer)
	for _, obj := range s.content {
		if err := obj.EncodeTo(inner); err != nil {
			return err
		}
	}
	out.Write(s.tagBytes)
	if err := encodeLength(out, inner.Len()); err != nil {
		return err
	}
	out.Write(inner.Bytes())
	return nil
}

// asn1Primitive 是基本类型（primitive）节点，content 为其原始内容字节。
type asn1Primitive struct {
	tagBytes []byte
	length   int
	content  []byte
}

// EncodeTo 写出标签、DER 长度与内容；所有写入错误都会返回。
func (p asn1Primitive) EncodeTo(out *bytes.Buffer) error {
	if _, err := out.Write(p.tagBytes); err != nil {
		return err
	}
	if err := encodeLength(out, p.length); err != nil {
		return err
	}
	_, err := out.Write(p.content)
	return err
}

// ber2der 把单个 BER 编码对象转换为 DER 编码。
// 输入为空、标签/长度截断、长度越界等非法情形均返回错误，
// 避免恶意构造的 BER 触发切片越界 panic。
func ber2der(ber []byte) ([]byte, error) {
	if len(ber) == 0 {
		return nil, errors.New("ber2der: input ber is empty")
	}
	out := new(bytes.Buffer)
	obj, _, err := readObject(ber, 0)
	if err != nil {
		return nil, err
	}
	if err := obj.EncodeTo(out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// marshalLongLength 编码长度超过 127 的情况。
func marshalLongLength(out *bytes.Buffer, i int) error {
	for n := lengthLength(i); n > 0; n-- {
		if err := out.WriteByte(byte(i >> uint((n-1)*8))); err != nil {
			return err
		}
	}
	return nil
}

// lengthLength 计算编码长度值所需的字节数。
func lengthLength(i int) (numBytes int) {
	numBytes = 1
	for i > 255 {
		numBytes++
		i >>= 8
	}
	return
}

// encodeLength 按 DER 格式编码长度。
func encodeLength(out *bytes.Buffer, length int) error {
	if length >= 128 {
		l := lengthLength(length)
		if err := out.WriteByte(0x80 | byte(l)); err != nil {
			return err
		}
		return marshalLongLength(out, length)
	}
	return out.WriteByte(byte(length))
}

// readObject 从 ber[offset] 开始解析一个 TLV，返回对象与内容结束后的偏移。
// 解析规则：
//   - 标签 0x1F 表示高标签号形式，需逐字节读取并在每步校验边界；
//   - 长度 > 0x80 为长格式，长度字节数最多 4 且不允许前导零/负值；
//   - 长度 == 0x80 为不定长（BER），以 0x00 0x00 结束标记定位内容末尾；
//   - kind（b & 0x20）区分构造类型与基本类型，前者递归解析子对象。
func readObject(ber []byte, offset int) (asn1Object, int, error) {
	berLen := len(ber)
	if offset >= berLen {
		return nil, 0, errors.New("ber2der: offset is after end of ber data")
	}
	tagStart := offset
	b := ber[offset]
	offset++
	if offset >= berLen {
		return nil, 0, errors.New("ber2der: cannot move offset forward, end of ber data reached")
	}
	tag := int(b & 0x1F)
	if tag == 0x1F {
		tag = 0
		// 高标签号形式：逐字节读取，必须在每一步校验边界，避免恶意输入越界。
		for offset < berLen && ber[offset] >= 0x80 {
			tag = tag*128 + int(ber[offset]) - 0x80
			offset++
		}
		if offset >= berLen {
			return nil, 0, errors.New("ber2der: truncated high-tag-number form")
		}
		offset++
		if offset > berLen {
			return nil, 0, errors.New("ber2der: cannot move offset forward, end of ber data reached")
		}
	}
	tagEnd := offset
	kind := b & 0x20

	if offset >= berLen {
		return nil, 0, errors.New("ber2der: missing length octet")
	}
	var length int
	l := ber[offset]
	offset++
	if offset > berLen {
		return nil, 0, errors.New("ber2der: cannot move offset forward, end of ber data reached")
	}
	hack := 0
	if l > 0x80 {
		numberOfBytes := int(l & 0x7F)
		if numberOfBytes > 4 {
			return nil, 0, errors.New("ber2der: BER tag length too long")
		}
		if numberOfBytes == 0 || offset+numberOfBytes > berLen {
			return nil, 0, errors.New("ber2der: truncated BER length")
		}
		if numberOfBytes == 4 && ber[offset] > 0x7F {
			return nil, 0, errors.New("ber2der: BER tag length is negative")
		}
		if ber[offset] == 0x0 {
			return nil, 0, errors.New("ber2der: BER tag length has leading zero")
		}
		debugprint("--> (compute length) length bytes: % X\n", ber[offset:offset+numberOfBytes])
		for i := 0; i < numberOfBytes; i++ {
			length = length*256 + int(ber[offset])
			offset++
		}
	} else if l == 0x80 {
		markerIndex := bytes.LastIndex(ber[offset:], []byte{0x0, 0x0})
		if markerIndex == -1 {
			return nil, 0, errors.New("ber2der: Invalid BER format")
		}
		length = markerIndex
		hack = 2
	} else {
		length = int(l)
	}
	if length < 0 {
		return nil, 0, errors.New("ber2der: invalid negative value found in BER tag length")
	}
	contentEnd := offset + length
	if contentEnd > berLen {
		return nil, 0, errors.New("ber2der: BER tag length is more than available data")
	}

	var obj asn1Object
	if kind == 0 {
		obj = asn1Primitive{
			tagBytes: ber[tagStart:tagEnd],
			length:   length,
			content:  ber[offset:contentEnd],
		}
	} else {
		var subObjects []asn1Object
		for offset < contentEnd {
			subObj, next, err := readObject(ber[:contentEnd], offset)
			if err != nil {
				return nil, 0, err
			}
			subObjects = append(subObjects, subObj)
			offset = next
		}
		obj = asn1Structured{
			tagBytes: ber[tagStart:tagEnd],
			content:  subObjects,
		}
	}
	return obj, contentEnd + hack, nil
}

func debugprint(format string, a ...any) {
	// 保留调试钩子，默认不输出。
}
