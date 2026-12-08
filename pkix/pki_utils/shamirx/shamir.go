// Package shamirx 实现 Shamir 门限秘密共享：把密钥拆成若干分片，
// 集齐门限数量的分片后通过有限域上的拉格朗日插值还原。
//
// 分片格式：每个 256 位明文块对应一组 (x, y)，各自编码为 44 字符的
// URL-safe Base64，拼接为 88 字符；一个分片可含多组，因此长度必须是
// 88 的整数倍。所有运算在 DefaultPrimeStr 指定的素数域内进行。
package shamirx

import (
	"errors"
	"fmt"
	"math/big"
)

// 门限分片与还原使用的哨兵错误。
var (
	// ErrCannotRequireMoreShares 门限值大于分片总数时返回。
	ErrCannotRequireMoreShares = errors.New("cannot require more shares then existing")
	// ErrOneOfTheSharesIsInvalid 分片格式或数值非法时返回。
	ErrOneOfTheSharesIsInvalid = errors.New("one of the shares is invalid")
)

const (
	// DefaultPrimeStr 有限域素数（十进制字符串）。
	// shamir_util.go 在包初始化时把它解析为包级变量 prime。
	DefaultPrimeStr = "115792089237316195423570985008687907853269984665640564039457584007913129639747"
)

// Create 把 raw 拆成 shares 个分片，任意 minimum 个即可还原（门限方案）。
// 实现上把明文切成 256 位整数块，每块构造一个 minimum-1 次多项式，
// 常数项为明文块，其余系数取素数域内互不重复的随机数。
// minimum 与 shares 必须为正且 minimum <= shares；空密钥返回错误。
func Create(minimum int, shares int, raw string) ([]string, error) {
	if minimum > shares {
		return []string{""}, ErrCannotRequireMoreShares
	}
	if minimum < 1 || shares < 1 {
		return nil, fmt.Errorf("shamir: minimum 与 shares 必须为正数 (minimum=%d, shares=%d)", minimum, shares)
	}
	secret, err := splitByteToInt([]byte(raw))
	if err != nil {
		return nil, err
	}
	if len(secret) == 0 {
		return nil, errors.New("shamir: 空密钥无法分片")
	}

	numbers := []*big.Int{big.NewInt(0)}
	polynomial := make([][]*big.Int, len(secret))
	for i := range polynomial {
		polynomial[i] = make([]*big.Int, minimum)
		polynomial[i][0] = secret[i]
		for j := range polynomial[i][1:] {
			number, err := random()
			if err != nil {
				return nil, err
			}
			for inNumbers(numbers, number) {
				number, err = random()
				if err != nil {
					return nil, err
				}
			}
			numbers = append(numbers, number)
			polynomial[i][j+1] = number
		}
	}

	result := make([]string, shares)
	for i := range result {
		for j := range polynomial {
			number, err := random()
			if err != nil {
				return nil, err
			}
			for inNumbers(numbers, number) {
				number, err = random()
				if err != nil {
					return nil, err
				}
			}
			numbers = append(numbers, number)
			result[i] += toBase64(number)
			result[i] += toBase64(evaluatePolynomial(polynomial[j], number))
		}
	}
	return result, nil
}

// Combine 用拉格朗日插值还原密钥。
// 要求分片非空、格式合法且各分片的 88 字符分组数一致，
// 否则返回错误；分片数量不足门限时得到的不是原始密钥。
func Combine(shares []string) (string, error) {
	if len(shares) == 0 {
		return "", errors.New("shamir: 没有提供任何分片")
	}
	secrets := make([][][]*big.Int, len(shares))
	partCount := -1
	for i, share := range shares {
		if !IsValidShare(share) {
			return "", ErrOneOfTheSharesIsInvalid
		}
		// 88 字符 = 44 字符 x 坐标 + 44 字符 y 坐标，对应一个明文块。
		count := len(share) / 88
		if partCount == -1 {
			partCount = count
		} else if count != partCount {
			return "", fmt.Errorf("shamir: 分片长度不一致 (期望 %d 组, 实际 %d 组)", partCount, count)
		}
		secrets[i] = make([][]*big.Int, count)
		for j := 0; j < count; j++ {
			block := share[j*88 : (j+1)*88]
			secrets[i][j] = []*big.Int{
				fromBase64(block[:44]),
				fromBase64(block[44:]),
			}
		}
	}

	secret := make([]*big.Int, partCount)
	for j := range secret {
		secret[j] = big.NewInt(0)
		for i := range secrets {
			origin := secrets[i][j][0]
			originY := secrets[i][j][1]
			numerator := big.NewInt(1)
			denominator := big.NewInt(1)
			for k := range secrets {
				if k == i {
					continue
				}
				current := secrets[k][j][0]
				negative := new(big.Int).Mul(current, big.NewInt(-1))
				added := new(big.Int).Sub(origin, current)
				numerator.Mul(numerator, negative)
				numerator.Mod(numerator, prime)
				denominator.Mul(denominator, added)
				denominator.Mod(denominator, prime)
			}
			working := new(big.Int).Set(originY)
			working.Mul(working, numerator)
			working.Mul(working, modInverse(denominator))
			secret[j].Add(secret[j], working)
			secret[j].Mod(secret[j], prime)
		}
	}
	secretBytes, err := mergeIntToByte(secret)
	if err != nil {
		return "", err
	}
	return string(secretBytes), nil
}

// IsValidShare 校验分片长度是否为 88 的整数倍，且每个 44 字符块可解码。
func IsValidShare(candidate string) bool {
	if len(candidate) == 0 || len(candidate)%88 != 0 {
		return false
	}
	count := len(candidate) / 44
	for j := 0; j < count; j++ {
		part := candidate[j*44 : (j+1)*44]
		decode := fromBase64(part)
		if decode.Sign() < 0 || decode.Cmp(prime) > 0 {
			return false
		}
	}
	return true
}
