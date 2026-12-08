// Command sn-pki 目前仅用于本地运行验证，实际能力位于 pkix/pki_utils/ 下各子包：
// 对称加解密（symmx）、摘要（hashx）、非对称签名验签（asymmx）、
// 证书与 CRL（certx / certbasex）、数字信封与 PKCS#7（envelopx / pkcs7x）、
// 密钥与 P10（kmsx / pkcs10x）、Shamir 秘密共享（shamirx）。
// 调用方应直接 import 对应子包；本入口暂不提供命令行功能。
package main

import "fmt"

func main() {
	s := "gopher"
	fmt.Printf("Hello and welcome, %s!\n", s)

	for i := 1; i <= 5; i++ {
		fmt.Println("i =", 100/i)
	}
}
