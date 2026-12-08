package p7bx

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

// TestP7BJSONContract 校验 P7B 的 json tag 对外契约。
func TestP7BJSONContract(t *testing.T) {
	p := P7B{CaAlias: "root", CaName: "CA", SuperCA: "super", SecondCA: "second",
		CertType: "ECC", ValidityDate: "2026-12-08", P7Data: "BASE64"}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"caAlias", "caName", "superCA", "secondCA", "certType", "validityDate", "p7Data"} {
		if _, ok := got[key]; !ok {
			t.Errorf("缺少 json 字段 %q", key)
		}
	}
	var round P7B
	if err := json.Unmarshal(b, &round); err != nil || !reflect.DeepEqual(round, p) {
		t.Fatalf("往返不一致: %+v, err=%v", round, err)
	}
}

// TestDeprecatedP7BAlias 确认历史类型名与新类型等价。
func TestDeprecatedP7BAlias(t *testing.T) {
	var old P7b
	var now P7B
	if reflect.TypeOf(old) != reflect.TypeOf(now) {
		t.Fatal("P7b 别名应与 P7B 完全相同")
	}
}

// TestP7BCertInfoJSON 校验摘要结构的字段名与嵌套明细。
func TestP7BCertInfoJSON(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	info := P7BCertInfo{
		Cert1stName: "root", Cert2stName: "second",
		Cert1stStartTime: start, Cert1stEndTime: start.AddDate(1, 0, 0),
		CertType: "SM2",
	}
	detail := P7BCertDetail{P7BCertInfo: &info, Alias: "alias", Cert1stEndDate: "2027-01-01"}
	b, err := json.Marshal(detail)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"cert1stName", "cert2stName", "certType", "alias", "cert1stEndDate"} {
		if _, ok := got[key]; !ok {
			t.Errorf("缺少 json 字段 %q", key)
		}
	}
	// 历史字段名 2st 保持兼容，其 json tag 不变。
	if _, ok := got["cert2stName"]; !ok {
		t.Error("cert2stName 应保持原有 json tag")
	}
}

// TestDeprecatedCertInfoAliases 校验摘要与明细的历史别名。
func TestDeprecatedCertInfoAliases(t *testing.T) {
	var a P7bCertInfo
	var b P7BCertInfo
	var c P7bCertDetail
	var d P7BCertDetail
	if reflect.TypeOf(a) != reflect.TypeOf(b) || reflect.TypeOf(c) != reflect.TypeOf(d) {
		t.Fatal("P7bCertInfo / P7bCertDetail 别名应等价新类型")
	}
}

// TestKeynode 校验密钥节点结构体。
func TestKeynode(t *testing.T) {
	n := Keynode{Signature: Signature{Serialnum: "s1"}, Exchange: Exchange{Serialnum: "e1"}}
	if n.Signature.Serialnum != "s1" || n.Exchange.Serialnum != "e1" {
		t.Fatal("Keynode 字段赋值异常")
	}
}
