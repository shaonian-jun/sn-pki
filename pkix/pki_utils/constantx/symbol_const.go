// 本文件集中定义常用的 ASCII 分隔符与符号常量，避免业务代码中散落字面量。
// 包级说明见 key_const.go。

package constantx

// Colon 冒号 (:)，如 host:port、user:group、键值分隔
const Colon = ":"

// Comma 逗号 (,)，如列表、cpuset 分隔
const Comma = ","

// And 与符号 (&)，如 URL 查询参数连接
const And = "&"

// Question 问号 (?)，如 URL 查询串起始
const Question = "?"

// Eq 等号 (=)，如赋值或键值分隔
const Eq = "="

// Dot 点 (.)，如文件扩展名、目录后缀、user.group
const Dot = "."

// Underline 下划线 (_)，如文件名安全化、命名拼接
const Underline = "_"

// VerticalBar 竖线 (|)，如字段分隔
const VerticalBar = "|"

// RN 回车换行
const RN = "\r\n"

// BackslashN 换行
const BackslashN = "\n"

// Tab Tab 空格
const Tab = "\t"

// Sharp 井号 (#)
const Sharp = "#"

// Sharp3 三个井号 (###)
const Sharp3 = "###"

// Slash 正斜杠 (/)，路径分隔
const Slash = "/"

// Slash2 双正斜杠 (//)
const Slash2 = "//"

// Wildcard 通配符 (*)
const Wildcard = `*`

// Delimiter 分号 (;)，如 NetCmd 多段分隔
const Delimiter = ";"

// Hyphen 短横线 (-)
const Hyphen = "-"

// Hyphen2 双短横线 (--)
const Hyphen2 = "--"

// QuoteEscape 双引号 (")
const QuoteEscape = `"`

// At @ 符
const At = "@"

// Apostrophe 撇号 (')
const Apostrophe = "'"

// LeftCurlyBrace 左花括号 ({)
const LeftCurlyBrace = "{"

// RightCurlyBrace 右花括号 (})
const RightCurlyBrace = "}"

// LeftSquareBracket 左方括号 ([)
const LeftSquareBracket = "["

// RightSquareBracket 右方括号 (])
const RightSquareBracket = "]"

// SquareBracket 空方括号 ([])
const SquareBracket = "[]"

// InvalidLeftQuote 非标准左单引号 (‘)
const InvalidLeftQuote = "‘"

// InvalidRightQuote 非标准右单引号 (’)
const InvalidRightQuote = "’"
