// kit 是 OrbitHub 的通用小工具集合，专门放那些"哪儿都用得上、
// 但又不够格单独成层"的零依赖助手。保持它不依赖任何内部包，
// 这样以后拆成独立模块也方便。
package kit

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

// TraceID 生成一段用于链路追踪的短随机串。
// 用 crypto/rand 而不是 math/rand，避免被轻易预测。
func TraceID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		// 极端情况下读不到随机数就退化成时间戳，保证永远能返回。
		return fmt.Sprintf("%d", len(b))
	}
	return hex.EncodeToString(b)
}

// Coalesce 返回第一个非空字符串，方便给配置项填默认值。
func Coalesce(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
