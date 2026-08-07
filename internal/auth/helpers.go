package auth

import (
	"encoding/hex"
	"strconv"
	"strings"
)

// parse 把令牌字符串拆回 Claims，不做签名校验（校验由 Verify 负责）。
func parse(token string) (Claims, error) {
	parts := strings.Split(token, "|")
	if len(parts) != 5 {
		return Claims{}, ErrBadToken
	}
	exp, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil {
		return Claims{}, ErrBadToken
	}
	return Claims{
		Subject:  parts[0],
		Role:     parts[1],
		ExpireAt: exp,
		Nonce:    parts[3],
		Mac:      parts[4],
	}, nil
}

func mustDecode(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

func itoa(v int64) string {
	return strconv.FormatInt(v, 10)
}
