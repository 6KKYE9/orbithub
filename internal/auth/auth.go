// 鉴权层：OrbitHub 的轻量身份体系。不依赖任何外部认证服务，
// 用 HMAC 自签 Token，签发时把主体和有效期封进令牌，校验时验签名+验时效。
// 吊销走一个内存集合，生产环境可换成分布式存储。
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

// ErrBadToken 表示令牌签名不对或已损坏。
var ErrBadToken = errors.New("auth: 令牌无效")

// ErrExpired 表示令牌已过期。
var ErrExpired = errors.New("auth: 令牌已过期")

// ErrRevoked 表示令牌已被吊销。
var ErrRevoked = errors.New("auth: 令牌已吊销")

// Claims 是令牌里携带的身份信息。
type Claims struct {
	Subject  string // 主体，比如用户ID
	Role     string // 角色，用于 RBAC 联动
	ExpireAt int64  // 过期时间戳（秒）
	Nonce    string // 随机串，保证每次签发令牌都不一样
	Mac      string // 签名串，校验时比对用
}

// Service 是鉴权服务，持有签名密钥和吊销名单。
type Service struct {
	secret  []byte
	mu      sync.RWMutex
	revoked map[string]bool
}

// OpenService 用给定密钥串创建鉴权服务。
func OpenService(secret string) *Service {
	if secret == "" {
		// 没给密钥就现场搓一个随机密钥，重启后旧令牌全部失效。
		b := make([]byte, 32)
		rand.Read(b)
		secret = hex.EncodeToString(b)
	}
	return &Service{secret: []byte(secret), revoked: map[string]bool{}}
}

// Issue 给某个主体签发一张令牌，有效期 duration。
func (s *Service) Issue(subject, role string, duration time.Duration) (string, error) {
	if subject == "" {
		return "", errors.New("auth: 主体不能为空")
	}
	nonceBytes := make([]byte, 8)
	if _, err := rand.Read(nonceBytes); err != nil {
		return "", err
	}
	c := Claims{
		Subject:  subject,
		Role:     role,
		ExpireAt: time.Now().Add(duration).Unix(),
		Nonce:    hex.EncodeToString(nonceBytes),
	}
	return s.sign(c), nil
}

// Verify 校验令牌，返回里面的 Claims。签名错/过期/被吊销都返回对应错误。
func (s *Service) Verify(token string) (Claims, error) {
	c, err := parse(token)
	if err != nil {
		return Claims{}, err
	}
	// 重新算签名比对，防篡改。
	expect := s.mac([]byte(c.Subject + "|" + c.Role + "|" + itoa(c.ExpireAt) + "|" + c.Nonce))
	if !hmac.Equal(expect, mustDecode(c.Mac)) {
		return Claims{}, ErrBadToken
	}
	if time.Now().Unix() > c.ExpireAt {
		return Claims{}, ErrExpired
	}
	s.mu.RLock()
	revoked := s.revoked[c.Nonce]
	s.mu.RUnlock()
	if revoked {
		return Claims{}, ErrRevoked
	}
	return c, nil
}

// Revoke 吊销某张令牌（按 nonce 记黑名单）。
func (s *Service) Revoke(token string) error {
	c, err := parse(token)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.revoked[c.Nonce] = true
	s.mu.Unlock()
	return nil
}

// sign 把 Claims 拼成 "主体|角色|过期|随机|签名" 的单字符串令牌。
func (s *Service) sign(c Claims) string {
	payload := c.Subject + "|" + c.Role + "|" + itoa(c.ExpireAt) + "|" + c.Nonce
	mac := s.mac([]byte(payload))
	return payload + "|" + hex.EncodeToString(mac)
}

func (s *Service) mac(b []byte) []byte {
	h := hmac.New(sha256.New, s.secret)
	h.Write(b)
	return h.Sum(nil)
}
