// 配置层：运行期可变的配置中心。和传统"启动时读一份配置文件"不同，
// OrbitHub 的配置活在一个盒子里，可以热改、可以查，而且每次变更都会
// 向信号总线投一条 config.changed 信号，让关心它的模块即时响应。
package config

import (
	"errors"
	"sync"
)

// ErrEmptyKey 表示配置键为空。
var ErrEmptyKey = errors.New("config: 键不能为空")

// Center 是配置中心，底层复用可信存储接口。
type Center struct {
	mu       sync.RWMutex
	values   map[string]string
	onChange func(key, value string)
}

// Open 创建配置中心，onChange 在每次成功写入后被调用（可为 nil）。
func Open(onChange func(key, value string)) *Center {
	return &Center{values: map[string]string{}, onChange: onChange}
}

// Set 写入或覆盖一个配置项。
func (c *Center) Set(key, value string) error {
	if key == "" {
		return ErrEmptyKey
	}
	c.mu.Lock()
	c.values[key] = value
	c.mu.Unlock()
	if c.onChange != nil {
		c.onChange(key, value)
	}
	return nil
}

// Get 读取一个配置项，不存在返回空串（不报错，方便默认值处理）。
func (c *Center) Get(key string) string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.values[key]
}

// Keys 列出当前所有配置键。
func (c *Center) Keys() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	ks := make([]string, 0, len(c.values))
	for k := range c.values {
		ks = append(ks, k)
	}
	return ks
}
