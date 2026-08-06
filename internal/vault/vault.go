// 可信存储层：OrbitHub 不绑定任何数据库，存储被抽象成"可信盒子"。
// 默认实现是进程内的内存盒子，后面可以替换成文件盒子、网络盒子，
// 只要满足 Store 接口就行。这样上层业务永远不感知底层用的是啥。
package vault

import (
	"errors"
	"sync"
)

// ErrNotFound 表示要找的键不在盒子里。
var ErrNotFound = errors.New("vault: 键不存在")

// Store 是存储能力的统一接口。
type Store interface {
	Put(key string, value []byte) error
	Get(key string) ([]byte, error)
	Del(key string) error
	Keys() []string
}

// MemBox 是最简单的内存实现，适合演示和单实例场景。
type MemBox struct {
	mu   sync.RWMutex
	data map[string][]byte
}

// OpenMemBox 开一个空的内存盒子。
func OpenMemBox() *MemBox {
	return &MemBox{data: map[string][]byte{}}
}

// Put 写入或覆盖一个键。
func (m *MemBox) Put(key string, value []byte) error {
	if key == "" {
		return errors.New("vault: 空键不允许写入")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]byte, len(value))
	copy(cp, value)
	m.data[key] = cp
	return nil
}

// Get 读取一个键，不存在返回 ErrNotFound。
func (m *MemBox) Get(key string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.data[key]
	if !ok {
		return nil, ErrNotFound
	}
	cp := make([]byte, len(v))
	copy(cp, v)
	return cp, nil
}

// Del 删除一个键。
func (m *MemBox) Del(key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.data[key]; !ok {
		return ErrNotFound
	}
	delete(m.data, key)
	return nil
}

// Keys 列出当前所有键。
func (m *MemBox) Keys() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ks := make([]string, 0, len(m.data))
	for k := range m.data {
		ks = append(ks, k)
	}
	return ks
}
