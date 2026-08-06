// 信号层：负责把外部请求、定时任务、消息队列事件统一抽象成"信号"。
// 信号是 OrbitHub 里一切处理的起点，和传统的 HTTP handler 不同，它把
// 输入来源和后续处理解耦，让同一个业务流能同时被接口、定时器和外部 MQ 触发。
package signal

import (
	"sync"
	"time"
)

// Signal 描述一条进入系统的信号。
type Signal struct {
	// Kind 表示信号来源分类，比如 http / timer / queue。
	Kind string
	// Route 是业务路由，相当于传统后台里的"接口路径"，但更扁平。
	Route string
	// Payload 是这次信号携带的原始数据。
	Payload map[string]any
	// At 是信号产生的时刻，用来做时序诊断。
	At time.Time
}

// New 构造一条信号，少传字段时给默认值，避免上层到处判空。
func New(kind, route string, payload map[string]any) Signal {
	if payload == nil {
		payload = map[string]any{}
	}
	return Signal{Kind: kind, Route: route, Payload: payload, At: time.Now()}
}

// Bus 是信号的收发中枢，所有信号先投递到这里再被处理层消费。
type Bus struct {
	mu   sync.Mutex
	subs map[string][]chan Signal
}

// OpenBus 创建一条干净的信号总线。
func OpenBus() *Bus {
	return &Bus{subs: map[string][]chan Signal{}}
}

// Subscribe 订阅某个路由的信号，返回只读通道供处理层监听。
func (b *Bus) Subscribe(route string) <-chan Signal {
	b.mu.Lock()
	defer b.mu.Unlock()
	ch := make(chan Signal, 64)
	b.subs[route] = append(b.subs[route], ch)
	return ch
}

// Publish 把信号投递给所有订阅了该路由的处理者。
// 没有订阅者时信号直接丢弃，不会阻塞发布方——这点很重要，
// 信号源（比如定时器）不应该因为没人处理就被卡住。
func (b *Bus) Publish(s Signal) {
	b.mu.Lock()
	chs := b.subs[s.Route]
	b.mu.Unlock()
	for _, ch := range chs {
		select {
		case ch <- s:
		default:
			// 通道满了就跳过，保证发布方永远不被拖慢。
		}
	}
}
