// 流控层：接收信号层投递来的 Signal，按规则编排处理顺序，
// 并调用 Vault 完成可信存储的读写。它不关心信号从哪来，
// 只关心"这条信号该走哪条处理链、要不要限流、出错了怎么兜底"。
package flux

import (
	"fmt"
	"sync"
)

// Handler 是一条处理链上的单个环节。
type Handler func(route string, payload map[string]any) (map[string]any, error)

// Guard 是处理链执行前的关卡，返回 error 就直接拦下信号，
// 连后面的 handlers 都不会跑。用来做鉴权、权限校验这类横切关注点。
type Guard func(route string, payload map[string]any) error

// Flow 表示一条信号对应的完整处理流。
type Flow struct {
	route    string
	guards   []Guard
	handlers []Handler
}

// Engine 是流控引擎，持有所有已注册的处理流。
type Engine struct {
	mu    sync.RWMutex
	flows map[string]*Flow
	// gate 用来做简单的并发闸门，避免单条路由被突发流量冲垮。
	gate chan struct{}
}

// NewEngine 创建引擎，concurrency 控制全局同时处理的信号上限。
func NewEngine(concurrency int) *Engine {
	if concurrency < 1 {
		concurrency = 1
	}
	return &Engine{
		flows: map[string]*Flow{},
		gate:  make(chan struct{}, concurrency),
	}
}

// Register 注册某条路由对应的处理链。
func (e *Engine) Register(route string, hs ...Handler) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if f, ok := e.flows[route]; ok {
		f.handlers = hs
		return
	}
	e.flows[route] = &Flow{route: route, handlers: hs}
}

// GuardRoute 给某条已注册路由追加前置关卡。同一个路由可以叠加多个关卡，
// 按添加顺序依次执行，任一关卡拦下信号就整体返回错误。
func (e *Engine) GuardRoute(route string, g Guard) {
	e.mu.Lock()
	defer e.mu.Unlock()
	f, ok := e.flows[route]
	if !ok {
		f = &Flow{route: route}
		e.flows[route] = f
	}
	f.guards = append(f.guards, g)
}

// Run 执行一条信号的处理链。先过所有前置关卡，再按顺序串联 handlers，
// 前一个的输出作为后一个的输入；任一环节报错就整体返回错误。
func (e *Engine) Run(route string, payload map[string]any) (map[string]any, error) {
	e.mu.RLock()
	flow, ok := e.flows[route]
	e.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("未注册的处理流: %s", route)
	}

	e.gate <- struct{}{}
	defer func() { <-e.gate }()

	for _, g := range flow.guards {
		if err := g(route, payload); err != nil {
			return nil, fmt.Errorf("%s 被关卡拦截: %w", route, err)
		}
	}

	current := payload
	for _, h := range flow.handlers {
		out, err := h(route, current)
		if err != nil {
			return nil, fmt.Errorf("%s 处理失败: %w", route, err)
		}
		current = out
	}
	return current, nil
}

// Routes 返回当前所有已注册路由名，给控制台展示用。
func (e *Engine) Routes() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	rs := make([]string, 0, len(e.flows))
	for k := range e.flows {
		rs = append(rs, k)
	}
	return rs
}
