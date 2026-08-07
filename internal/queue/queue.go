// 队列层：演示"第三种信号源"。HTTP 和定时器是外部触发，队列代表
// 系统内部产生的事件——比如别的模块算完一个结果，想通知下游处理。
// Queue 把消息暂存，再由 Drain 把它们逐条翻译成 Signal 投进总线，
// 这样内部事件和外部请求走的是完全相同的处理链路。
package queue

import (
	"sync"

	"orbithub/internal/signal"
)

// Queue 是一个简单的消息暂存队列，线程安全。
type Queue struct {
	mu   sync.Mutex
	msgs []signal.Signal
}

// Open 创建空队列。
func Open() *Queue {
	return &Queue{}
}

// Enqueue 把一条信号放进队列（比如别的模块产出的内部事件）。
func (q *Queue) Enqueue(s signal.Signal) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.msgs = append(q.msgs, s)
}

// Drain 取出当前所有消息，逐条投递给总线，然后清空队列。
// 返回本次投递的消息条数。
func (q *Queue) Drain(bus *signal.Bus) int {
	q.mu.Lock()
	batch := q.msgs
	q.msgs = nil
	q.mu.Unlock()

	for _, s := range batch {
		bus.Publish(s)
	}
	return len(batch)
}

// Len 返回当前积压的消息数。
func (q *Queue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.msgs)
}
