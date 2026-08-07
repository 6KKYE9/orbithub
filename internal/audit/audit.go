// 审计层：把每条信号的处理结果留痕，方便事后追溯"谁、在什么时刻、
// 对什么路由、做了什么、成没成"。审计记录进一个只能追加的环形盒，
// 旧记录超出容量会被自然覆盖，不会无限吃内存。
package audit

import (
	"sync"
	"time"
)

// Record 是一条审计记录。
type Record struct {
	At      time.Time `json:"at"`
	Subject string    `json:"subject"` // 操作主体，未鉴权时记 anonymous
	Route   string    `json:"route"`   // 被处理的路由
	Kind    string    `json:"kind"`    // 信号来源
	OK      bool      `json:"ok"`      // 处理是否成功
	Detail  string    `json:"detail"`  // 成功时的概要或失败时的原因
}

// Ring 是审计记录的环形存储，写满后覆盖最旧的。
type Ring struct {
	mu   sync.Mutex
	buf  []Record
	head int
	full bool
	cap  int
}

// OpenRing 创建容量为 cap 的审计环（cap 至少 16）。
func OpenRing(cap int) *Ring {
	if cap < 16 {
		cap = 16
	}
	return &Ring{buf: make([]Record, cap), cap: cap}
}

// Append 追加一条审计记录。
func (r *Ring) Append(rec Record) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf[r.head] = rec
	r.head = (r.head + 1) % r.cap
	if r.head == 0 {
		r.full = true
	}
}

// Query 返回最近的若干条记录（最新的在前）。
// 如果 subject 非空，只返回该主体的记录。
func (r *Ring) Query(limit int, subject string) []Record {
	r.mu.Lock()
	defer r.mu.Unlock()
	if limit <= 0 || limit > r.cap {
		limit = r.cap
	}

	total := r.cap
	if !r.full {
		total = r.head
	}

	out := make([]Record, 0, limit)
	// 从最新往旧遍历
	for i := 0; i < total; i++ {
		idx := (r.head - 1 - i + r.cap) % r.cap
		rec := r.buf[idx]
		if subject != "" && rec.Subject != subject {
			continue
		}
		out = append(out, rec)
		if len(out) >= limit {
			break
		}
	}
	return out
}
