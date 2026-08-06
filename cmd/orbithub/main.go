// OrbitHub 入口：把信号层、流控层、可信存储层、呈现层组装成
// 一个能直接跑起来的最小后台。这里只演示核心骨架，不堆业务逻辑，
// 真实项目里每条业务路由都是往 Engine 上 Register 一条处理链。
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"orbithub/internal/flux"
	"orbithub/internal/prism"
	"orbithub/internal/signal"
	"orbithub/internal/vault"
	"orbithub/pkg/kit"
)

// 全局装配：总线、引擎、盒子都只建一次。
var (
	bus   = signal.OpenBus()
	engine = flux.NewEngine(64)
	box    = vault.OpenMemBox()
)

// 把一条业务处理链注册到引擎上。这里就是 OrbitHub 所谓的
// "路由即信号"——外部请求、定时器、MQ 消息最终都走到同一条链。
func bootstrap() {
	// 示例路由：给存储盒子写一条记录。
	engine.Register("vault.put", func(route string, p map[string]any) (map[string]any, error) {
		key, _ := p["key"].(string)
		val, _ := p["value"].(string)
		if key == "" {
			return nil, fmt.Errorf("key 不能为空")
		}
		if err := box.Put(key, []byte(val)); err != nil {
			return nil, err
		}
		return map[string]any{"key": key, "stored": true}, nil
	})

	// 示例路由：从盒子读一条记录。
	engine.Register("vault.get", func(route string, p map[string]any) (map[string]any, error) {
		key, _ := p["key"].(string)
		raw, err := box.Get(key)
		if err != nil {
			return nil, err
		}
		return map[string]any{"key": key, "value": string(raw)}, nil
	})

	// 示例路由：列出盒子里所有键。
	engine.Register("vault.list", func(route string, p map[string]any) (map[string]any, error) {
		return map[string]any{"keys": box.Keys()}, nil
	})

	// 心跳路由也走统一入口，保持"一切皆信号"的一致性。
	engine.Register("healthz", func(route string, p map[string]any) (map[string]any, error) {
		return map[string]any{"status": "alive", "routes": engine.Routes()}, nil
	})
}

// 接收 HTTP 请求，转成信号丢进总线，再由引擎跑处理链。
func httpHandler(w http.ResponseWriter, r *http.Request) {
	trace := kit.TraceID()
	body, _ := io.ReadAll(r.Body)

	var p map[string]any
	if len(body) > 0 {
		_ = json.Unmarshal(body, &p)
	}
	if p == nil {
		p = map[string]any{}
	}
	// 把请求路径统一规整成信号路由：去掉 /api/ 前缀和首尾斜杠。
	route := strings.Trim(r.URL.Path, "/")
	route = trimPrefix(route, "api/")
	p["__trace"] = trace

	sig := signal.New("http", route, p)
	bus.Publish(sig)

	out, err := engine.Run(route, p)
	if err != nil {
		writeJSON(w, prism.Fail(1, err.Error()))
		return
	}
	writeJSON(w, prism.OK(out))
}

func trimPrefix(s, prefix string) string {
	if len(s) >= len(prefix) && s[:len(prefix)] == prefix {
		return s[len(prefix):]
	}
	return s
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	bootstrap()

	addr := kit.Coalesce(os.Getenv("ORBIT_ADDR"), ":8080")
	mux := http.NewServeMux()
	mux.HandleFunc("/api/", httpHandler)
	mux.HandleFunc("/healthz", httpHandler)

	fmt.Printf("OrbitHub 已启动，监听 %s ，已注册路由: %v\n", addr, engine.Routes())
	if err := http.ListenAndServe(addr, mux); err != nil {
		fmt.Fprintf(os.Stderr, "服务退出: %v\n", err)
		os.Exit(1)
	}
}
