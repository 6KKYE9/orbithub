// OrbitHub 入口：把信号层、流控层、可信存储层、呈现层，以及新增的
// 鉴权/权限/审计/配置/队列层组装成一个能直接跑的企业级后台骨架。
// 每条业务路由都是往 Engine 上 Register 一条处理链，需要保护的路由
// 再用 GuardRoute 挂上鉴权/权限关卡。
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"orbithub/internal/audit"
	"orbithub/internal/auth"
	"orbithub/internal/config"
	"orbithub/internal/flux"
	"orbithub/internal/prism"
	"orbithub/internal/queue"
	"orbithub/internal/rbac"
	"orbithub/internal/signal"
	"orbithub/internal/vault"
	"orbithub/pkg/kit"
)

// 全局装配：总线、引擎、各能力层都只建一次。
var (
	bus       = signal.OpenBus()
	engine    = flux.NewEngine(64)
	box       = vault.OpenMemBox()
	authSvc   = auth.OpenService(kit.Coalesce(os.Getenv("ORBIT_SECRET"), "orbithub-default-secret"))
	rbacMdl   = rbac.Open()
	auditRing = audit.OpenRing(256)
	configC   = config.Open(func(key, value string) {
		// 配置变更时向总线投一条信号，关心它的模块自行响应。
		bus.Publish(signal.New("system", "config.changed", map[string]any{"key": key, "value": value}))
	})
	msgQ = queue.Open()
)

// requirePerm 返回一个关卡函数：要求信号携带的令牌角色具备指定权限点。
func requirePerm(perm string) flux.Guard {
	return func(route string, p map[string]any) error {
		token, _ := p["token"].(string)
		if token == "" {
			return fmt.Errorf("缺少令牌")
		}
		claims, err := authSvc.Verify(token)
		if err != nil {
			return err
		}
		// 把主体和角色写回 payload，后续 handler 可直接用。
		p["__subject"] = claims.Subject
		p["__role"] = claims.Role
		return rbacMdl.Check(claims.Role, perm)
	}
}

// bootstrap 注册所有路由与关卡。这里就是 OrbitHub 的"能力清单"。
func bootstrap() {
	// ----- 基础存储路由（演示用，免鉴权方便上手）-----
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
	engine.Register("vault.get", func(route string, p map[string]any) (map[string]any, error) {
		key, _ := p["key"].(string)
		raw, err := box.Get(key)
		if err != nil {
			return nil, err
		}
		return map[string]any{"key": key, "value": string(raw)}, nil
	})
	engine.Register("vault.list", func(route string, p map[string]any) (map[string]any, error) {
		return map[string]any{"keys": box.Keys()}, nil
	})

	// ----- 鉴权路由 -----
	engine.Register("auth.issue", func(route string, p map[string]any) (map[string]any, error) {
		subject, _ := p["subject"].(string)
		role, _ := p["role"].(string)
		if role == "" {
			role = "guest"
		}
		ttl := 2 * time.Hour
		if v, ok := p["ttl"].(float64); ok && v > 0 {
			ttl = time.Duration(v) * time.Second
		}
		token, err := authSvc.Issue(subject, role, ttl)
		if err != nil {
			return nil, err
		}
		return map[string]any{"token": token, "expires_in": int(ttl.Seconds())}, nil
	})
	engine.Register("auth.revoke", func(route string, p map[string]any) (map[string]any, error) {
		token, _ := p["token"].(string)
		if err := authSvc.Revoke(token); err != nil {
			return nil, err
		}
		return map[string]any{"revoked": true}, nil
	})

	// ----- 权限路由 -----
	engine.Register("rbac.grant", func(route string, p map[string]any) (map[string]any, error) {
		role, _ := p["role"].(string)
		perms, _ := p["perms"].([]any)
		if role == "" {
			return nil, fmt.Errorf("role 不能为空")
		}
		strs := make([]string, 0, len(perms))
		for _, x := range perms {
			if s, ok := x.(string); ok {
				strs = append(strs, s)
			}
		}
		rbacMdl.Grant(role, strs...)
		return map[string]any{"role": role, "granted": strs}, nil
	})
	engine.Register("rbac.roles", func(route string, p map[string]any) (map[string]any, error) {
		return map[string]any{"roles": rbacMdl.Roles()}, nil
	})

	// ----- 配置路由 -----
	engine.Register("config.set", func(route string, p map[string]any) (map[string]any, error) {
		key, _ := p["key"].(string)
		val, _ := p["value"].(string)
		if err := configC.Set(key, val); err != nil {
			return nil, err
		}
		return map[string]any{"key": key, "set": true}, nil
	})
	engine.Register("config.get", func(route string, p map[string]any) (map[string]any, error) {
		key, _ := p["key"].(string)
		return map[string]any{"key": key, "value": configC.Get(key)}, nil
	})
	engine.Register("config.keys", func(route string, p map[string]any) (map[string]any, error) {
		return map[string]any{"keys": configC.Keys()}, nil
	})
	// 配置变更信号的处理：演示"内部事件驱动"。
	engine.Register("config.changed", func(route string, p map[string]any) (map[string]any, error) {
		// 仅做审计留痕，不返回给外部。
		auditRing.Append(audit.Record{
			At:      time.Now(),
			Subject: "system",
			Route:   "config.changed",
			Kind:    "system",
			OK:      true,
			Detail:  fmt.Sprintf("%v=%v", p["key"], p["value"]),
		})
		return map[string]any{"noticed": true}, nil
	})

	// ----- 队列路由（演示内部事件源）-----
	engine.Register("queue.publish", func(route string, p map[string]any) (map[string]any, error) {
		target, _ := p["target"].(string)
		payload, _ := p["payload"].(map[string]any)
		if payload == nil {
			payload = map[string]any{}
		}
		msgQ.Enqueue(signal.New("queue", target, payload))
		return map[string]any{"queued": true, "pending": msgQ.Len()}, nil
	})
	engine.Register("queue.drain", func(route string, p map[string]any) (map[string]any, error) {
		n := msgQ.Drain(bus)
		return map[string]any{"drained": n}, nil
	})

	// ----- 审计查询路由 -----
	engine.Register("audit.query", func(route string, p map[string]any) (map[string]any, error) {
		limit := 20
		if v, ok := p["limit"].(float64); ok && v > 0 {
			limit = int(v)
		}
		subject, _ := p["subject"].(string)
		recs := auditRing.Query(limit, subject)
		return map[string]any{"count": len(recs), "records": recs}, nil
	})

	// ----- 心跳 -----
	engine.Register("healthz", func(route string, p map[string]any) (map[string]any, error) {
		return map[string]any{"status": "alive", "routes": engine.Routes()}, nil
	})

	// ----- 给敏感路由挂关卡 -----
	// 存储写操作需要 vault:write 权限，读取免保护（演示分级）。
	engine.GuardRoute("vault.put", requirePerm("vault:write"))
	// 鉴权签发只给 admin 角色。
	rbacMdl.Grant("admin", "vault:write", "auth:issue", "rbac:manage", "config:write", "audit:read")
	rbacMdl.Grant("operator", "vault:write", "config:write")
	engine.GuardRoute("auth.issue", requirePerm("auth:issue"))
	engine.GuardRoute("rbac.grant", requirePerm("rbac:manage"))
	engine.GuardRoute("config.set", requirePerm("config:write"))
	engine.GuardRoute("config.keys", requirePerm("config:write"))
	engine.GuardRoute("audit.query", requirePerm("audit:read"))

	// 预置一个演示管理员账户，方便上手体验鉴权链路。
	adminToken, _ := authSvc.Issue("demo-admin", "admin", 24*time.Hour)
	fmt.Printf("演示管理员令牌(24h): %s\n", adminToken)
}

// 接收 HTTP 请求，转成信号丢进总线，再由引擎跑处理链，并留审计痕。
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
	route := strings.Trim(r.URL.Path, "/")
	route = trimPrefix(route, "api/")
	p["__trace"] = trace

	sig := signal.New("http", route, p)
	bus.Publish(sig)

	out, err := engine.Run(route, p)

	// 审计留痕：无论成败都记一条。
	subject := "anonymous"
	if s, ok := p["__subject"].(string); ok && s != "" {
		subject = s
	}
	if err != nil {
		auditRing.Append(audit.Record{
			At: time.Now(), Subject: subject, Route: route, Kind: "http",
			OK: false, Detail: err.Error(),
		})
		writeJSON(w, prism.Fail(1, err.Error()))
		return
	}
	auditRing.Append(audit.Record{
		At: time.Now(), Subject: subject, Route: route, Kind: "http",
		OK: true, Detail: "ok",
	})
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
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintf(os.Stderr, "服务退出: %v\n", err)
		os.Exit(1)
	}
}
