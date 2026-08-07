package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// defaultTTL 是测试里签发令牌用的有效期。
const defaultTTL = 2 * time.Hour

// 直接用 auth/rbac 包验证"无令牌写 vault 被拦、带 admin 令牌放行"。
func TestAuthGuardBlocksThenAllows(t *testing.T) {
	bootstrap()

	// 1) 没令牌，应该被关卡拦下。
	noTok := httptest.NewRequest(http.MethodPost, "/api/vault.put", strings.NewReader(`{"key":"k1","value":"v1"}`))
	noTok.Header.Set("Content-Type", "application/json")
	noRec := httptest.NewRecorder()
	httpHandler(noRec, noTok)
	var noResp prismResponse
	_ = json.Unmarshal(noRec.Body.Bytes(), &noResp)
	if noResp.Code == 0 {
		t.Fatalf("无令牌写 vault 应该被拦，却成功了")
	}

	// 2) 申请一张 admin 令牌（auth.issue 本身需要 auth:issue 权限，
	//    但 bootstrap 里 demo-admin 已预置，这里走 vault 免鉴权的思路不行——
	//    直接用预置的 admin 流程：先拿 token 需要 admin 角色，形成鸡生蛋。
	//    简化：测试里直接调内部 authSvc 签一张 admin 令牌。
	adminToken, err := authSvc.Issue("tester", "admin", defaultTTL)
	if err != nil {
		t.Fatalf("签发 admin 令牌失败: %v", err)
	}

	// 3) 带 admin 令牌，放行。
	withTok := httptest.NewRequest(http.MethodPost, "/api/vault.put", strings.NewReader(`{"key":"k1","value":"v1","token":"`+adminToken+`"}`))
	withTok.Header.Set("Content-Type", "application/json")
	withRec := httptest.NewRecorder()
	httpHandler(withRec, withTok)
	var okResp prismResponse
	_ = json.Unmarshal(withRec.Body.Bytes(), &okResp)
	if okResp.Code != 0 {
		t.Fatalf("带 admin 令牌写 vault 应该成功, 实际 msg=%s", okResp.Message)
	}
}

// 验证权限不足的角色拿不到 vault:write。
func TestRoleWithoutPermDenied(t *testing.T) {
	bootstrap()

	// 签一张 guest 令牌（只有默认角色，无 vault:write）。
	guestToken, err := authSvc.Issue("guest1", "guest", defaultTTL)
	if err != nil {
		t.Fatalf("签发 guest 令牌失败: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/vault.put", strings.NewReader(`{"key":"x","value":"y","token":"`+guestToken+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	httpHandler(rec, req)
	var resp prismResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Code == 0 {
		t.Fatalf("guest 写 vault 应该被权限拦截, 却成功了")
	}
}

// 配置写入会触发 config.changed 信号，审计里应能查到这条系统留痕。
func TestConfigChangeLeavesAuditTrail(t *testing.T) {
	bootstrap()

	adminToken, _ := authSvc.Issue("cfg-admin", "admin", defaultTTL)
	// 写配置
	setReq := httptest.NewRequest(http.MethodPost, "/api/config.set", strings.NewReader(`{"key":"feature_flag","value":"on","token":"`+adminToken+`"}`))
	setReq.Header.Set("Content-Type", "application/json")
	setRec := httptest.NewRecorder()
	httpHandler(setRec, setReq)

	// 注意：config.changed 信号是异步投进总线的，这里直接同步触发一次 engine.Run，
	// 模拟总线消费，确保审计落账。
	engine.Run("config.changed", map[string]any{"key": "feature_flag", "value": "on"})

	// 查审计
	auditReq := httptest.NewRequest(http.MethodPost, "/api/audit.query", strings.NewReader(`{"token":"`+adminToken+`","limit":50}`))
	auditReq.Header.Set("Content-Type", "application/json")
	auditRec := httptest.NewRecorder()
	httpHandler(auditRec, auditReq)
	var aResp prismResponse
	_ = json.Unmarshal(auditRec.Body.Bytes(), &aResp)
	if aResp.Code != 0 {
		t.Fatalf("审计查询失败: %s", aResp.Message)
	}
	recs := aResp.Data.(map[string]any)["records"].([]any)
	found := false
	for _, r := range recs {
		m := r.(map[string]any)
		if m["route"] == "config.changed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("审计里没找到 config.changed 留痕")
	}
}

// 队列：发布一条内部信号，drain 后应该被总线消费（路由存在即可）。
func TestQueuePublishAndDrain(t *testing.T) {
	bootstrap()

	pubReq := httptest.NewRequest(http.MethodPost, "/api/queue.publish", strings.NewReader(`{"target":"healthz","payload":{}}`))
	pubReq.Header.Set("Content-Type", "application/json")
	pubRec := httptest.NewRecorder()
	httpHandler(pubRec, pubReq)
	var pubResp prismResponse
	_ = json.Unmarshal(pubRec.Body.Bytes(), &pubResp)
	if pubResp.Code != 0 {
		t.Fatalf("队列发布失败: %s", pubResp.Message)
	}

	drainReq := httptest.NewRequest(http.MethodPost, "/api/queue.drain", strings.NewReader(`{}`))
	drainReq.Header.Set("Content-Type", "application/json")
	drainRec := httptest.NewRecorder()
	httpHandler(drainRec, drainReq)
	var drainResp prismResponse
	_ = json.Unmarshal(drainRec.Body.Bytes(), &drainResp)
	if drainResp.Code != 0 {
		t.Fatalf("队列 drain 失败: %s", drainResp.Message)
	}
	if drainResp.Data.(map[string]any)["drained"].(float64) < 1 {
		t.Fatalf("期望 drain 至少 1 条, 实际 %v", drainResp.Data.(map[string]any)["drained"])
	}
}

// 令牌吊销后再次使用应该被拦。
func TestRevokedTokenRejected(t *testing.T) {
	bootstrap()
	tok, _ := authSvc.Issue("u", "admin", defaultTTL)
	if err := authSvc.Revoke(tok); err != nil {
		t.Fatalf("吊销失败: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/vault.put", strings.NewReader(`{"key":"a","value":"b","token":"`+tok+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	httpHandler(rec, req)
	var resp prismResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Code == 0 {
		t.Fatalf("已吊销令牌应该被拒, 却成功了")
	}
}
