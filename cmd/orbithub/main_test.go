package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// 用真实路由表跑一条 put + get + list，验证从 HTTP 到 Vault 全链路通。
// 注意 vault.put 已加 vault:write 关卡，这里用 admin 令牌通过。
func TestVaultFlowEndToEnd(t *testing.T) {
	bootstrap()

	adminToken, err := authSvc.Issue("tester", "admin", 2*time.Hour)
	if err != nil {
		t.Fatalf("签发 admin 令牌失败: %v", err)
	}

	putBody := `{"key":"user:1","value":"alice","token":"` + adminToken + `"}`
	putReq := httptest.NewRequest(http.MethodPost, "/api/vault.put", strings.NewReader(putBody))
	putReq.Header.Set("Content-Type", "application/json")
	putRec := httptest.NewRecorder()
	httpHandler(putRec, putReq)

	var putResp prismResponse
	if err := json.Unmarshal(putRec.Body.Bytes(), &putResp); err != nil {
		t.Fatalf("put 响应解析失败: %v", err)
	}
	if putResp.Code != 0 {
		t.Fatalf("put 期望成功, 实际 code=%d msg=%s", putResp.Code, putResp.Message)
	}

	getBody := `{"key":"user:1"}`
	getReq := httptest.NewRequest(http.MethodPost, "/api/vault.get", strings.NewReader(getBody))
	getReq.Header.Set("Content-Type", "application/json")
	getRec := httptest.NewRecorder()
	httpHandler(getRec, getReq)

	var getResp prismResponse
	if err := json.Unmarshal(getRec.Body.Bytes(), &getResp); err != nil {
		t.Fatalf("get 响应解析失败: %v", err)
	}
	data := getResp.Data.(map[string]any)
	if data["value"] != "alice" {
		t.Fatalf("get 返回值错误, 期望 alice, 实际 %v", data["value"])
	}

	listReq := httptest.NewRequest(http.MethodPost, "/api/vault.list", strings.NewReader("{}"))
	listReq.Header.Set("Content-Type", "application/json")
	listRec := httptest.NewRecorder()
	httpHandler(listRec, listReq)

	var listResp prismResponse
	_ = json.Unmarshal(listRec.Body.Bytes(), &listResp)
	keys := listResp.Data.(map[string]any)["keys"].([]any)
	// 全局 box 被多个测试共享，这里只断言刚写入的 key 一定在列表里。
	has := false
	for _, k := range keys {
		if k == "user:1" {
			has = true
		}
	}
	if !has {
		t.Fatalf("list 结果里没找到刚写入的 user:1, 实际 keys=%v", keys)
	}
}

// 未知路由应返回非零业务码，而不是崩掉。
func TestUnknownRouteFailsGracefully(t *testing.T) {
	bootstrap()

	req := httptest.NewRequest(http.MethodPost, "/api/nope.x", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	httpHandler(rec, req)

	var resp prismResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Code == 0 {
		t.Fatalf("未知路由期望失败, 实际成功")
	}
}

// healthz 应该列出已注册路由，方便运维确认系统状态。
func TestHealthzListsRoutes(t *testing.T) {
	bootstrap()

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	httpHandler(rec, req)

	var resp prismResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Data == nil {
		t.Fatalf("healthz data 为 nil, body=%s", rec.Body.String())
	}
	data := resp.Data.(map[string]any)
	routes, ok := data["routes"].([]any)
	if !ok {
		t.Fatalf("routes 字段类型不对或缺失, body=%s", rec.Body.String())
	}
	if len(routes) < 3 {
		t.Fatalf("期望至少有 3 条路由, 实际 %d", len(routes))
	}
}

// prismResponse 是内部响应结构的本地镜像，专门给测试做断言用。
type prismResponse struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data"`
	Trace   string `json:"trace"`
}
