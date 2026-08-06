package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 用真实路由表跑一条 put + get + list，验证从 HTTP 到 Vault 全链路通。
func TestVaultFlowEndToEnd(t *testing.T) {
	bootstrap()

	putBody := `{"key":"user:1","value":"alice"}`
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
	if len(keys) != 1 {
		t.Fatalf("list 期望 1 个键, 实际 %d", len(keys))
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
