// 多端呈现层：把处理结果统一打包成对外响应。
// Prism 不绑定任何 Web 框架，它只负责"把数据变成一段可序列化结构"，
// 真正吐给 HTTP、CLI 还是 WebSocket 由接入层决定。
package prism

import "time"

// Response 是 OrbitHub 对外的统一响应信封。
// 所有入口最终都收敛成这一种结构，前端/CLI 解析起来只有一套规则。
type Response struct {
	// Code 是业务码，0 表示正常，非零是自定义错误类别。
	Code int `json:"code"`
	// Message 给人看的一句话说明。
	Message string `json:"message"`
	// Data 业务数据，结构由具体路由决定。
	Data any `json:"data,omitempty"`
	// Trace 是这次请求的处理时刻，用来做时序排查。
	Trace time.Time `json:"trace"`
}

// OK 构造一条成功响应。
func OK(data any) Response {
	return Response{Code: 0, Message: "ok", Data: data, Trace: time.Now()}
}

// Fail 构造一条失败响应。
func Fail(code int, msg string) Response {
	return Response{Code: code, Message: msg, Trace: time.Now()}
}
