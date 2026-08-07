// 权限层：基于角色的访问控制（RBAC）。模型刻意保持最小——
// 角色持有一组权限点，权限点就是任意字符串（比如 "vault:write"）。
// 路由在注册时可以声明"需要哪个权限点"，引擎的关卡会据此放行或拦截。
package rbac

import (
	"errors"
	"sync"
)

// ErrDenied 表示主体不具备所需权限。
var ErrDenied = errors.New("rbac: 权限不足")

// Model 是权限模型，维护"角色→权限点集合"的映射。
type Model struct {
	mu       sync.RWMutex
	rolePerm map[string]map[string]bool
}

// Open 创建一个空的权限模型。
func Open() *Model {
	return &Model{rolePerm: map[string]map[string]bool{}}
}

// Grant 给某角色追加一个或多个权限点。重复授权幂等。
func (m *Model) Grant(role string, perms ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rolePerm[role] == nil {
		m.rolePerm[role] = map[string]bool{}
	}
	for _, p := range perms {
		m.rolePerm[role][p] = true
	}
}

// RevokePerm 收回某角色的某个权限点。
func (m *Model) RevokePerm(role, perm string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rolePerm[role] != nil {
		delete(m.rolePerm[role], perm)
	}
}

// Has 判断某角色是否持有某个权限点。
func (m *Model) Has(role, perm string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.rolePerm[role] != nil && m.rolePerm[role][perm]
}

// Check 校验某角色是否具备所需权限点，不具备返回 ErrDenied。
func (m *Model) Check(role, perm string) error {
	if m.Has(role, perm) {
		return nil
	}
	return ErrDenied
}

// Roles 返回当前所有已定义角色名，便于排查配置。
func (m *Model) Roles() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rs := make([]string, 0, len(m.rolePerm))
	for r := range m.rolePerm {
		rs = append(rs, r)
	}
	return rs
}
