package models

import "time"

// PermissionCheckRequest represents a request to check permissions
type PermissionCheckRequest struct {
	UserID       string       `json:"user_id" validate:"required"`
	ResourceType ResourceType `json:"resource_type" validate:"required"`
	ResourceID   string       `json:"resource_id" validate:"required"`
	Action       Action       `json:"action" validate:"required"`
	Context      map[string]interface{} `json:"context,omitempty"` // For ABAC
}

// PermissionCheckResponse represents the response from a permission check
type PermissionCheckResponse struct {
	Allowed   bool   `json:"allowed"`
	Reason    string `json:"reason,omitempty"`
	CacheHit  bool   `json:"cache_hit,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
}

// BulkPermissionCheckRequest represents a bulk permission check request
type BulkPermissionCheckRequest struct {
	UserID  string                    `json:"user_id" validate:"required"`
	Checks  []PermissionCheckItem     `json:"checks" validate:"required,dive"`
	Context map[string]interface{}    `json:"context,omitempty"`
}

// PermissionCheckItem represents a single permission check item
type PermissionCheckItem struct {
	ResourceType ResourceType `json:"resource_type" validate:"required"`
	ResourceID   string       `json:"resource_id" validate:"required"`
	Action       Action       `json:"action" validate:"required"`
}

// BulkPermissionCheckResponse represents the response from bulk permission checks
type BulkPermissionCheckResponse struct {
	Results   []PermissionCheckResult `json:"results"`
	CacheHits int                     `json:"cache_hits"`
	CheckedAt time.Time              `json:"checked_at"`
}

// PermissionCheckResult represents a single permission check result
type PermissionCheckResult struct {
	ResourceType ResourceType `json:"resource_type"`
	ResourceID   string       `json:"resource_id"`
	Action       Action       `json:"action"`
	Allowed      bool         `json:"allowed"`
	Reason       string       `json:"reason,omitempty"`
}

// GrantPermissionRequest represents a request to grant permission
type GrantPermissionRequest struct {
	UserID       string                 `json:"user_id" validate:"required"`
	ResourceType ResourceType           `json:"resource_type" validate:"required"`
	ResourceID   string                 `json:"resource_id" validate:"required"`
	Action       Action                 `json:"action" validate:"required"`
	GrantedBy    string                 `json:"granted_by" validate:"required"`
	ExpiresAt    *time.Time             `json:"expires_at,omitempty"`
	Context      map[string]interface{} `json:"context,omitempty"`
}

// RevokePermissionRequest represents a request to revoke permission
type RevokePermissionRequest struct {
	UserID       string       `json:"user_id" validate:"required"`
	ResourceType ResourceType `json:"resource_type" validate:"required"`
	ResourceID   string       `json:"resource_id" validate:"required"`
	Action       Action       `json:"action" validate:"required"`
	RevokedBy    string       `json:"revoked_by" validate:"required"`
}

// UserPermissionsResponse represents all permissions for a user
type UserPermissionsResponse struct {
	UserID      string                 `json:"user_id"`
	Permissions []PermissionSummary    `json:"permissions"`
	Roles       []UserRoleSummary      `json:"roles"`
	RetrievedAt time.Time              `json:"retrieved_at"`
}

// PermissionSummary represents a summary of permission information
type PermissionSummary struct {
	ID           uint         `json:"id"`
	ResourceType ResourceType `json:"resource_type"`
	ResourceID   string       `json:"resource_id"`
	Action       Action       `json:"action"`
	Granted      bool         `json:"granted"`
	GrantedBy    string       `json:"granted_by"`
	ExpiresAt    *time.Time   `json:"expires_at"`
	CreatedAt    time.Time    `json:"created_at"`
}

// UserRoleSummary represents a summary of user role information
type UserRoleSummary struct {
	ID           uint         `json:"id"`
	RoleID       uint         `json:"role_id"`
	RoleName     string       `json:"role_name"`
	ResourceType ResourceType `json:"resource_type,omitempty"`
	ResourceID   string       `json:"resource_id,omitempty"`
	GrantedBy    string       `json:"granted_by"`
	ExpiresAt    *time.Time   `json:"expires_at"`
	CreatedAt    time.Time    `json:"created_at"`
}

// ResourcePermissionsResponse represents all permissions for a resource
type ResourcePermissionsResponse struct {
	ResourceType ResourceType            `json:"resource_type"`
	ResourceID   string                  `json:"resource_id"`
	Permissions  []ResourcePermissionSummary `json:"permissions"`
	RetrievedAt  time.Time               `json:"retrieved_at"`
}

// ResourcePermissionSummary represents a summary of resource permission
type ResourcePermissionSummary struct {
	ID        uint       `json:"id"`
	UserID    string     `json:"user_id"`
	Action    Action     `json:"action"`
	Granted   bool       `json:"granted"`
	GrantedBy string     `json:"granted_by"`
	ExpiresAt *time.Time `json:"expires_at"`
	CreatedAt time.Time  `json:"created_at"`
}

// AssignRoleRequest represents a request to assign a role to a user
type AssignRoleRequest struct {
	UserID       string       `json:"user_id" validate:"required"`
	RoleID       uint         `json:"role_id" validate:"required"`
	ResourceType ResourceType `json:"resource_type,omitempty"`
	ResourceID   string       `json:"resource_id,omitempty"`
	AssignedBy   string       `json:"assigned_by" validate:"required"`
	ExpiresAt    *time.Time   `json:"expires_at,omitempty"`
}

// CreateRoleRequest represents a request to create a new role
type CreateRoleRequest struct {
	Name        string `json:"name" validate:"required"`
	Description string `json:"description"`
	TenantID    string `json:"tenant_id,omitempty"`
}

// RoleWithPermissions represents a role with its associated permissions
type RoleWithPermissions struct {
	ID          uint                     `json:"id"`
	Name        string                   `json:"name"`
	Description string                   `json:"description"`
	IsSystem    bool                     `json:"is_system"`
	TenantID    string                   `json:"tenant_id"`
	Permissions []RolePermissionSummary  `json:"permissions"`
	CreatedAt   time.Time                `json:"created_at"`
	UpdatedAt   time.Time                `json:"updated_at"`
}

// RolePermissionSummary represents a role permission summary
type RolePermissionSummary struct {
	ID           uint         `json:"id"`
	ResourceType ResourceType `json:"resource_type"`
	Action       Action       `json:"action"`
}

// PolicyEvaluationContext represents context for policy evaluation
type PolicyEvaluationContext struct {
	UserID      string                 `json:"user_id"`
	TenantID    string                 `json:"tenant_id"`
	WorkspaceID string                 `json:"workspace_id"`
	Time        time.Time              `json:"time"`
	IPAddress   string                 `json:"ip_address"`
	UserAgent   string                 `json:"user_agent"`
	Custom      map[string]interface{} `json:"custom"`
}

// CacheStats represents cache performance statistics
type CacheStats struct {
	Hits        int64   `json:"hits"`
	Misses      int64   `json:"misses"`
	HitRate     float64 `json:"hit_rate"`
	Evictions   int64   `json:"evictions"`
	Size        int64   `json:"size"`
	CollectedAt time.Time `json:"collected_at"`
}

// HealthStatus represents the health status of the service
type HealthStatus struct {
	Status       string     `json:"status"`
	DatabaseOK   bool       `json:"database_ok"`
	RedisOK      bool       `json:"redis_ok"`
	CacheStats   CacheStats `json:"cache_stats"`
	CheckedAt    time.Time  `json:"checked_at"`
}