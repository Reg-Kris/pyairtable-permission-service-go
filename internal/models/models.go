package models

import (
	"time"

	"gorm.io/gorm"
)

// BaseModel contains common fields for all models
type BaseModel struct {
	ID        uint           `gorm:"primarykey" json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"deleted_at,omitempty"`
}

// ResourceType represents the type of resource being protected
type ResourceType string

const (
	ResourceTypeTenant    ResourceType = "tenant"
	ResourceTypeWorkspace ResourceType = "workspace"
	ResourceTypeTable     ResourceType = "table"
	ResourceTypeRecord    ResourceType = "record"
	ResourceTypeView      ResourceType = "view"
	ResourceTypeField     ResourceType = "field"
)

// Action represents what action is being performed
type Action string

const (
	ActionRead   Action = "read"
	ActionWrite  Action = "write"
	ActionDelete Action = "delete"
	ActionShare  Action = "share"
	ActionAdmin  Action = "admin"
	ActionCreate Action = "create"
	ActionUpdate Action = "update"
)

// Permission represents a specific permission in the system
type Permission struct {
	BaseModel
	UserID       string       `gorm:"size:255;not null;index:idx_user_resource" json:"user_id"`
	ResourceType ResourceType `gorm:"size:50;not null;index:idx_resource_type" json:"resource_type"`
	ResourceID   string       `gorm:"size:255;not null;index:idx_user_resource,idx_resource_type" json:"resource_id"`
	Action       Action       `gorm:"size:50;not null" json:"action"`
	Granted      bool         `gorm:"not null;default:true" json:"granted"`
	GrantedBy    string       `gorm:"size:255" json:"granted_by"`
	ExpiresAt    *time.Time   `gorm:"index" json:"expires_at"`
	
	// For hierarchical permissions and context
	TenantID    string `gorm:"size:255;index" json:"tenant_id"`
	WorkspaceID string `gorm:"size:255;index" json:"workspace_id"`
	TableID     string `gorm:"size:255;index" json:"table_id"`
}

// TableName sets the table name for Permission
func (Permission) TableName() string {
	return "permissions"
}

// Role represents a role that can be assigned to users
type Role struct {
	BaseModel
	Name        string `gorm:"size:100;not null;uniqueIndex" json:"name"`
	Description string `gorm:"type:text" json:"description"`
	IsSystem    bool   `gorm:"not null;default:false" json:"is_system"`
	TenantID    string `gorm:"size:255;index" json:"tenant_id"` // null for system roles
}

// TableName sets the table name for Role
func (Role) TableName() string {
	return "roles"
}

// RolePermission links roles to permissions
type RolePermission struct {
	BaseModel
	RoleID       uint         `gorm:"not null;index:idx_role_resource" json:"role_id"`
	ResourceType ResourceType `gorm:"size:50;not null" json:"resource_type"`
	Action       Action       `gorm:"size:50;not null" json:"action"`
	
	Role Role `gorm:"foreignKey:RoleID" json:"role"`
}

// TableName sets the table name for RolePermission
func (RolePermission) TableName() string {
	return "role_permissions"
}

// UserRole assigns roles to users
type UserRole struct {
	BaseModel
	UserID      string     `gorm:"size:255;not null;index:idx_user_role" json:"user_id"`
	RoleID      uint       `gorm:"not null;index:idx_user_role" json:"role_id"`
	ResourceType ResourceType `gorm:"size:50" json:"resource_type"` // Optional: role scope
	ResourceID  string     `gorm:"size:255" json:"resource_id"`    // Optional: role scope
	GrantedBy   string     `gorm:"size:255" json:"granted_by"`
	ExpiresAt   *time.Time `gorm:"index" json:"expires_at"`
	
	Role Role `gorm:"foreignKey:RoleID" json:"role"`
}

// TableName sets the table name for UserRole
func (UserRole) TableName() string {
	return "user_roles"
}

// PolicyRule represents attribute-based access control rules
type PolicyRule struct {
	BaseModel
	Name         string       `gorm:"size:255;not null" json:"name"`
	ResourceType ResourceType `gorm:"size:50;not null" json:"resource_type"`
	Action       Action       `gorm:"size:50;not null" json:"action"`
	Condition    string       `gorm:"type:text;not null" json:"condition"` // JSON condition
	Effect       string       `gorm:"size:10;not null;default:'allow'" json:"effect"` // allow/deny
	Priority     int          `gorm:"not null;default:0" json:"priority"`
	IsActive     bool         `gorm:"not null;default:true" json:"is_active"`
	TenantID     string       `gorm:"size:255;index" json:"tenant_id"`
}

// TableName sets the table name for PolicyRule
func (PolicyRule) TableName() string {
	return "policy_rules"
}

// PermissionAuditLog tracks changes to permissions for compliance
type PermissionAuditLog struct {
	BaseModel
	UserID       string       `gorm:"size:255;not null;index" json:"user_id"`
	ResourceType ResourceType `gorm:"size:50;not null" json:"resource_type"`
	ResourceID   string       `gorm:"size:255;not null" json:"resource_id"`
	Action       Action       `gorm:"size:50;not null" json:"action"`
	Operation    string       `gorm:"size:50;not null" json:"operation"` // grant/revoke/check
	OldValue     string       `gorm:"type:text" json:"old_value"`
	NewValue     string       `gorm:"type:text" json:"new_value"`
	PerformedBy  string       `gorm:"size:255;not null" json:"performed_by"`
	IPAddress    string       `gorm:"size:45" json:"ip_address"`
	UserAgent    string       `gorm:"type:text" json:"user_agent"`
	TenantID     string       `gorm:"size:255;index" json:"tenant_id"`
}

// TableName sets the table name for PermissionAuditLog
func (PermissionAuditLog) TableName() string {
	return "permission_audit_logs"
}