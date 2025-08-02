package repositories

import (
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

type Repositories struct {
	Permission      PermissionRepositoryInterface
	Role            RoleRepositoryInterface
	UserRole        UserRoleRepositoryInterface
	PolicyRule      PolicyRuleRepositoryInterface
	AuditLog        AuditLogRepositoryInterface
	
	db    *gorm.DB
	redis *redis.Client
}

func New(db *gorm.DB, redis *redis.Client) *Repositories {
	return &Repositories{
		Permission:  NewPermissionRepository(db),
		Role:        NewRoleRepository(db),
		UserRole:    NewUserRoleRepository(db),
		PolicyRule:  NewPolicyRuleRepository(db),
		AuditLog:    NewAuditLogRepository(db),
		
		db:    db,
		redis: redis,
	}
}