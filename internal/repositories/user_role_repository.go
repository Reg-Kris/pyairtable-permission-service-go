package repositories

import (
	"context"
	"time"

	"gorm.io/gorm"
	
	"github.com/pyairtable/permission-service/internal/models"
)

type UserRoleRepositoryInterface interface {
	AssignRole(ctx context.Context, userRole *models.UserRole) error
	RevokeRole(ctx context.Context, userID string, roleID uint) error
	RevokeAllUserRoles(ctx context.Context, userID string) error
	GetUserRoles(ctx context.Context, userID string) ([]models.UserRole, error)
	GetUserRolesWithDetails(ctx context.Context, userID string) ([]models.UserRole, error)
	GetRoleUsers(ctx context.Context, roleID uint) ([]models.UserRole, error)
	HasRole(ctx context.Context, userID string, roleID uint) (bool, error)
	GetEffectiveUserRoles(ctx context.Context, userID string, resourceType models.ResourceType, resourceID string) ([]models.UserRole, error)
	CleanExpiredRoles(ctx context.Context) (int64, error)
}

type userRoleRepository struct {
	db *gorm.DB
}

func NewUserRoleRepository(db *gorm.DB) UserRoleRepositoryInterface {
	return &userRoleRepository{db: db}
}

func (r *userRoleRepository) AssignRole(ctx context.Context, userRole *models.UserRole) error {
	// Check if role assignment already exists
	var existing models.UserRole
	query := r.db.WithContext(ctx).Where("user_id = ? AND role_id = ?", userRole.UserID, userRole.RoleID)
	
	// Add resource scoping if provided
	if userRole.ResourceType != "" {
		query = query.Where("resource_type = ?", userRole.ResourceType)
	}
	if userRole.ResourceID != "" {
		query = query.Where("resource_id = ?", userRole.ResourceID)
	}
	
	err := query.First(&existing).Error
	
	if err == nil {
		// Role assignment exists, update it
		existing.GrantedBy = userRole.GrantedBy
		existing.ExpiresAt = userRole.ExpiresAt
		return r.db.WithContext(ctx).Save(&existing).Error
	} else if err == gorm.ErrRecordNotFound {
		// Role assignment doesn't exist, create it
		return r.db.WithContext(ctx).Create(userRole).Error
	}
	
	return err
}

func (r *userRoleRepository) RevokeRole(ctx context.Context, userID string, roleID uint) error {
	return r.db.WithContext(ctx).Where("user_id = ? AND role_id = ?", userID, roleID).Delete(&models.UserRole{}).Error
}

func (r *userRoleRepository) RevokeAllUserRoles(ctx context.Context, userID string) error {
	return r.db.WithContext(ctx).Where("user_id = ?", userID).Delete(&models.UserRole{}).Error
}

func (r *userRoleRepository) GetUserRoles(ctx context.Context, userID string) ([]models.UserRole, error) {
	var userRoles []models.UserRole
	
	err := r.db.WithContext(ctx).Where(
		"user_id = ? AND (expires_at IS NULL OR expires_at > ?)",
		userID, time.Now(),
	).Find(&userRoles).Error
	
	return userRoles, err
}

func (r *userRoleRepository) GetUserRolesWithDetails(ctx context.Context, userID string) ([]models.UserRole, error) {
	var userRoles []models.UserRole
	
	err := r.db.WithContext(ctx).Preload("Role").Where(
		"user_id = ? AND (expires_at IS NULL OR expires_at > ?)",
		userID, time.Now(),
	).Find(&userRoles).Error
	
	return userRoles, err
}

func (r *userRoleRepository) GetRoleUsers(ctx context.Context, roleID uint) ([]models.UserRole, error) {
	var userRoles []models.UserRole
	
	err := r.db.WithContext(ctx).Where(
		"role_id = ? AND (expires_at IS NULL OR expires_at > ?)",
		roleID, time.Now(),
	).Find(&userRoles).Error
	
	return userRoles, err
}

func (r *userRoleRepository) HasRole(ctx context.Context, userID string, roleID uint) (bool, error) {
	var count int64
	
	err := r.db.WithContext(ctx).Model(&models.UserRole{}).Where(
		"user_id = ? AND role_id = ? AND (expires_at IS NULL OR expires_at > ?)",
		userID, roleID, time.Now(),
	).Count(&count).Error
	
	if err != nil {
		return false, err
	}
	
	return count > 0, nil
}

func (r *userRoleRepository) GetEffectiveUserRoles(ctx context.Context, userID string, resourceType models.ResourceType, resourceID string) ([]models.UserRole, error) {
	var userRoles []models.UserRole
	
	// Get roles that apply to this specific resource or globally
	query := r.db.WithContext(ctx).Preload("Role").Where(
		"user_id = ? AND (expires_at IS NULL OR expires_at > ?)",
		userID, time.Now(),
	)
	
	// Include global roles and resource-specific roles
	query = query.Where(
		"(resource_type IS NULL AND resource_id IS NULL) OR (resource_type = ? AND resource_id = ?)",
		resourceType, resourceID,
	)
	
	err := query.Find(&userRoles).Error
	return userRoles, err
}

func (r *userRoleRepository) CleanExpiredRoles(ctx context.Context) (int64, error) {
	result := r.db.WithContext(ctx).Where("expires_at IS NOT NULL AND expires_at <= ?", time.Now()).Delete(&models.UserRole{})
	return result.RowsAffected, result.Error
}