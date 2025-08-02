package repositories

import (
	"context"
	"fmt"
	"time"

	"gorm.io/gorm"
	
	"github.com/pyairtable/permission-service/internal/models"
)

type PermissionRepositoryInterface interface {
	CheckPermission(ctx context.Context, userID string, resourceType models.ResourceType, resourceID string, action models.Action) (*models.Permission, error)
	CheckPermissions(ctx context.Context, userID string, checks []models.PermissionCheckItem) ([]*models.Permission, error)
	GetUserPermissions(ctx context.Context, userID string) ([]models.Permission, error)
	GetResourcePermissions(ctx context.Context, resourceType models.ResourceType, resourceID string) ([]models.Permission, error)
	GrantPermission(ctx context.Context, permission *models.Permission) error
	RevokePermission(ctx context.Context, userID string, resourceType models.ResourceType, resourceID string, action models.Action) error
	RevokeAllUserPermissions(ctx context.Context, userID string) error
	RevokeAllResourcePermissions(ctx context.Context, resourceType models.ResourceType, resourceID string) error
	GetEffectivePermissions(ctx context.Context, userID string, resourceType models.ResourceType, resourceID string) ([]models.Permission, error)
	CleanExpiredPermissions(ctx context.Context) (int64, error)
}

type permissionRepository struct {
	db *gorm.DB
}

func NewPermissionRepository(db *gorm.DB) PermissionRepositoryInterface {
	return &permissionRepository{db: db}
}

func (r *permissionRepository) CheckPermission(ctx context.Context, userID string, resourceType models.ResourceType, resourceID string, action models.Action) (*models.Permission, error) {
	var permission models.Permission
	
	err := r.db.WithContext(ctx).Where(
		"user_id = ? AND resource_type = ? AND resource_id = ? AND action = ? AND granted = ? AND (expires_at IS NULL OR expires_at > ?)",
		userID, resourceType, resourceID, action, true, time.Now(),
	).First(&permission).Error
	
	if err != nil {
		return nil, err
	}
	
	return &permission, nil
}

func (r *permissionRepository) CheckPermissions(ctx context.Context, userID string, checks []models.PermissionCheckItem) ([]*models.Permission, error) {
	if len(checks) == 0 {
		return []*models.Permission{}, nil
	}
	
	var permissions []models.Permission
	query := r.db.WithContext(ctx).Where("user_id = ? AND granted = ? AND (expires_at IS NULL OR expires_at > ?)", userID, true, time.Now())
	
	// Build OR conditions for each check
	var conditions []string
	var args []interface{}
	
	for _, check := range checks {
		conditions = append(conditions, "(resource_type = ? AND resource_id = ? AND action = ?)")
		args = append(args, check.ResourceType, check.ResourceID, check.Action)
	}
	
	if len(conditions) > 0 {
		query = query.Where(fmt.Sprintf("(%s)", joinConditions(conditions, " OR ")), args...)
	}
	
	err := query.Find(&permissions).Error
	if err != nil {
		return nil, err
	}
	
	// Convert to pointer slice for consistency
	result := make([]*models.Permission, len(permissions))
	for i := range permissions {
		result[i] = &permissions[i]
	}
	
	return result, nil
}

func (r *permissionRepository) GetUserPermissions(ctx context.Context, userID string) ([]models.Permission, error) {
	var permissions []models.Permission
	
	err := r.db.WithContext(ctx).Where(
		"user_id = ? AND (expires_at IS NULL OR expires_at > ?)",
		userID, time.Now(),
	).Order("resource_type, resource_id, action").Find(&permissions).Error
	
	return permissions, err
}

func (r *permissionRepository) GetResourcePermissions(ctx context.Context, resourceType models.ResourceType, resourceID string) ([]models.Permission, error) {
	var permissions []models.Permission
	
	err := r.db.WithContext(ctx).Where(
		"resource_type = ? AND resource_id = ? AND (expires_at IS NULL OR expires_at > ?)",
		resourceType, resourceID, time.Now(),
	).Order("user_id, action").Find(&permissions).Error
	
	return permissions, err
}

func (r *permissionRepository) GrantPermission(ctx context.Context, permission *models.Permission) error {
	// First check if permission already exists
	var existing models.Permission
	err := r.db.WithContext(ctx).Where(
		"user_id = ? AND resource_type = ? AND resource_id = ? AND action = ?",
		permission.UserID, permission.ResourceType, permission.ResourceID, permission.Action,
	).First(&existing).Error
	
	if err == nil {
		// Permission exists, update it
		existing.Granted = permission.Granted
		existing.GrantedBy = permission.GrantedBy
		existing.ExpiresAt = permission.ExpiresAt
		existing.TenantID = permission.TenantID
		existing.WorkspaceID = permission.WorkspaceID
		existing.TableID = permission.TableID
		
		return r.db.WithContext(ctx).Save(&existing).Error
	} else if err == gorm.ErrRecordNotFound {
		// Permission doesn't exist, create it
		return r.db.WithContext(ctx).Create(permission).Error
	}
	
	return err
}

func (r *permissionRepository) RevokePermission(ctx context.Context, userID string, resourceType models.ResourceType, resourceID string, action models.Action) error {
	return r.db.WithContext(ctx).Where(
		"user_id = ? AND resource_type = ? AND resource_id = ? AND action = ?",
		userID, resourceType, resourceID, action,
	).Delete(&models.Permission{}).Error
}

func (r *permissionRepository) RevokeAllUserPermissions(ctx context.Context, userID string) error {
	return r.db.WithContext(ctx).Where("user_id = ?", userID).Delete(&models.Permission{}).Error
}

func (r *permissionRepository) RevokeAllResourcePermissions(ctx context.Context, resourceType models.ResourceType, resourceID string) error {
	return r.db.WithContext(ctx).Where(
		"resource_type = ? AND resource_id = ?",
		resourceType, resourceID,
	).Delete(&models.Permission{}).Error
}

func (r *permissionRepository) GetEffectivePermissions(ctx context.Context, userID string, resourceType models.ResourceType, resourceID string) ([]models.Permission, error) {
	var permissions []models.Permission
	
	// Get direct permissions
	err := r.db.WithContext(ctx).Where(
		"user_id = ? AND resource_type = ? AND resource_id = ? AND granted = ? AND (expires_at IS NULL OR expires_at > ?)",
		userID, resourceType, resourceID, true, time.Now(),
	).Find(&permissions).Error
	
	if err != nil {
		return nil, err
	}
	
	// TODO: Add hierarchical permission inheritance logic
	// This would check for parent resource permissions (e.g., workspace permissions for table access)
	
	return permissions, nil
}

func (r *permissionRepository) CleanExpiredPermissions(ctx context.Context) (int64, error) {
	result := r.db.WithContext(ctx).Where("expires_at IS NOT NULL AND expires_at <= ?", time.Now()).Delete(&models.Permission{})
	return result.RowsAffected, result.Error
}

// Helper function to join conditions
func joinConditions(conditions []string, separator string) string {
	if len(conditions) == 0 {
		return ""
	}
	
	result := conditions[0]
	for i := 1; i < len(conditions); i++ {
		result += separator + conditions[i]
	}
	
	return result
}