package repositories

import (
	"context"

	"gorm.io/gorm"
	
	"github.com/pyairtable/permission-service/internal/models"
)

type RoleRepositoryInterface interface {
	CreateRole(ctx context.Context, role *models.Role) error
	GetRole(ctx context.Context, id uint) (*models.Role, error)
	GetRoleByName(ctx context.Context, name string, tenantID string) (*models.Role, error)
	GetRoles(ctx context.Context, tenantID string) ([]models.Role, error)
	GetSystemRoles(ctx context.Context) ([]models.Role, error)
	UpdateRole(ctx context.Context, role *models.Role) error
	DeleteRole(ctx context.Context, id uint) error
	GetRoleWithPermissions(ctx context.Context, id uint) (*models.Role, []models.RolePermission, error)
	AddPermissionToRole(ctx context.Context, rolePermission *models.RolePermission) error
	RemovePermissionFromRole(ctx context.Context, roleID uint, resourceType models.ResourceType, action models.Action) error
}

type roleRepository struct {
	db *gorm.DB
}

func NewRoleRepository(db *gorm.DB) RoleRepositoryInterface {
	return &roleRepository{db: db}
}

func (r *roleRepository) CreateRole(ctx context.Context, role *models.Role) error {
	return r.db.WithContext(ctx).Create(role).Error
}

func (r *roleRepository) GetRole(ctx context.Context, id uint) (*models.Role, error) {
	var role models.Role
	err := r.db.WithContext(ctx).First(&role, id).Error
	if err != nil {
		return nil, err
	}
	return &role, nil
}

func (r *roleRepository) GetRoleByName(ctx context.Context, name string, tenantID string) (*models.Role, error) {
	var role models.Role
	query := r.db.WithContext(ctx).Where("name = ?", name)
	
	if tenantID != "" {
		query = query.Where("tenant_id = ?", tenantID)
	} else {
		query = query.Where("tenant_id IS NULL")
	}
	
	err := query.First(&role).Error
	if err != nil {
		return nil, err
	}
	return &role, nil
}

func (r *roleRepository) GetRoles(ctx context.Context, tenantID string) ([]models.Role, error) {
	var roles []models.Role
	query := r.db.WithContext(ctx)
	
	if tenantID != "" {
		query = query.Where("tenant_id = ? OR tenant_id IS NULL", tenantID)
	} else {
		query = query.Where("tenant_id IS NULL")
	}
	
	err := query.Order("name").Find(&roles).Error
	return roles, err
}

func (r *roleRepository) GetSystemRoles(ctx context.Context) ([]models.Role, error) {
	var roles []models.Role
	err := r.db.WithContext(ctx).Where("is_system = ?", true).Order("name").Find(&roles).Error
	return roles, err
}

func (r *roleRepository) UpdateRole(ctx context.Context, role *models.Role) error {
	return r.db.WithContext(ctx).Save(role).Error
}

func (r *roleRepository) DeleteRole(ctx context.Context, id uint) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// First delete all role permissions
		if err := tx.Where("role_id = ?", id).Delete(&models.RolePermission{}).Error; err != nil {
			return err
		}
		
		// Then delete all user role assignments
		if err := tx.Where("role_id = ?", id).Delete(&models.UserRole{}).Error; err != nil {
			return err
		}
		
		// Finally delete the role itself
		return tx.Delete(&models.Role{}, id).Error
	})
}

func (r *roleRepository) GetRoleWithPermissions(ctx context.Context, id uint) (*models.Role, []models.RolePermission, error) {
	var role models.Role
	err := r.db.WithContext(ctx).First(&role, id).Error
	if err != nil {
		return nil, nil, err
	}
	
	var permissions []models.RolePermission
	err = r.db.WithContext(ctx).Where("role_id = ?", id).Find(&permissions).Error
	if err != nil {
		return nil, nil, err
	}
	
	return &role, permissions, nil
}

func (r *roleRepository) AddPermissionToRole(ctx context.Context, rolePermission *models.RolePermission) error {
	// Check if permission already exists
	var existing models.RolePermission
	err := r.db.WithContext(ctx).Where(
		"role_id = ? AND resource_type = ? AND action = ?",
		rolePermission.RoleID, rolePermission.ResourceType, rolePermission.Action,
	).First(&existing).Error
	
	if err == gorm.ErrRecordNotFound {
		// Permission doesn't exist, create it
		return r.db.WithContext(ctx).Create(rolePermission).Error
	} else if err != nil {
		return err
	}
	
	// Permission already exists, no need to add again
	return nil
}

func (r *roleRepository) RemovePermissionFromRole(ctx context.Context, roleID uint, resourceType models.ResourceType, action models.Action) error {
	return r.db.WithContext(ctx).Where(
		"role_id = ? AND resource_type = ? AND action = ?",
		roleID, resourceType, action,
	).Delete(&models.RolePermission{}).Error
}