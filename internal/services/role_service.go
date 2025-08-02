package services

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/pyairtable/permission-service/internal/models"
	"github.com/pyairtable/permission-service/internal/repositories"
)

type RoleServiceInterface interface {
	CreateRole(ctx context.Context, req *models.CreateRoleRequest) (*models.Role, error)
	GetRoles(ctx context.Context, tenantID string) ([]models.RoleWithPermissions, error)
	GetRole(ctx context.Context, id uint) (*models.RoleWithPermissions, error)
	AssignRole(ctx context.Context, req *models.AssignRoleRequest) error
	RevokeRole(ctx context.Context, userID string, roleID uint) error
	GetUserRoles(ctx context.Context, userID string) ([]models.UserRoleSummary, error)
	AddPermissionToRole(ctx context.Context, roleID uint, resourceType models.ResourceType, action models.Action) error
	RemovePermissionFromRole(ctx context.Context, roleID uint, resourceType models.ResourceType, action models.Action) error
	DeleteRole(ctx context.Context, id uint) error
}

type roleService struct {
	repos  *repositories.Repositories
	logger *slog.Logger
}

func NewRoleService(repos *repositories.Repositories, logger *slog.Logger) RoleServiceInterface {
	return &roleService{
		repos:  repos,
		logger: logger,
	}
}

func (s *roleService) CreateRole(ctx context.Context, req *models.CreateRoleRequest) (*models.Role, error) {
	// Check if role name already exists for this tenant
	existing, err := s.repos.Role.GetRoleByName(ctx, req.Name, req.TenantID)
	if err == nil && existing != nil {
		return nil, fmt.Errorf("role with name '%s' already exists", req.Name)
	}
	
	role := &models.Role{
		Name:        req.Name,
		Description: req.Description,
		TenantID:    req.TenantID,
		IsSystem:    false, // Only system can create system roles
	}
	
	err = s.repos.Role.CreateRole(ctx, role)
	if err != nil {
		return nil, err
	}
	
	return role, nil
}

func (s *roleService) GetRoles(ctx context.Context, tenantID string) ([]models.RoleWithPermissions, error) {
	roles, err := s.repos.Role.GetRoles(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	
	rolesWithPermissions := make([]models.RoleWithPermissions, len(roles))
	for i, role := range roles {
		_, permissions, err := s.repos.Role.GetRoleWithPermissions(ctx, role.ID)
		if err != nil {
			s.logger.Error("Failed to get permissions for role", "role_id", role.ID, "error", err)
			permissions = []models.RolePermission{} // Continue with empty permissions
		}
		
		permSummaries := make([]models.RolePermissionSummary, len(permissions))
		for j, perm := range permissions {
			permSummaries[j] = models.RolePermissionSummary{
				ID:           perm.ID,
				ResourceType: perm.ResourceType,
				Action:       perm.Action,
			}
		}
		
		rolesWithPermissions[i] = models.RoleWithPermissions{
			ID:          role.ID,
			Name:        role.Name,
			Description: role.Description,
			IsSystem:    role.IsSystem,
			TenantID:    role.TenantID,
			Permissions: permSummaries,
			CreatedAt:   role.CreatedAt,
			UpdatedAt:   role.UpdatedAt,
		}
	}
	
	return rolesWithPermissions, nil
}

func (s *roleService) GetRole(ctx context.Context, id uint) (*models.RoleWithPermissions, error) {
	role, permissions, err := s.repos.Role.GetRoleWithPermissions(ctx, id)
	if err != nil {
		return nil, err
	}
	
	permSummaries := make([]models.RolePermissionSummary, len(permissions))
	for i, perm := range permissions {
		permSummaries[i] = models.RolePermissionSummary{
			ID:           perm.ID,
			ResourceType: perm.ResourceType,
			Action:       perm.Action,
		}
	}
	
	return &models.RoleWithPermissions{
		ID:          role.ID,
		Name:        role.Name,
		Description: role.Description,
		IsSystem:    role.IsSystem,
		TenantID:    role.TenantID,
		Permissions: permSummaries,
		CreatedAt:   role.CreatedAt,
		UpdatedAt:   role.UpdatedAt,
	}, nil
}

func (s *roleService) AssignRole(ctx context.Context, req *models.AssignRoleRequest) error {
	// Verify role exists
	role, err := s.repos.Role.GetRole(ctx, req.RoleID)
	if err != nil {
		return fmt.Errorf("role not found: %w", err)
	}
	
	// System roles can only be assigned by system administrators
	if role.IsSystem {
		// TODO: Add system admin check
		s.logger.Warn("System role assignment attempted", "role_id", req.RoleID, "user_id", req.UserID)
	}
	
	userRole := &models.UserRole{
		UserID:       req.UserID,
		RoleID:       req.RoleID,
		ResourceType: req.ResourceType,
		ResourceID:   req.ResourceID,
		GrantedBy:    req.AssignedBy,
		ExpiresAt:    req.ExpiresAt,
	}
	
	return s.repos.UserRole.AssignRole(ctx, userRole)
}

func (s *roleService) RevokeRole(ctx context.Context, userID string, roleID uint) error {
	return s.repos.UserRole.RevokeRole(ctx, userID, roleID)
}

func (s *roleService) GetUserRoles(ctx context.Context, userID string) ([]models.UserRoleSummary, error) {
	userRoles, err := s.repos.UserRole.GetUserRolesWithDetails(ctx, userID)
	if err != nil {
		return nil, err
	}
	
	summaries := make([]models.UserRoleSummary, len(userRoles))
	for i, userRole := range userRoles {
		summaries[i] = models.UserRoleSummary{
			ID:           userRole.ID,
			RoleID:       userRole.RoleID,
			RoleName:     userRole.Role.Name,
			ResourceType: userRole.ResourceType,
			ResourceID:   userRole.ResourceID,
			GrantedBy:    userRole.GrantedBy,
			ExpiresAt:    userRole.ExpiresAt,
			CreatedAt:    userRole.CreatedAt,
		}
	}
	
	return summaries, nil
}

func (s *roleService) AddPermissionToRole(ctx context.Context, roleID uint, resourceType models.ResourceType, action models.Action) error {
	// Verify role exists
	_, err := s.repos.Role.GetRole(ctx, roleID)
	if err != nil {
		return fmt.Errorf("role not found: %w", err)
	}
	
	rolePermission := &models.RolePermission{
		RoleID:       roleID,
		ResourceType: resourceType,
		Action:       action,
	}
	
	return s.repos.Role.AddPermissionToRole(ctx, rolePermission)
}

func (s *roleService) RemovePermissionFromRole(ctx context.Context, roleID uint, resourceType models.ResourceType, action models.Action) error {
	return s.repos.Role.RemovePermissionFromRole(ctx, roleID, resourceType, action)
}

func (s *roleService) DeleteRole(ctx context.Context, id uint) error {
	// Verify role exists and is not a system role
	role, err := s.repos.Role.GetRole(ctx, id)
	if err != nil {
		return fmt.Errorf("role not found: %w", err)
	}
	
	if role.IsSystem {
		return fmt.Errorf("cannot delete system role")
	}
	
	return s.repos.Role.DeleteRole(ctx, id)
}