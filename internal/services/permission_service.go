package services

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/redis/go-redis/v9"
	
	"github.com/pyairtable/permission-service/internal/models"
	"github.com/pyairtable/permission-service/internal/repositories"
)

type PermissionServiceInterface interface {
	CheckPermission(ctx context.Context, req *models.PermissionCheckRequest) (*models.PermissionCheckResponse, error)
	CheckPermissions(ctx context.Context, req *models.BulkPermissionCheckRequest) (*models.BulkPermissionCheckResponse, error)
	GetUserPermissions(ctx context.Context, userID string) (*models.UserPermissionsResponse, error)
	GetResourcePermissions(ctx context.Context, resourceType models.ResourceType, resourceID string) (*models.ResourcePermissionsResponse, error)
	GrantPermission(ctx context.Context, req *models.GrantPermissionRequest) error
	RevokePermission(ctx context.Context, req *models.RevokePermissionRequest) error
	GetEffectivePermissions(ctx context.Context, userID string, resourceType models.ResourceType, resourceID string) ([]models.Permission, error)
	InvalidateUserCache(ctx context.Context, userID string) error
	InvalidateResourceCache(ctx context.Context, resourceType models.ResourceType, resourceID string) error
}

type permissionService struct {
	repos       *repositories.Repositories
	logger      *slog.Logger
	cacheClient *redis.Client
	cache       CacheServiceInterface
}

func NewPermissionService(repos *repositories.Repositories, logger *slog.Logger, redisClient *redis.Client) PermissionServiceInterface {
	var cacheService CacheServiceInterface
	if redisClient != nil {
		cacheService = NewCacheService(redisClient, logger)
	}
	
	return &permissionService{
		repos:       repos,
		logger:      logger,
		cacheClient: redisClient,
		cache:       cacheService,
	}
}

const (
	permissionCacheTTL     = 5 * time.Minute
	bulkPermissionCacheTTL = 3 * time.Minute
	userPermissionCacheTTL = 10 * time.Minute
)

func (s *permissionService) CheckPermission(ctx context.Context, req *models.PermissionCheckRequest) (*models.PermissionCheckResponse, error) {
	startTime := time.Now()
	cacheKey := s.buildPermissionCacheKey(req.UserID, req.ResourceType, req.ResourceID, req.Action)
	
	// Try cache first if Redis is available
	if s.cache != nil {
		if cached, err := s.getFromCache(ctx, cacheKey); err == nil && cached != nil {
			s.logger.Debug("Permission check cache hit", 
				"user_id", req.UserID,
				"resource_type", req.ResourceType,
				"resource_id", req.ResourceID,
				"action", req.Action)
			
			cached.CacheHit = true
			cached.CheckedAt = startTime
			return cached, nil
		}
	}
	
	// Check direct permission
	permission, err := s.repos.Permission.CheckPermission(ctx, req.UserID, req.ResourceType, req.ResourceID, req.Action)
	if err == nil && permission != nil {
		response := &models.PermissionCheckResponse{
			Allowed:   permission.Granted,
			Reason:    "Direct permission",
			CacheHit:  false,
			CheckedAt: startTime,
		}
		
		// Cache the result
		if s.cache != nil {
			s.cachePermissionResult(ctx, cacheKey, response)
		}
		
		return response, nil
	}
	
	// Check role-based permissions
	allowed, reason, err := s.checkRoleBasedPermission(ctx, req.UserID, req.ResourceType, req.ResourceID, req.Action)
	if err != nil {
		s.logger.Error("Error checking role-based permission", "error", err)
		return nil, err
	}
	
	if allowed {
		response := &models.PermissionCheckResponse{
			Allowed:   true,
			Reason:    reason,
			CacheHit:  false,
			CheckedAt: startTime,
		}
		
		// Cache the result
		if s.cache != nil {
			s.cachePermissionResult(ctx, cacheKey, response)
		}
		
		return response, nil
	}
	
	// Check policy-based permissions (ABAC)
	if req.Context != nil {
		allowed, reason, err := s.checkPolicyBasedPermission(ctx, req, req.Context)
		if err != nil {
			s.logger.Error("Error checking policy-based permission", "error", err)
			return nil, err
		}
		
		response := &models.PermissionCheckResponse{
			Allowed:   allowed,
			Reason:    reason,
			CacheHit:  false,
			CheckedAt: startTime,
		}
		
		// Don't cache policy-based results for now as they depend on dynamic context
		return response, nil
	}
	
	// Permission denied
	response := &models.PermissionCheckResponse{
		Allowed:   false,
		Reason:    "No matching permission found",
		CacheHit:  false,
		CheckedAt: startTime,
	}
	
	// Cache negative results with shorter TTL
	if s.cache != nil {
		s.cachePermissionResult(ctx, cacheKey, response)
	}
	
	return response, nil
}

func (s *permissionService) CheckPermissions(ctx context.Context, req *models.BulkPermissionCheckRequest) (*models.BulkPermissionCheckResponse, error) {
	startTime := time.Now()
	results := make([]models.PermissionCheckResult, len(req.Checks))
	cacheHits := 0
	
	// Build cache keys for all checks
	cacheKeys := make([]string, len(req.Checks))
	for i, check := range req.Checks {
		cacheKeys[i] = s.buildPermissionCacheKey(req.UserID, check.ResourceType, check.ResourceID, check.Action)
	}
	
	// Try to get cached results if Redis is available
	cachedResults := make(map[string]*models.PermissionCheckResponse)
	if s.cache != nil {
		for i, key := range cacheKeys {
			if cached, err := s.getFromCache(ctx, key); err == nil && cached != nil {
				cachedResults[key] = cached
				cacheHits++
				
				results[i] = models.PermissionCheckResult{
					ResourceType: req.Checks[i].ResourceType,
					ResourceID:   req.Checks[i].ResourceID,
					Action:       req.Checks[i].Action,
					Allowed:      cached.Allowed,
					Reason:       cached.Reason,
				}
			}
		}
	}
	
	// Prepare checks for items not in cache
	uncachedChecks := make([]models.PermissionCheckItem, 0)
	uncachedIndices := make([]int, 0)
	
	for i, check := range req.Checks {
		if _, found := cachedResults[cacheKeys[i]]; !found {
			uncachedChecks = append(uncachedChecks, check)
			uncachedIndices = append(uncachedIndices, i)
		}
	}
	
	// Bulk check permissions from database
	if len(uncachedChecks) > 0 {
		permissions, err := s.repos.Permission.CheckPermissions(ctx, req.UserID, uncachedChecks)
		if err != nil {
			return nil, err
		}
		
		// Map permissions to checks
		permissionMap := make(map[string]*models.Permission)
		for _, perm := range permissions {
			key := fmt.Sprintf("%s:%s:%s", perm.ResourceType, perm.ResourceID, perm.Action)
			if perm.Granted {
				permissionMap[key] = perm
			}
		}
		
		// Process uncached results
		for i, checkIdx := range uncachedIndices {
			check := uncachedChecks[i]
			key := fmt.Sprintf("%s:%s:%s", check.ResourceType, check.ResourceID, check.Action)
			
			if perm, found := permissionMap[key]; found {
				results[checkIdx] = models.PermissionCheckResult{
					ResourceType: check.ResourceType,
					ResourceID:   check.ResourceID,
					Action:       check.Action,
					Allowed:      perm.Granted,
					Reason:       "Direct permission",
				}
			} else {
				// Check role-based permissions
				allowed, reason, err := s.checkRoleBasedPermission(ctx, req.UserID, check.ResourceType, check.ResourceID, check.Action)
				if err != nil {
					s.logger.Error("Error checking role-based permission in bulk", "error", err)
					results[checkIdx] = models.PermissionCheckResult{
						ResourceType: check.ResourceType,
						ResourceID:   check.ResourceID,
						Action:       check.Action,
						Allowed:      false,
						Reason:       "Error checking permission",
					}
					continue
				}
				
				results[checkIdx] = models.PermissionCheckResult{
					ResourceType: check.ResourceType,
					ResourceID:   check.ResourceID,
					Action:       check.Action,
					Allowed:      allowed,
					Reason:       reason,
				}
			}
			
			// Cache the result
			if s.cache != nil {
				response := &models.PermissionCheckResponse{
					Allowed:   results[checkIdx].Allowed,
					Reason:    results[checkIdx].Reason,
					CacheHit:  false,
					CheckedAt: startTime,
				}
				s.cachePermissionResult(ctx, cacheKeys[checkIdx], response)
			}
		}
	}
	
	return &models.BulkPermissionCheckResponse{
		Results:   results,
		CacheHits: cacheHits,
		CheckedAt: startTime,
	}, nil
}

func (s *permissionService) GetUserPermissions(ctx context.Context, userID string) (*models.UserPermissionsResponse, error) {
	// Get direct permissions
	permissions, err := s.repos.Permission.GetUserPermissions(ctx, userID)
	if err != nil {
		return nil, err
	}
	
	// Get user roles with details
	userRoles, err := s.repos.UserRole.GetUserRolesWithDetails(ctx, userID)
	if err != nil {
		return nil, err
	}
	
	// Convert to response format
	permSummaries := make([]models.PermissionSummary, len(permissions))
	for i, perm := range permissions {
		permSummaries[i] = models.PermissionSummary{
			ID:           perm.ID,
			ResourceType: perm.ResourceType,
			ResourceID:   perm.ResourceID,
			Action:       perm.Action,
			Granted:      perm.Granted,
			GrantedBy:    perm.GrantedBy,
			ExpiresAt:    perm.ExpiresAt,
			CreatedAt:    perm.CreatedAt,
		}
	}
	
	roleSummaries := make([]models.UserRoleSummary, len(userRoles))
	for i, userRole := range userRoles {
		roleSummaries[i] = models.UserRoleSummary{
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
	
	return &models.UserPermissionsResponse{
		UserID:      userID,
		Permissions: permSummaries,
		Roles:       roleSummaries,
		RetrievedAt: time.Now(),
	}, nil
}

func (s *permissionService) GetResourcePermissions(ctx context.Context, resourceType models.ResourceType, resourceID string) (*models.ResourcePermissionsResponse, error) {
	permissions, err := s.repos.Permission.GetResourcePermissions(ctx, resourceType, resourceID)
	if err != nil {
		return nil, err
	}
	
	summaries := make([]models.ResourcePermissionSummary, len(permissions))
	for i, perm := range permissions {
		summaries[i] = models.ResourcePermissionSummary{
			ID:        perm.ID,
			UserID:    perm.UserID,
			Action:    perm.Action,
			Granted:   perm.Granted,
			GrantedBy: perm.GrantedBy,
			ExpiresAt: perm.ExpiresAt,
			CreatedAt: perm.CreatedAt,
		}
	}
	
	return &models.ResourcePermissionsResponse{
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Permissions:  summaries,
		RetrievedAt:  time.Now(),
	}, nil
}

func (s *permissionService) GrantPermission(ctx context.Context, req *models.GrantPermissionRequest) error {
	permission := &models.Permission{
		UserID:       req.UserID,
		ResourceType: req.ResourceType,
		ResourceID:   req.ResourceID,
		Action:       req.Action,
		Granted:      true,
		GrantedBy:    req.GrantedBy,
		ExpiresAt:    req.ExpiresAt,
	}
	
	// Extract hierarchical context if provided
	if req.Context != nil {
		if tenantID, ok := req.Context["tenant_id"].(string); ok {
			permission.TenantID = tenantID
		}
		if workspaceID, ok := req.Context["workspace_id"].(string); ok {
			permission.WorkspaceID = workspaceID
		}
		if tableID, ok := req.Context["table_id"].(string); ok {
			permission.TableID = tableID
		}
	}
	
	err := s.repos.Permission.GrantPermission(ctx, permission)
	if err != nil {
		return err
	}
	
	// Invalidate cache
	s.InvalidateUserCache(ctx, req.UserID)
	s.InvalidateResourceCache(ctx, req.ResourceType, req.ResourceID)
	
	return nil
}

func (s *permissionService) RevokePermission(ctx context.Context, req *models.RevokePermissionRequest) error {
	err := s.repos.Permission.RevokePermission(ctx, req.UserID, req.ResourceType, req.ResourceID, req.Action)
	if err != nil {
		return err
	}
	
	// Invalidate cache
	s.InvalidateUserCache(ctx, req.UserID)
	s.InvalidateResourceCache(ctx, req.ResourceType, req.ResourceID)
	
	return nil
}

func (s *permissionService) GetEffectivePermissions(ctx context.Context, userID string, resourceType models.ResourceType, resourceID string) ([]models.Permission, error) {
	return s.repos.Permission.GetEffectivePermissions(ctx, userID, resourceType, resourceID)
}

func (s *permissionService) InvalidateUserCache(ctx context.Context, userID string) error {
	if s.cache == nil {
		return nil
	}
	
	pattern := fmt.Sprintf("perm:%s:*", userID)
	return s.invalidateCachePattern(ctx, pattern)
}

func (s *permissionService) InvalidateResourceCache(ctx context.Context, resourceType models.ResourceType, resourceID string) error {
	if s.cache == nil {
		return nil
	}
	
	pattern := fmt.Sprintf("perm:*:%s:%s:*", resourceType, resourceID)
	return s.invalidateCachePattern(ctx, pattern)
}

// Helper methods

func (s *permissionService) checkRoleBasedPermission(ctx context.Context, userID string, resourceType models.ResourceType, resourceID string, action models.Action) (bool, string, error) {
	// Get user roles that apply to this resource
	userRoles, err := s.repos.UserRole.GetEffectiveUserRoles(ctx, userID, resourceType, resourceID)
	if err != nil {
		return false, "", err
	}
	
	// Check if any role grants this permission
	for _, userRole := range userRoles {
		// Get role permissions
		_, rolePerms, err := s.repos.Role.GetRoleWithPermissions(ctx, userRole.RoleID)
		if err != nil {
			continue
		}
		
		for _, rolePerm := range rolePerms {
			if rolePerm.ResourceType == resourceType && rolePerm.Action == action {
				return true, fmt.Sprintf("Role permission: %s", userRole.Role.Name), nil
			}
		}
	}
	
	return false, "No role-based permission", nil
}

func (s *permissionService) checkPolicyBasedPermission(ctx context.Context, req *models.PermissionCheckRequest, context map[string]interface{}) (bool, string, error) {
	// This would implement ABAC policy evaluation
	// For now, return false as policy engine is not yet implemented
	return false, "Policy-based permissions not implemented", nil
}

func (s *permissionService) buildPermissionCacheKey(userID string, resourceType models.ResourceType, resourceID string, action models.Action) string {
	return fmt.Sprintf("perm:%s:%s:%s:%s", userID, resourceType, resourceID, action)
}

func (s *permissionService) getFromCache(ctx context.Context, key string) (*models.PermissionCheckResponse, error) {
	data, err := s.cache.Get(ctx, key).Result()
	if err != nil {
		return nil, err
	}
	
	var response models.PermissionCheckResponse
	err = json.Unmarshal([]byte(data), &response)
	if err != nil {
		return nil, err
	}
	
	return &response, nil
}

func (s *permissionService) cachePermissionResult(ctx context.Context, key string, response *models.PermissionCheckResponse) {
	data, err := json.Marshal(response)
	if err != nil {
		s.logger.Error("Failed to marshal permission result for cache", "error", err)
		return
	}
	
	ttl := permissionCacheTTL
	if !response.Allowed {
		ttl = time.Minute // Shorter TTL for negative results
	}
	
	err = s.cache.Set(ctx, key, data, ttl).Err()
	if err != nil {
		s.logger.Error("Failed to cache permission result", "error", err)
	}
}

func (s *permissionService) invalidateCachePattern(ctx context.Context, pattern string) error {
	keys, err := s.cache.Keys(ctx, pattern).Result()
	if err != nil {
		return err
	}
	
	if len(keys) > 0 {
		return s.cache.Del(ctx, keys...).Err()
	}
	
	return nil
}