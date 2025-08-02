package services

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	
	"github.com/pyairtable/permission-service/internal/models"
)

type CacheServiceInterface interface {
	// Permission caching
	SetPermissionResult(ctx context.Context, key string, result *models.PermissionCheckResponse) error
	GetPermissionResult(ctx context.Context, key string) (*models.PermissionCheckResponse, error)
	
	// User permission caching
	SetUserPermissions(ctx context.Context, userID string, permissions *models.UserPermissionsResponse) error
	GetUserPermissions(ctx context.Context, userID string) (*models.UserPermissionsResponse, error)
	
	// Resource permission caching
	SetResourcePermissions(ctx context.Context, resourceType models.ResourceType, resourceID string, permissions *models.ResourcePermissionsResponse) error
	GetResourcePermissions(ctx context.Context, resourceType models.ResourceType, resourceID string) (*models.ResourcePermissionsResponse, error)
	
	// Role caching
	SetUserRoles(ctx context.Context, userID string, roles []models.UserRoleSummary) error
	GetUserRoles(ctx context.Context, userID string) ([]models.UserRoleSummary, error)
	
	// Cache invalidation
	InvalidateUserCache(ctx context.Context, userID string) error
	InvalidateResourceCache(ctx context.Context, resourceType models.ResourceType, resourceID string) error
	InvalidateRoleCache(ctx context.Context, roleID uint) error
	InvalidatePattern(ctx context.Context, pattern string) error
	
	// Cache statistics
	GetStats(ctx context.Context) (*models.CacheStats, error)
	
	// Warm up cache
	WarmUpUserPermissions(ctx context.Context, userID string) error
}

type cacheService struct {
	redis  *redis.Client
	logger *slog.Logger
}

func NewCacheService(redis *redis.Client, logger *slog.Logger) CacheServiceInterface {
	return &cacheService{
		redis:  redis,
		logger: logger,
	}
}

const (
	// Cache key prefixes
	permissionPrefix     = "perm"
	userPermissionPrefix = "user_perm"
	resourcePermPrefix   = "res_perm"
	userRolePrefix       = "user_role"
	rolePrefix           = "role"
	statsPrefix          = "stats"
	
	// Cache TTLs
	permissionTTL     = 5 * time.Minute
	userPermissionTTL = 10 * time.Minute
	resourcePermTTL   = 15 * time.Minute
	userRoleTTL       = 10 * time.Minute
	roleTTL           = 30 * time.Minute
	
	// Negative cache TTL (for denied permissions)
	negativePermissionTTL = 1 * time.Minute
)

// Permission caching

func (c *cacheService) SetPermissionResult(ctx context.Context, key string, result *models.PermissionCheckResponse) error {
	data, err := json.Marshal(result)
	if err != nil {
		return err
	}
	
	ttl := permissionTTL
	if !result.Allowed {
		ttl = negativePermissionTTL // Shorter TTL for denied permissions
	}
	
	err = c.redis.Set(ctx, key, data, ttl).Err()
	if err != nil {
		c.logger.Error("Failed to cache permission result", "key", key, "error", err)
		return err
	}
	
	// Update cache stats
	c.incrementCounter(ctx, "cache_sets")
	
	return nil
}

func (c *cacheService) GetPermissionResult(ctx context.Context, key string) (*models.PermissionCheckResponse, error) {
	data, err := c.redis.Get(ctx, key).Result()
	if err != nil {
		if err == redis.Nil {
			c.incrementCounter(ctx, "cache_misses")
			return nil, nil // Cache miss
		}
		return nil, err
	}
	
	var result models.PermissionCheckResponse
	err = json.Unmarshal([]byte(data), &result)
	if err != nil {
		c.logger.Error("Failed to unmarshal cached permission result", "key", key, "error", err)
		// Delete corrupted cache entry
		c.redis.Del(ctx, key)
		return nil, err
	}
	
	// Update cache stats
	c.incrementCounter(ctx, "cache_hits")
	
	return &result, nil
}

// User permission caching

func (c *cacheService) SetUserPermissions(ctx context.Context, userID string, permissions *models.UserPermissionsResponse) error {
	key := c.buildUserPermissionKey(userID)
	
	data, err := json.Marshal(permissions)
	if err != nil {
		return err
	}
	
	return c.redis.Set(ctx, key, data, userPermissionTTL).Err()
}

func (c *cacheService) GetUserPermissions(ctx context.Context, userID string) (*models.UserPermissionsResponse, error) {
	key := c.buildUserPermissionKey(userID)
	
	data, err := c.redis.Get(ctx, key).Result()
	if err != nil {
		if err == redis.Nil {
			return nil, nil // Cache miss
		}
		return nil, err
	}
	
	var permissions models.UserPermissionsResponse
	err = json.Unmarshal([]byte(data), &permissions)
	if err != nil {
		c.redis.Del(ctx, key) // Delete corrupted entry
		return nil, err
	}
	
	return &permissions, nil
}

// Resource permission caching

func (c *cacheService) SetResourcePermissions(ctx context.Context, resourceType models.ResourceType, resourceID string, permissions *models.ResourcePermissionsResponse) error {
	key := c.buildResourcePermissionKey(resourceType, resourceID)
	
	data, err := json.Marshal(permissions)
	if err != nil {
		return err
	}
	
	return c.redis.Set(ctx, key, data, resourcePermTTL).Err()
}

func (c *cacheService) GetResourcePermissions(ctx context.Context, resourceType models.ResourceType, resourceID string) (*models.ResourcePermissionsResponse, error) {
	key := c.buildResourcePermissionKey(resourceType, resourceID)
	
	data, err := c.redis.Get(ctx, key).Result()
	if err != nil {
		if err == redis.Nil {
			return nil, nil // Cache miss
		}
		return nil, err
	}
	
	var permissions models.ResourcePermissionsResponse
	err = json.Unmarshal([]byte(data), &permissions)
	if err != nil {
		c.redis.Del(ctx, key) // Delete corrupted entry
		return nil, err
	}
	
	return &permissions, nil
}

// Role caching

func (c *cacheService) SetUserRoles(ctx context.Context, userID string, roles []models.UserRoleSummary) error {
	key := c.buildUserRoleKey(userID)
	
	data, err := json.Marshal(roles)
	if err != nil {
		return err
	}
	
	return c.redis.Set(ctx, key, data, userRoleTTL).Err()
}

func (c *cacheService) GetUserRoles(ctx context.Context, userID string) ([]models.UserRoleSummary, error) {
	key := c.buildUserRoleKey(userID)
	
	data, err := c.redis.Get(ctx, key).Result()
	if err != nil {
		if err == redis.Nil {
			return nil, nil // Cache miss
		}
		return nil, err
	}
	
	var roles []models.UserRoleSummary
	err = json.Unmarshal([]byte(data), &roles)
	if err != nil {
		c.redis.Del(ctx, key) // Delete corrupted entry
		return nil, err
	}
	
	return roles, nil
}

// Cache invalidation

func (c *cacheService) InvalidateUserCache(ctx context.Context, userID string) error {
	patterns := []string{
		fmt.Sprintf("%s:%s:*", permissionPrefix, userID),
		c.buildUserPermissionKey(userID),
		c.buildUserRoleKey(userID),
	}
	
	for _, pattern := range patterns {
		if err := c.InvalidatePattern(ctx, pattern); err != nil {
			c.logger.Error("Failed to invalidate user cache pattern", "pattern", pattern, "error", err)
		}
	}
	
	return nil
}

func (c *cacheService) InvalidateResourceCache(ctx context.Context, resourceType models.ResourceType, resourceID string) error {
	patterns := []string{
		fmt.Sprintf("%s:*:%s:%s:*", permissionPrefix, resourceType, resourceID),
		c.buildResourcePermissionKey(resourceType, resourceID),
	}
	
	for _, pattern := range patterns {
		if err := c.InvalidatePattern(ctx, pattern); err != nil {
			c.logger.Error("Failed to invalidate resource cache pattern", "pattern", pattern, "error", err)
		}
	}
	
	return nil
}

func (c *cacheService) InvalidateRoleCache(ctx context.Context, roleID uint) error {
	// Invalidating role cache is complex as we need to find all users with this role
	// For now, we'll use a simple approach and invalidate all user role caches
	pattern := fmt.Sprintf("%s:*", userRolePrefix)
	return c.InvalidatePattern(ctx, pattern)
}

func (c *cacheService) InvalidatePattern(ctx context.Context, pattern string) error {
	keys, err := c.redis.Keys(ctx, pattern).Result()
	if err != nil {
		return err
	}
	
	if len(keys) > 0 {
		err = c.redis.Del(ctx, keys...).Err()
		if err != nil {
			return err
		}
		
		c.logger.Debug("Invalidated cache keys", "pattern", pattern, "count", len(keys))
	}
	
	return nil
}

// Cache statistics

func (c *cacheService) GetStats(ctx context.Context) (*models.CacheStats, error) {
	pipe := c.redis.Pipeline()
	
	hitsCmd := pipe.Get(ctx, c.buildStatsKey("cache_hits"))
	missesCmd := pipe.Get(ctx, c.buildStatsKey("cache_misses"))
	setsCmd := pipe.Get(ctx, c.buildStatsKey("cache_sets"))
	
	_, err := pipe.Exec(ctx)
	if err != nil && err != redis.Nil {
		return nil, err
	}
	
	hits := c.getCountFromCmd(hitsCmd)
	misses := c.getCountFromCmd(missesCmd)
	sets := c.getCountFromCmd(setsCmd)
	
	hitRate := float64(0)
	total := hits + misses
	if total > 0 {
		hitRate = float64(hits) / float64(total)
	}
	
	// Get Redis info for memory usage
	info, err := c.redis.Info(ctx, "memory").Result()
	var size int64 = 0
	if err == nil {
		// Parse memory usage from Redis info (simplified)
		lines := strings.Split(info, "\r\n")
		for _, line := range lines {
			if strings.HasPrefix(line, "used_memory:") {
				fmt.Sscanf(line, "used_memory:%d", &size)
				break
			}
		}
	}
	
	return &models.CacheStats{
		Hits:        hits,
		Misses:      misses,
		HitRate:     hitRate,
		Evictions:   0, // TODO: Parse from Redis info
		Size:        size,
		CollectedAt: time.Now(),
	}, nil
}

// Cache warm-up

func (c *cacheService) WarmUpUserPermissions(ctx context.Context, userID string) error {
	// This would pre-populate cache with user's most commonly accessed permissions
	// Implementation depends on usage patterns and would typically be called
	// when a user logs in or during off-peak hours
	
	c.logger.Debug("Cache warm-up requested", "user_id", userID)
	// TODO: Implement cache warm-up logic based on historical access patterns
	
	return nil
}

// Helper methods

func (c *cacheService) buildUserPermissionKey(userID string) string {
	return fmt.Sprintf("%s:%s", userPermissionPrefix, userID)
}

func (c *cacheService) buildResourcePermissionKey(resourceType models.ResourceType, resourceID string) string {
	return fmt.Sprintf("%s:%s:%s", resourcePermPrefix, resourceType, resourceID)
}

func (c *cacheService) buildUserRoleKey(userID string) string {
	return fmt.Sprintf("%s:%s", userRolePrefix, userID)
}

func (c *cacheService) buildStatsKey(statName string) string {
	return fmt.Sprintf("%s:%s", statsPrefix, statName)
}

func (c *cacheService) incrementCounter(ctx context.Context, counterName string) {
	key := c.buildStatsKey(counterName)
	err := c.redis.Incr(ctx, key).Err()
	if err != nil {
		c.logger.Error("Failed to increment cache counter", "counter", counterName, "error", err)
	}
	
	// Set expiration on first increment
	c.redis.Expire(ctx, key, 24*time.Hour)
}

func (c *cacheService) getCountFromCmd(cmd *redis.StringCmd) int64 {
	val, err := cmd.Int64()
	if err != nil {
		return 0
	}
	return val
}