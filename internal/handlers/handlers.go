package handlers

import (
	"strconv"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/go-playground/validator/v10"
	"log/slog"

	"github.com/pyairtable/permission-service/internal/models"
	"github.com/pyairtable/permission-service/internal/services"
)

type Handlers struct {
	services  *services.Services
	logger    *slog.Logger
	validator *validator.Validate
}

func New(services *services.Services, logger *slog.Logger) *Handlers {
	return &Handlers{
		services:  services,
		logger:    logger,
		validator: validator.New(),
	}
}

// Health check endpoints

// Ping handles health check requests
func (h *Handlers) Ping(c fiber.Ctx) error {
	return c.JSON(fiber.Map{
		"status":    "ok",
		"service":   "permission-service",
		"timestamp": time.Now(),
	})
}

// Health provides detailed health status
func (h *Handlers) Health(c fiber.Ctx) error {
	// TODO: Add database and Redis health checks
	healthStatus := models.HealthStatus{
		Status:     "healthy",
		DatabaseOK: true, // Should check actual database connection
		RedisOK:    true, // Should check actual Redis connection
		CacheStats: models.CacheStats{
			Hits:        0, // TODO: Get from Redis
			Misses:      0,
			HitRate:     0.0,
			Evictions:   0,
			Size:        0,
			CollectedAt: time.Now(),
		},
		CheckedAt: time.Now(),
	}
	
	return c.JSON(healthStatus)
}

// Permission check endpoints

// CheckPermission handles POST /permissions/check
func (h *Handlers) CheckPermission(c fiber.Ctx) error {
	var req models.PermissionCheckRequest
	if err := c.Bind().JSON(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "Invalid request body",
		})
	}
	
	if err := h.validator.Struct(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "Validation failed",
			"details": err.Error(),
		})
	}
	
	response, err := h.services.Permission.CheckPermission(c.UserContext(), &req)
	if err != nil {
		h.logger.Error("Failed to check permission", "error", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "Failed to check permission",
		})
	}
	
	return c.JSON(response)
}

// CheckPermissions handles POST /permissions/bulk-check
func (h *Handlers) CheckPermissions(c fiber.Ctx) error {
	var req models.BulkPermissionCheckRequest
	if err := c.Bind().JSON(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "Invalid request body",
		})
	}
	
	if err := h.validator.Struct(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "Validation failed",
			"details": err.Error(),
		})
	}
	
	response, err := h.services.Permission.CheckPermissions(c.UserContext(), &req)
	if err != nil {
		h.logger.Error("Failed to check permissions", "error", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "Failed to check permissions",
		})
	}
	
	return c.JSON(response)
}

// User permission endpoints

// GetUserPermissions handles GET /permissions/user/:userId
func (h *Handlers) GetUserPermissions(c fiber.Ctx) error {
	userID := c.Params("userId")
	if userID == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "User ID is required",
		})
	}
	
	response, err := h.services.Permission.GetUserPermissions(c.UserContext(), userID)
	if err != nil {
		h.logger.Error("Failed to get user permissions", "user_id", userID, "error", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "Failed to get user permissions",
		})
	}
	
	return c.JSON(response)
}

// Permission management endpoints

// GrantPermission handles POST /permissions/grant
func (h *Handlers) GrantPermission(c fiber.Ctx) error {
	var req models.GrantPermissionRequest
	if err := c.Bind().JSON(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "Invalid request body",
		})
	}
	
	if err := h.validator.Struct(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "Validation failed",
			"details": err.Error(),
		})
	}
	
	err := h.services.Permission.GrantPermission(c.UserContext(), &req)
	if err != nil {
		h.logger.Error("Failed to grant permission", "error", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "Failed to grant permission",
		})
	}
	
	// Log audit trail
	h.services.Audit.LogPermissionChange(
		c.UserContext(),
		req.UserID,
		req.ResourceType,
		req.ResourceID,
		req.Action,
		"grant",
		nil,
		req,
		req.GrantedBy,
		c.IP(),
		c.Get("User-Agent"),
		h.extractTenantID(req.Context),
	)
	
	return c.JSON(fiber.Map{
		"message": "Permission granted successfully",
	})
}

// RevokePermission handles POST /permissions/revoke
func (h *Handlers) RevokePermission(c fiber.Ctx) error {
	var req models.RevokePermissionRequest
	if err := c.Bind().JSON(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "Invalid request body",
		})
	}
	
	if err := h.validator.Struct(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "Validation failed",
			"details": err.Error(),
		})
	}
	
	err := h.services.Permission.RevokePermission(c.UserContext(), &req)
	if err != nil {
		h.logger.Error("Failed to revoke permission", "error", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "Failed to revoke permission",
		})
	}
	
	// Log audit trail
	h.services.Audit.LogPermissionChange(
		c.UserContext(),
		req.UserID,
		req.ResourceType,
		req.ResourceID,
		req.Action,
		"revoke",
		req,
		nil,
		req.RevokedBy,
		c.IP(),
		c.Get("User-Agent"),
		"", // TODO: Extract tenant ID from context
	)
	
	return c.JSON(fiber.Map{
		"message": "Permission revoked successfully",
	})
}

// Resource permission endpoints

// GetResourcePermissions handles GET /permissions/resource/:resourceId
func (h *Handlers) GetResourcePermissions(c fiber.Ctx) error {
	resourceID := c.Params("resourceId")
	if resourceID == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "Resource ID is required",
		})
	}
	
	resourceTypeStr := c.Query("resource_type")
	if resourceTypeStr == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "Resource type is required",
		})
	}
	
	resourceType := models.ResourceType(resourceTypeStr)
	
	response, err := h.services.Permission.GetResourcePermissions(c.UserContext(), resourceType, resourceID)
	if err != nil {
		h.logger.Error("Failed to get resource permissions", "resource_id", resourceID, "error", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "Failed to get resource permissions",
		})
	}
	
	return c.JSON(response)
}

// Role management endpoints

// GetRoles handles GET /permissions/roles
func (h *Handlers) GetRoles(c fiber.Ctx) error {
	tenantID := c.Query("tenant_id")
	
	roles, err := h.services.Role.GetRoles(c.UserContext(), tenantID)
	if err != nil {
		h.logger.Error("Failed to get roles", "error", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "Failed to get roles",
		})
	}
	
	return c.JSON(fiber.Map{
		"roles": roles,
	})
}

// CreateRole handles POST /permissions/roles
func (h *Handlers) CreateRole(c fiber.Ctx) error {
	var req models.CreateRoleRequest
	if err := c.Bind().JSON(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "Invalid request body",
		})
	}
	
	if err := h.validator.Struct(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "Validation failed",
			"details": err.Error(),
		})
	}
	
	role, err := h.services.Role.CreateRole(c.UserContext(), &req)
	if err != nil {
		h.logger.Error("Failed to create role", "error", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "Failed to create role",
		})
	}
	
	return c.Status(fiber.StatusCreated).JSON(role)
}

// AssignRole handles POST /permissions/roles/:roleId/assign
func (h *Handlers) AssignRole(c fiber.Ctx) error {
	roleIDStr := c.Params("roleId")
	roleID, err := strconv.ParseUint(roleIDStr, 10, 32)
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "Invalid role ID",
		})
	}
	
	var req models.AssignRoleRequest
	if err := c.Bind().JSON(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "Invalid request body",
		})
	}
	
	req.RoleID = uint(roleID)
	
	if err := h.validator.Struct(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "Validation failed",
			"details": err.Error(),
		})
	}
	
	err = h.services.Role.AssignRole(c.UserContext(), &req)
	if err != nil {
		h.logger.Error("Failed to assign role", "error", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "Failed to assign role",
		})
	}
	
	return c.JSON(fiber.Map{
		"message": "Role assigned successfully",
	})
}

// GetUserRoles handles GET /permissions/user/:userId/roles
func (h *Handlers) GetUserRoles(c fiber.Ctx) error {
	userID := c.Params("userId")
	if userID == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "User ID is required",
		})
	}
	
	roles, err := h.services.Role.GetUserRoles(c.UserContext(), userID)
	if err != nil {
		h.logger.Error("Failed to get user roles", "user_id", userID, "error", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "Failed to get user roles",
		})
	}
	
	return c.JSON(fiber.Map{
		"user_id": userID,
		"roles":   roles,
	})
}

// Helper methods

func (h *Handlers) extractTenantID(context map[string]interface{}) string {
	if context == nil {
		return ""
	}
	
	if tenantID, ok := context["tenant_id"].(string); ok {
		return tenantID
	}
	
	return ""
}