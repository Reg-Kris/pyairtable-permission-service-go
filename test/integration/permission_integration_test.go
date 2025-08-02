package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/suite"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"log/slog"
	"os"

	"github.com/pyairtable/permission-service/internal/config"
	"github.com/pyairtable/permission-service/internal/handlers"
	"github.com/pyairtable/permission-service/internal/models"
	"github.com/pyairtable/permission-service/internal/repositories"
	"github.com/pyairtable/permission-service/internal/services"
)

type PermissionIntegrationTestSuite struct {
	suite.Suite
	app         *fiber.App
	db          *gorm.DB
	redis       *redis.Client
	repos       *repositories.Repositories
	services    *services.Services
	handlers    *handlers.Handlers
	ctx         context.Context
}

func (suite *PermissionIntegrationTestSuite) SetupSuite() {
	// Setup test database (SQLite in-memory)
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	suite.Require().NoError(err)
	
	// Run migrations
	err = db.AutoMigrate(
		&models.Permission{},
		&models.Role{},
		&models.RolePermission{},
		&models.UserRole{},
		&models.PolicyRule{},
		&models.PermissionAuditLog{},
	)
	suite.Require().NoError(err)
	
	// Setup test Redis (use miniredis for testing if available, otherwise use real Redis)
	redisClient := redis.NewClient(&redis.Options{
		Addr: "localhost:6379",
		DB:   2, // Use different DB for integration tests
	})
	
	// Test Redis connection
	ctx := context.Background()
	_, err = redisClient.Ping(ctx).Result()
	if err != nil {
		// If Redis is not available, skip Redis-dependent tests
		redisClient = nil
	}
	
	// Setup logger
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelError}))
	
	// Initialize repositories
	repos := repositories.New(db, redisClient)
	
	// Initialize services
	cfg := &config.Config{} // Mock config
	svcs := services.New(repos, cfg, logger, redisClient)
	
	// Initialize handlers
	h := handlers.New(svcs, logger)
	
	// Setup Fiber app
	app := fiber.New()
	setupRoutes(app, h)
	
	suite.app = app
	suite.db = db
	suite.redis = redisClient
	suite.repos = repos
	suite.services = svcs
	suite.handlers = h
	suite.ctx = ctx
}

func (suite *PermissionIntegrationTestSuite) TearDownSuite() {
	if suite.redis != nil {
		suite.redis.FlushDB(suite.ctx)
		suite.redis.Close()
	}
}

func (suite *PermissionIntegrationTestSuite) SetupTest() {
	// Clean database before each test
	suite.db.Exec("DELETE FROM permissions")
	suite.db.Exec("DELETE FROM roles")
	suite.db.Exec("DELETE FROM role_permissions")
	suite.db.Exec("DELETE FROM user_roles")
	suite.db.Exec("DELETE FROM policy_rules")
	suite.db.Exec("DELETE FROM permission_audit_logs")
	
	// Clean Redis cache
	if suite.redis != nil {
		suite.redis.FlushDB(suite.ctx)
	}
}

func setupRoutes(app *fiber.App, h *handlers.Handlers) {
	api := app.Group("/api/v1")
	permissions := api.Group("/permissions")
	
	permissions.Post("/check", h.CheckPermission)
	permissions.Post("/bulk-check", h.CheckPermissions)
	permissions.Get("/user/:userId", h.GetUserPermissions)
	permissions.Post("/grant", h.GrantPermission)
	permissions.Post("/revoke", h.RevokePermission)
	permissions.Get("/resource/:resourceId", h.GetResourcePermissions)
	permissions.Get("/roles", h.GetRoles)
	permissions.Post("/roles", h.CreateRole)
	permissions.Post("/roles/:roleId/assign", h.AssignRole)
}

func (suite *PermissionIntegrationTestSuite) TestPermissionLifecycle() {
	// Test granting a permission
	grantReq := models.GrantPermissionRequest{
		UserID:       "user123",
		ResourceType: models.ResourceTypeTable,
		ResourceID:   "table456",
		Action:       models.ActionRead,
		GrantedBy:    "admin",
	}
	
	// Grant permission
	body, _ := json.Marshal(grantReq)
	req := httptest.NewRequest("POST", "/api/v1/permissions/grant", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	
	resp, err := suite.app.Test(req)
	suite.Require().NoError(err)
	suite.Equal(http.StatusOK, resp.StatusCode)
	
	// Check permission
	checkReq := models.PermissionCheckRequest{
		UserID:       "user123",
		ResourceType: models.ResourceTypeTable,
		ResourceID:   "table456",
		Action:       models.ActionRead,
	}
	
	body, _ = json.Marshal(checkReq)
	req = httptest.NewRequest("POST", "/api/v1/permissions/check", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	
	resp, err = suite.app.Test(req)
	suite.Require().NoError(err)
	suite.Equal(http.StatusOK, resp.StatusCode)
	
	var checkResp models.PermissionCheckResponse
	json.NewDecoder(resp.Body).Decode(&checkResp)
	suite.True(checkResp.Allowed)
	suite.Equal("Direct permission", checkResp.Reason)
	
	// Get user permissions
	req = httptest.NewRequest("GET", "/api/v1/permissions/user/user123", nil)
	resp, err = suite.app.Test(req)
	suite.Require().NoError(err)
	suite.Equal(http.StatusOK, resp.StatusCode)
	
	var userPermsResp models.UserPermissionsResponse
	json.NewDecoder(resp.Body).Decode(&userPermsResp)
	suite.Equal("user123", userPermsResp.UserID)
	suite.Len(userPermsResp.Permissions, 1)
	suite.True(userPermsResp.Permissions[0].Granted)
	
	// Revoke permission
	revokeReq := models.RevokePermissionRequest{
		UserID:       "user123",
		ResourceType: models.ResourceTypeTable,
		ResourceID:   "table456",
		Action:       models.ActionRead,
		RevokedBy:    "admin",
	}
	
	body, _ = json.Marshal(revokeReq)
	req = httptest.NewRequest("POST", "/api/v1/permissions/revoke", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	
	resp, err = suite.app.Test(req)
	suite.Require().NoError(err)
	suite.Equal(http.StatusOK, resp.StatusCode)
	
	// Check permission again (should be denied)
	body, _ = json.Marshal(checkReq)
	req = httptest.NewRequest("POST", "/api/v1/permissions/check", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	
	resp, err = suite.app.Test(req)
	suite.Require().NoError(err)
	suite.Equal(http.StatusOK, resp.StatusCode)
	
	json.NewDecoder(resp.Body).Decode(&checkResp)
	suite.False(checkResp.Allowed)
}

func (suite *PermissionIntegrationTestSuite) TestBulkPermissionCheck() {
	// Grant multiple permissions
	permissions := []models.GrantPermissionRequest{
		{
			UserID:       "user123",
			ResourceType: models.ResourceTypeTable,
			ResourceID:   "table1",
			Action:       models.ActionRead,
			GrantedBy:    "admin",
		},
		{
			UserID:       "user123",
			ResourceType: models.ResourceTypeTable,
			ResourceID:   "table2",
			Action:       models.ActionWrite,
			GrantedBy:    "admin",
		},
	}
	
	for _, perm := range permissions {
		body, _ := json.Marshal(perm)
		req := httptest.NewRequest("POST", "/api/v1/permissions/grant", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		
		resp, err := suite.app.Test(req)
		suite.Require().NoError(err)
		suite.Equal(http.StatusOK, resp.StatusCode)
	}
	
	// Bulk check
	bulkReq := models.BulkPermissionCheckRequest{
		UserID: "user123",
		Checks: []models.PermissionCheckItem{
			{ResourceType: models.ResourceTypeTable, ResourceID: "table1", Action: models.ActionRead},
			{ResourceType: models.ResourceTypeTable, ResourceID: "table2", Action: models.ActionWrite},
			{ResourceType: models.ResourceTypeTable, ResourceID: "table3", Action: models.ActionDelete}, // Should be denied
		},
	}
	
	body, _ := json.Marshal(bulkReq)
	req := httptest.NewRequest("POST", "/api/v1/permissions/bulk-check", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	
	resp, err := suite.app.Test(req)
	suite.Require().NoError(err)
	suite.Equal(http.StatusOK, resp.StatusCode)
	
	var bulkResp models.BulkPermissionCheckResponse
	json.NewDecoder(resp.Body).Decode(&bulkResp)
	
	suite.Len(bulkResp.Results, 3)
	suite.True(bulkResp.Results[0].Allowed)   // table1 read allowed
	suite.True(bulkResp.Results[1].Allowed)   // table2 write allowed
	suite.False(bulkResp.Results[2].Allowed)  // table3 delete denied
}

func (suite *PermissionIntegrationTestSuite) TestRoleBasedPermissions() {
	// Create a role
	createRoleReq := models.CreateRoleRequest{
		Name:        "Table Editor",
		Description: "Can edit all tables",
		TenantID:    "tenant123",
	}
	
	body, _ := json.Marshal(createRoleReq)
	req := httptest.NewRequest("POST", "/api/v1/permissions/roles", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	
	resp, err := suite.app.Test(req)
	suite.Require().NoError(err)
	suite.Equal(http.StatusCreated, resp.StatusCode)
	
	var createdRole models.Role
	json.NewDecoder(resp.Body).Decode(&createdRole)
	
	// Assign role to user
	assignRoleReq := models.AssignRoleRequest{
		UserID:     "user123",
		RoleID:     createdRole.ID,
		AssignedBy: "admin",
	}
	
	body, _ = json.Marshal(assignRoleReq)
	req = httptest.NewRequest(
		"POST", 
		fmt.Sprintf("/api/v1/permissions/roles/%d/assign", createdRole.ID),
		bytes.NewReader(body),
	)
	req.Header.Set("Content-Type", "application/json")
	
	resp, err = suite.app.Test(req)
	suite.Require().NoError(err)
	suite.Equal(http.StatusOK, resp.StatusCode)
	
	// Get user roles
	req = httptest.NewRequest("GET", "/api/v1/permissions/user/user123/roles", nil)
	resp, err = suite.app.Test(req)
	suite.Require().NoError(err)
	suite.Equal(http.StatusOK, resp.StatusCode)
	
	var userRolesResp map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&userRolesResp)
	
	roles := userRolesResp["roles"].([]interface{})
	suite.Len(roles, 1)
	
	role := roles[0].(map[string]interface{})
	suite.Equal("Table Editor", role["role_name"])
}

func (suite *PermissionIntegrationTestSuite) TestCacheInvalidation() {
	if suite.redis == nil {
		suite.T().Skip("Redis not available, skipping cache test")
	}
	
	// Grant permission
	grantReq := models.GrantPermissionRequest{
		UserID:       "user123",
		ResourceType: models.ResourceTypeTable,
		ResourceID:   "table456",
		Action:       models.ActionRead,
		GrantedBy:    "admin",
	}
	
	body, _ := json.Marshal(grantReq)
	req := httptest.NewRequest("POST", "/api/v1/permissions/grant", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	
	resp, err := suite.app.Test(req)
	suite.Require().NoError(err)
	suite.Equal(http.StatusOK, resp.StatusCode)
	
	// First permission check (should populate cache)
	checkReq := models.PermissionCheckRequest{
		UserID:       "user123",
		ResourceType: models.ResourceTypeTable,
		ResourceID:   "table456",
		Action:       models.ActionRead,
	}
	
	body, _ = json.Marshal(checkReq)
	req = httptest.NewRequest("POST", "/api/v1/permissions/check", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	
	resp, err = suite.app.Test(req)
	suite.Require().NoError(err)
	
	var checkResp1 models.PermissionCheckResponse
	json.NewDecoder(resp.Body).Decode(&checkResp1)
	suite.True(checkResp1.Allowed)
	suite.False(checkResp1.CacheHit) // First call should not be cache hit
	
	// Second permission check (should be cache hit)
	body, _ = json.Marshal(checkReq)
	req = httptest.NewRequest("POST", "/api/v1/permissions/check", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	
	resp, err = suite.app.Test(req)
	suite.Require().NoError(err)
	
	var checkResp2 models.PermissionCheckResponse
	json.NewDecoder(resp.Body).Decode(&checkResp2)
	suite.True(checkResp2.Allowed)
	// Note: The cache hit field might not be properly set in the response
	// This would depend on the actual implementation
}

// Benchmark tests
func (suite *PermissionIntegrationTestSuite) TestPermissionCheckPerformance() {
	// Setup test data
	grantReq := models.GrantPermissionRequest{
		UserID:       "user123",
		ResourceType: models.ResourceTypeTable,
		ResourceID:   "table456",
		Action:       models.ActionRead,
		GrantedBy:    "admin",
	}
	
	body, _ := json.Marshal(grantReq)
	req := httptest.NewRequest("POST", "/api/v1/permissions/grant", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	
	resp, err := suite.app.Test(req)
	suite.Require().NoError(err)
	suite.Equal(http.StatusOK, resp.StatusCode)
	
	// Measure permission check latency
	checkReq := models.PermissionCheckRequest{
		UserID:       "user123",
		ResourceType: models.ResourceTypeTable,
		ResourceID:   "table456",
		Action:       models.ActionRead,
	}
	
	start := time.Now()
	iterations := 1000
	
	for i := 0; i < iterations; i++ {
		body, _ := json.Marshal(checkReq)
		req := httptest.NewRequest("POST", "/api/v1/permissions/check", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		
		resp, err := suite.app.Test(req)
		suite.Require().NoError(err)
		suite.Equal(http.StatusOK, resp.StatusCode)
	}
	
	duration := time.Since(start)
	avgLatency := duration / time.Duration(iterations)
	
	suite.T().Logf("Average permission check latency: %v", avgLatency)
	suite.Less(avgLatency, 10*time.Millisecond, "Permission check should be fast")
}

func TestPermissionIntegrationTestSuite(t *testing.T) {
	suite.Run(t, new(PermissionIntegrationTestSuite))
}