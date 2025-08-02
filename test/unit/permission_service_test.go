package unit

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"log/slog"
	"os"
	
	"github.com/pyairtable/permission-service/internal/models"
	"github.com/pyairtable/permission-service/internal/repositories"
	"github.com/pyairtable/permission-service/internal/services"
)

// Mock repository interfaces
type MockPermissionRepository struct {
	mock.Mock
}

func (m *MockPermissionRepository) CheckPermission(ctx context.Context, userID string, resourceType models.ResourceType, resourceID string, action models.Action) (*models.Permission, error) {
	args := m.Called(ctx, userID, resourceType, resourceID, action)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*models.Permission), args.Error(1)
}

func (m *MockPermissionRepository) CheckPermissions(ctx context.Context, userID string, checks []models.PermissionCheckItem) ([]*models.Permission, error) {
	args := m.Called(ctx, userID, checks)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).([]*models.Permission), args.Error(1)
}

func (m *MockPermissionRepository) GetUserPermissions(ctx context.Context, userID string) ([]models.Permission, error) {
	args := m.Called(ctx, userID)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).([]models.Permission), args.Error(1)
}

func (m *MockPermissionRepository) GetResourcePermissions(ctx context.Context, resourceType models.ResourceType, resourceID string) ([]models.Permission, error) {
	args := m.Called(ctx, resourceType, resourceID)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).([]models.Permission), args.Error(1)
}

func (m *MockPermissionRepository) GrantPermission(ctx context.Context, permission *models.Permission) error {
	args := m.Called(ctx, permission)
	return args.Error(0)
}

func (m *MockPermissionRepository) RevokePermission(ctx context.Context, userID string, resourceType models.ResourceType, resourceID string, action models.Action) error {
	args := m.Called(ctx, userID, resourceType, resourceID, action)
	return args.Error(0)
}

func (m *MockPermissionRepository) RevokeAllUserPermissions(ctx context.Context, userID string) error {
	args := m.Called(ctx, userID)
	return args.Error(0)
}

func (m *MockPermissionRepository) RevokeAllResourcePermissions(ctx context.Context, resourceType models.ResourceType, resourceID string) error {
	args := m.Called(ctx, resourceType, resourceID)
	return args.Error(0)
}

func (m *MockPermissionRepository) GetEffectivePermissions(ctx context.Context, userID string, resourceType models.ResourceType, resourceID string) ([]models.Permission, error) {
	args := m.Called(ctx, userID, resourceType, resourceID)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).([]models.Permission), args.Error(1)
}

func (m *MockPermissionRepository) CleanExpiredPermissions(ctx context.Context) (int64, error) {
	args := m.Called(ctx)
	return args.Get(0).(int64), args.Error(1)
}

// Mock repositories struct
type MockRepositories struct {
	Permission *MockPermissionRepository
}

func setupPermissionServiceTest() (*services.PermissionServiceInterface, *MockRepositories, context.Context) {
	mockPermRepo := &MockPermissionRepository{}
	mockRepos := &MockRepositories{
		Permission: mockPermRepo,
	}
	
	repos := &repositories.Repositories{
		Permission: mockPermRepo,
	}
	
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelError}))
	
	// Use in-memory Redis for testing
	redisClient := redis.NewClient(&redis.Options{
		Addr: "localhost:6379",
		DB:   1, // Use different DB for tests
	})
	
	service := services.NewPermissionService(repos, logger, redisClient)
	ctx := context.Background()
	
	return &service, mockRepos, ctx
}

func TestPermissionService_CheckPermission_DirectPermission(t *testing.T) {
	service, mocks, ctx := setupPermissionServiceTest()
	
	// Test data
	userID := "user123"
	resourceType := models.ResourceTypeTable
	resourceID := "table456"
	action := models.ActionRead
	
	expectedPermission := &models.Permission{
		UserID:       userID,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Action:       action,
		Granted:      true,
	}
	
	// Mock expectations
	mocks.Permission.On("CheckPermission", ctx, userID, resourceType, resourceID, action).Return(expectedPermission, nil)
	
	// Execute
	req := &models.PermissionCheckRequest{
		UserID:       userID,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Action:       action,
	}
	
	response, err := (*service).CheckPermission(ctx, req)
	
	// Assert
	assert.NoError(t, err)
	assert.NotNil(t, response)
	assert.True(t, response.Allowed)
	assert.Equal(t, "Direct permission", response.Reason)
	assert.False(t, response.CacheHit) // First call shouldn't be cache hit
	
	// Verify mock calls
	mocks.Permission.AssertExpectations(t)
}

func TestPermissionService_CheckPermission_Denied(t *testing.T) {
	service, mocks, ctx := setupPermissionServiceTest()
	
	// Test data
	userID := "user123"
	resourceType := models.ResourceTypeTable
	resourceID := "table456"
	action := models.ActionDelete
	
	// Mock expectations - no direct permission found
	mocks.Permission.On("CheckPermission", ctx, userID, resourceType, resourceID, action).Return(nil, nil)
	
	// Execute
	req := &models.PermissionCheckRequest{
		UserID:       userID,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Action:       action,
	}
	
	response, err := (*service).CheckPermission(ctx, req)
	
	// Assert
	assert.NoError(t, err)
	assert.NotNil(t, response)
	assert.False(t, response.Allowed)
	assert.Contains(t, response.Reason, "No matching permission found")
	
	// Verify mock calls
	mocks.Permission.AssertExpectations(t)
}

func TestPermissionService_CheckPermissions_Bulk(t *testing.T) {
	service, mocks, ctx := setupPermissionServiceTest()
	
	// Test data
	userID := "user123"
	checks := []models.PermissionCheckItem{
		{ResourceType: models.ResourceTypeTable, ResourceID: "table1", Action: models.ActionRead},
		{ResourceType: models.ResourceTypeTable, ResourceID: "table2", Action: models.ActionWrite},
	}
	
	expectedPermissions := []*models.Permission{
		{
			UserID:       userID,
			ResourceType: models.ResourceTypeTable,
			ResourceID:   "table1",
			Action:       models.ActionRead,
			Granted:      true,
		},
	}
	
	// Mock expectations
	mocks.Permission.On("CheckPermissions", ctx, userID, checks).Return(expectedPermissions, nil)
	
	// Execute
	req := &models.BulkPermissionCheckRequest{
		UserID: userID,
		Checks: checks,
	}
	
	response, err := (*service).CheckPermissions(ctx, req)
	
	// Assert
	assert.NoError(t, err)
	assert.NotNil(t, response)
	assert.Len(t, response.Results, 2)
	
	// First result should be allowed
	assert.True(t, response.Results[0].Allowed)
	assert.Equal(t, "Direct permission", response.Results[0].Reason)
	
	// Second result should be denied (not in mock return)
	assert.False(t, response.Results[1].Allowed)
	
	// Verify mock calls
	mocks.Permission.AssertExpectations(t)
}

func TestPermissionService_GetUserPermissions(t *testing.T) {
	service, mocks, ctx := setupPermissionServiceTest()
	
	// Test data
	userID := "user123"
	
	expectedPermissions := []models.Permission{
		{
			BaseModel:    models.BaseModel{ID: 1, CreatedAt: time.Now()},
			UserID:       userID,
			ResourceType: models.ResourceTypeTable,
			ResourceID:   "table1",
			Action:       models.ActionRead,
			Granted:      true,
			GrantedBy:    "admin",
		},
	}
	
	// Mock expectations
	mocks.Permission.On("GetUserPermissions", ctx, userID).Return(expectedPermissions, nil)
	
	// Execute
	response, err := (*service).GetUserPermissions(ctx, userID)
	
	// Assert
	assert.NoError(t, err)
	assert.NotNil(t, response)
	assert.Equal(t, userID, response.UserID)
	assert.Len(t, response.Permissions, 1)
	assert.Equal(t, uint(1), response.Permissions[0].ID)
	assert.True(t, response.Permissions[0].Granted)
	
	// Verify mock calls
	mocks.Permission.AssertExpectations(t)
}

func TestPermissionService_GrantPermission(t *testing.T) {
	service, mocks, ctx := setupPermissionServiceTest()
	
	// Test data
	req := &models.GrantPermissionRequest{
		UserID:       "user123",
		ResourceType: models.ResourceTypeTable,
		ResourceID:   "table456",
		Action:       models.ActionRead,
		GrantedBy:    "admin",
	}
	
	// Mock expectations
	mocks.Permission.On("GrantPermission", ctx, mock.MatchedBy(func(p *models.Permission) bool {
		return p.UserID == req.UserID &&
			p.ResourceType == req.ResourceType &&
			p.ResourceID == req.ResourceID &&
			p.Action == req.Action &&
			p.Granted == true &&
			p.GrantedBy == req.GrantedBy
	})).Return(nil)
	
	// Execute
	err := (*service).GrantPermission(ctx, req)
	
	// Assert
	assert.NoError(t, err)
	
	// Verify mock calls
	mocks.Permission.AssertExpectations(t)
}

func TestPermissionService_RevokePermission(t *testing.T) {
	service, mocks, ctx := setupPermissionServiceTest()
	
	// Test data
	req := &models.RevokePermissionRequest{
		UserID:       "user123",
		ResourceType: models.ResourceTypeTable,
		ResourceID:   "table456",
		Action:       models.ActionRead,
		RevokedBy:    "admin",
	}
	
	// Mock expectations
	mocks.Permission.On("RevokePermission", ctx, req.UserID, req.ResourceType, req.ResourceID, req.Action).Return(nil)
	
	// Execute
	err := (*service).RevokePermission(ctx, req)
	
	// Assert
	assert.NoError(t, err)
	
	// Verify mock calls
	mocks.Permission.AssertExpectations(t)
}

// Benchmark tests
func BenchmarkPermissionService_CheckPermission(b *testing.B) {
	service, mocks, ctx := setupPermissionServiceTest()
	
	// Setup mock
	userID := "user123"
	resourceType := models.ResourceTypeTable
	resourceID := "table456"
	action := models.ActionRead
	
	expectedPermission := &models.Permission{
		UserID:       userID,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Action:       action,
		Granted:      true,
	}
	
	mocks.Permission.On("CheckPermission", mock.Anything, userID, resourceType, resourceID, action).Return(expectedPermission, nil)
	
	req := &models.PermissionCheckRequest{
		UserID:       userID,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Action:       action,
	}
	
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, err := (*service).CheckPermission(ctx, req)
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkPermissionService_CheckPermissions_Bulk(b *testing.B) {
	service, mocks, ctx := setupPermissionServiceTest()
	
	// Setup bulk check data
	userID := "user123"
	checks := make([]models.PermissionCheckItem, 10)
	for i := 0; i < 10; i++ {
		checks[i] = models.PermissionCheckItem{
			ResourceType: models.ResourceTypeTable,
			ResourceID:   fmt.Sprintf("table%d", i),
			Action:       models.ActionRead,
		}
	}
	
	// Setup mocks
	expectedPermissions := make([]*models.Permission, 5) // Half allowed
	for i := 0; i < 5; i++ {
		expectedPermissions[i] = &models.Permission{
			UserID:       userID,
			ResourceType: models.ResourceTypeTable,
			ResourceID:   fmt.Sprintf("table%d", i),
			Action:       models.ActionRead,
			Granted:      true,
		}
	}
	
	mocks.Permission.On("CheckPermissions", mock.Anything, userID, checks).Return(expectedPermissions, nil)
	
	req := &models.BulkPermissionCheckRequest{
		UserID: userID,
		Checks: checks,
	}
	
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, err := (*service).CheckPermissions(ctx, req)
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}