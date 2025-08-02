package services

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/pyairtable/permission-service/internal/models"
	"github.com/pyairtable/permission-service/internal/repositories"
)

type AuditServiceInterface interface {
	LogPermissionChange(ctx context.Context, userID string, resourceType models.ResourceType, resourceID string, action models.Action, operation string, oldValue, newValue interface{}, performedBy, ipAddress, userAgent, tenantID string) error
	GetUserAuditLogs(ctx context.Context, userID string, limit, offset int) ([]models.PermissionAuditLog, error)
	GetResourceAuditLogs(ctx context.Context, resourceType models.ResourceType, resourceID string, limit, offset int) ([]models.PermissionAuditLog, error)
	GetTenantAuditLogs(ctx context.Context, tenantID string, limit, offset int) ([]models.PermissionAuditLog, error)
	GetAuditLogsByDateRange(ctx context.Context, tenantID string, startDate, endDate time.Time, limit, offset int) ([]models.PermissionAuditLog, error)
	CleanOldAuditLogs(ctx context.Context, olderThan time.Time) (int64, error)
}

type auditService struct {
	repos  *repositories.Repositories
	logger *slog.Logger
}

func NewAuditService(repos *repositories.Repositories, logger *slog.Logger) AuditServiceInterface {
	return &auditService{
		repos:  repos,
		logger: logger,
	}
}

func (s *auditService) LogPermissionChange(ctx context.Context, userID string, resourceType models.ResourceType, resourceID string, action models.Action, operation string, oldValue, newValue interface{}, performedBy, ipAddress, userAgent, tenantID string) error {
	var oldValueJSON, newValueJSON string
	
	if oldValue != nil {
		if data, err := json.Marshal(oldValue); err == nil {
			oldValueJSON = string(data)
		}
	}
	
	if newValue != nil {
		if data, err := json.Marshal(newValue); err == nil {
			newValueJSON = string(data)
		}
	}
	
	auditLog := &models.PermissionAuditLog{
		UserID:       userID,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Action:       action,
		Operation:    operation,
		OldValue:     oldValueJSON,
		NewValue:     newValueJSON,
		PerformedBy:  performedBy,
		IPAddress:    ipAddress,
		UserAgent:    userAgent,
		TenantID:     tenantID,
	}
	
	err := s.repos.AuditLog.CreateAuditLog(ctx, auditLog)
	if err != nil {
		s.logger.Error("Failed to create audit log", 
			"user_id", userID,
			"resource_type", resourceType,
			"resource_id", resourceID,
			"operation", operation,
			"error", err)
		return err
	}
	
	s.logger.Info("Permission change logged", 
		"user_id", userID,
		"resource_type", resourceType,
		"resource_id", resourceID,
		"action", action,
		"operation", operation,
		"performed_by", performedBy)
	
	return nil
}

func (s *auditService) GetUserAuditLogs(ctx context.Context, userID string, limit, offset int) ([]models.PermissionAuditLog, error) {
	if limit <= 0 {
		limit = 50 // Default limit
	}
	if limit > 1000 {
		limit = 1000 // Max limit
	}
	
	return s.repos.AuditLog.GetAuditLogs(ctx, userID, limit, offset)
}

func (s *auditService) GetResourceAuditLogs(ctx context.Context, resourceType models.ResourceType, resourceID string, limit, offset int) ([]models.PermissionAuditLog, error) {
	if limit <= 0 {
		limit = 50 // Default limit
	}
	if limit > 1000 {
		limit = 1000 // Max limit
	}
	
	return s.repos.AuditLog.GetResourceAuditLogs(ctx, resourceType, resourceID, limit, offset)
}

func (s *auditService) GetTenantAuditLogs(ctx context.Context, tenantID string, limit, offset int) ([]models.PermissionAuditLog, error) {
	if limit <= 0 {
		limit = 50 // Default limit
	}
	if limit > 1000 {
		limit = 1000 // Max limit
	}
	
	return s.repos.AuditLog.GetTenantAuditLogs(ctx, tenantID, limit, offset)
}

func (s *auditService) GetAuditLogsByDateRange(ctx context.Context, tenantID string, startDate, endDate time.Time, limit, offset int) ([]models.PermissionAuditLog, error) {
	if limit <= 0 {
		limit = 50 // Default limit
	}
	if limit > 1000 {
		limit = 1000 // Max limit
	}
	
	return s.repos.AuditLog.GetAuditLogsByDateRange(ctx, tenantID, startDate, endDate, limit, offset)
}

func (s *auditService) CleanOldAuditLogs(ctx context.Context, olderThan time.Time) (int64, error) {
	deletedCount, err := s.repos.AuditLog.CleanOldAuditLogs(ctx, olderThan)
	if err != nil {
		s.logger.Error("Failed to clean old audit logs", "error", err)
		return 0, err
	}
	
	if deletedCount > 0 {
		s.logger.Info("Cleaned old audit logs", "deleted_count", deletedCount, "older_than", olderThan)
	}
	
	return deletedCount, nil
}