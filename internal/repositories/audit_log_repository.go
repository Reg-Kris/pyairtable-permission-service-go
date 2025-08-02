package repositories

import (
	"context"
	"time"

	"gorm.io/gorm"
	
	"github.com/pyairtable/permission-service/internal/models"
)

type AuditLogRepositoryInterface interface {
	CreateAuditLog(ctx context.Context, log *models.PermissionAuditLog) error
	GetAuditLogs(ctx context.Context, userID string, limit int, offset int) ([]models.PermissionAuditLog, error)
	GetResourceAuditLogs(ctx context.Context, resourceType models.ResourceType, resourceID string, limit int, offset int) ([]models.PermissionAuditLog, error)
	GetTenantAuditLogs(ctx context.Context, tenantID string, limit int, offset int) ([]models.PermissionAuditLog, error)
	GetAuditLogsByDateRange(ctx context.Context, tenantID string, startDate, endDate time.Time, limit int, offset int) ([]models.PermissionAuditLog, error)
	GetAuditLogsByOperation(ctx context.Context, operation string, tenantID string, limit int, offset int) ([]models.PermissionAuditLog, error)
	CleanOldAuditLogs(ctx context.Context, olderThan time.Time) (int64, error)
}

type auditLogRepository struct {
	db *gorm.DB
}

func NewAuditLogRepository(db *gorm.DB) AuditLogRepositoryInterface {
	return &auditLogRepository{db: db}
}

func (r *auditLogRepository) CreateAuditLog(ctx context.Context, log *models.PermissionAuditLog) error {
	return r.db.WithContext(ctx).Create(log).Error
}

func (r *auditLogRepository) GetAuditLogs(ctx context.Context, userID string, limit int, offset int) ([]models.PermissionAuditLog, error) {
	var logs []models.PermissionAuditLog
	
	query := r.db.WithContext(ctx).Where("user_id = ?", userID).
		Order("created_at DESC").
		Limit(limit).
		Offset(offset)
	
	err := query.Find(&logs).Error
	return logs, err
}

func (r *auditLogRepository) GetResourceAuditLogs(ctx context.Context, resourceType models.ResourceType, resourceID string, limit int, offset int) ([]models.PermissionAuditLog, error) {
	var logs []models.PermissionAuditLog
	
	query := r.db.WithContext(ctx).Where("resource_type = ? AND resource_id = ?", resourceType, resourceID).
		Order("created_at DESC").
		Limit(limit).
		Offset(offset)
	
	err := query.Find(&logs).Error
	return logs, err
}

func (r *auditLogRepository) GetTenantAuditLogs(ctx context.Context, tenantID string, limit int, offset int) ([]models.PermissionAuditLog, error) {
	var logs []models.PermissionAuditLog
	
	query := r.db.WithContext(ctx).Where("tenant_id = ?", tenantID).
		Order("created_at DESC").
		Limit(limit).
		Offset(offset)
	
	err := query.Find(&logs).Error
	return logs, err
}

func (r *auditLogRepository) GetAuditLogsByDateRange(ctx context.Context, tenantID string, startDate, endDate time.Time, limit int, offset int) ([]models.PermissionAuditLog, error) {
	var logs []models.PermissionAuditLog
	
	query := r.db.WithContext(ctx).Where("tenant_id = ? AND created_at BETWEEN ? AND ?", tenantID, startDate, endDate).
		Order("created_at DESC").
		Limit(limit).
		Offset(offset)
	
	err := query.Find(&logs).Error
	return logs, err
}

func (r *auditLogRepository) GetAuditLogsByOperation(ctx context.Context, operation string, tenantID string, limit int, offset int) ([]models.PermissionAuditLog, error) {
	var logs []models.PermissionAuditLog
	
	query := r.db.WithContext(ctx).Where("operation = ? AND tenant_id = ?", operation, tenantID).
		Order("created_at DESC").
		Limit(limit).
		Offset(offset)
	
	err := query.Find(&logs).Error
	return logs, err
}

func (r *auditLogRepository) CleanOldAuditLogs(ctx context.Context, olderThan time.Time) (int64, error) {
	result := r.db.WithContext(ctx).Where("created_at < ?", olderThan).Delete(&models.PermissionAuditLog{})
	return result.RowsAffected, result.Error
}