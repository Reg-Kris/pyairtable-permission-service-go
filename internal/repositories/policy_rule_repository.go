package repositories

import (
	"context"

	"gorm.io/gorm"
	
	"github.com/pyairtable/permission-service/internal/models"
)

type PolicyRuleRepositoryInterface interface {
	CreatePolicyRule(ctx context.Context, rule *models.PolicyRule) error
	GetPolicyRule(ctx context.Context, id uint) (*models.PolicyRule, error)
	GetPolicyRules(ctx context.Context, tenantID string) ([]models.PolicyRule, error)
	GetActivePolicyRules(ctx context.Context, tenantID string) ([]models.PolicyRule, error)
	GetPolicyRulesForResource(ctx context.Context, resourceType models.ResourceType, action models.Action, tenantID string) ([]models.PolicyRule, error)
	UpdatePolicyRule(ctx context.Context, rule *models.PolicyRule) error
	DeletePolicyRule(ctx context.Context, id uint) error
	ActivatePolicyRule(ctx context.Context, id uint) error
	DeactivatePolicyRule(ctx context.Context, id uint) error
}

type policyRuleRepository struct {
	db *gorm.DB
}

func NewPolicyRuleRepository(db *gorm.DB) PolicyRuleRepositoryInterface {
	return &policyRuleRepository{db: db}
}

func (r *policyRuleRepository) CreatePolicyRule(ctx context.Context, rule *models.PolicyRule) error {
	return r.db.WithContext(ctx).Create(rule).Error
}

func (r *policyRuleRepository) GetPolicyRule(ctx context.Context, id uint) (*models.PolicyRule, error) {
	var rule models.PolicyRule
	err := r.db.WithContext(ctx).First(&rule, id).Error
	if err != nil {
		return nil, err
	}
	return &rule, nil
}

func (r *policyRuleRepository) GetPolicyRules(ctx context.Context, tenantID string) ([]models.PolicyRule, error) {
	var rules []models.PolicyRule
	query := r.db.WithContext(ctx)
	
	if tenantID != "" {
		query = query.Where("tenant_id = ? OR tenant_id IS NULL", tenantID)
	} else {
		query = query.Where("tenant_id IS NULL")
	}
	
	err := query.Order("priority DESC, name").Find(&rules).Error
	return rules, err
}

func (r *policyRuleRepository) GetActivePolicyRules(ctx context.Context, tenantID string) ([]models.PolicyRule, error) {
	var rules []models.PolicyRule
	query := r.db.WithContext(ctx).Where("is_active = ?", true)
	
	if tenantID != "" {
		query = query.Where("tenant_id = ? OR tenant_id IS NULL", tenantID)
	} else {
		query = query.Where("tenant_id IS NULL")
	}
	
	err := query.Order("priority DESC, name").Find(&rules).Error
	return rules, err
}

func (r *policyRuleRepository) GetPolicyRulesForResource(ctx context.Context, resourceType models.ResourceType, action models.Action, tenantID string) ([]models.PolicyRule, error) {
	var rules []models.PolicyRule
	query := r.db.WithContext(ctx).Where(
		"is_active = ? AND resource_type = ? AND action = ?",
		true, resourceType, action,
	)
	
	if tenantID != "" {
		query = query.Where("tenant_id = ? OR tenant_id IS NULL", tenantID)
	} else {
		query = query.Where("tenant_id IS NULL")
	}
	
	err := query.Order("priority DESC, name").Find(&rules).Error
	return rules, err
}

func (r *policyRuleRepository) UpdatePolicyRule(ctx context.Context, rule *models.PolicyRule) error {
	return r.db.WithContext(ctx).Save(rule).Error
}

func (r *policyRuleRepository) DeletePolicyRule(ctx context.Context, id uint) error {
	return r.db.WithContext(ctx).Delete(&models.PolicyRule{}, id).Error
}

func (r *policyRuleRepository) ActivatePolicyRule(ctx context.Context, id uint) error {
	return r.db.WithContext(ctx).Model(&models.PolicyRule{}).Where("id = ?", id).Update("is_active", true).Error
}

func (r *policyRuleRepository) DeactivatePolicyRule(ctx context.Context, id uint) error {
	return r.db.WithContext(ctx).Model(&models.PolicyRule{}).Where("id = ?", id).Update("is_active", false).Error
}