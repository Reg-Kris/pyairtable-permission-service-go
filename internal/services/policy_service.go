package services

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"

	"github.com/pyairtable/permission-service/internal/models"
	"github.com/pyairtable/permission-service/internal/repositories"
)

type PolicyServiceInterface interface {
	CreatePolicyRule(ctx context.Context, rule *models.PolicyRule) error
	GetPolicyRules(ctx context.Context, tenantID string) ([]models.PolicyRule, error)
	EvaluatePolicy(ctx context.Context, userID string, resourceType models.ResourceType, resourceID string, action models.Action, context *models.PolicyEvaluationContext) (bool, string, error)
	UpdatePolicyRule(ctx context.Context, rule *models.PolicyRule) error
	DeletePolicyRule(ctx context.Context, id uint) error
	ActivatePolicyRule(ctx context.Context, id uint) error
	DeactivatePolicyRule(ctx context.Context, id uint) error
}

type policyService struct {
	repos  *repositories.Repositories
	logger *slog.Logger
}

func NewPolicyService(repos *repositories.Repositories, logger *slog.Logger) PolicyServiceInterface {
	return &policyService{
		repos:  repos,
		logger: logger,
	}
}

func (s *policyService) CreatePolicyRule(ctx context.Context, rule *models.PolicyRule) error {
	// Validate the condition JSON
	if err := s.validateConditionJSON(rule.Condition); err != nil {
		return fmt.Errorf("invalid condition JSON: %w", err)
	}
	
	// Validate effect
	if rule.Effect != "allow" && rule.Effect != "deny" {
		return fmt.Errorf("effect must be 'allow' or 'deny'")
	}
	
	return s.repos.PolicyRule.CreatePolicyRule(ctx, rule)
}

func (s *policyService) GetPolicyRules(ctx context.Context, tenantID string) ([]models.PolicyRule, error) {
	return s.repos.PolicyRule.GetPolicyRules(ctx, tenantID)
}

func (s *policyService) EvaluatePolicy(ctx context.Context, userID string, resourceType models.ResourceType, resourceID string, action models.Action, evalContext *models.PolicyEvaluationContext) (bool, string, error) {
	// Get applicable policy rules
	rules, err := s.repos.PolicyRule.GetPolicyRulesForResource(ctx, resourceType, action, evalContext.TenantID)
	if err != nil {
		return false, "", err
	}
	
	if len(rules) == 0 {
		return false, "No policy rules found", nil
	}
	
	// Evaluate rules in priority order (highest first)
	for _, rule := range rules {
		match, err := s.evaluateCondition(rule.Condition, evalContext)
		if err != nil {
			s.logger.Error("Error evaluating policy condition", 
				"rule_id", rule.ID, 
				"rule_name", rule.Name, 
				"error", err)
			continue
		}
		
		if match {
			allowed := rule.Effect == "allow"
			reason := fmt.Sprintf("Policy rule '%s' (priority %d): %s", rule.Name, rule.Priority, rule.Effect)
			return allowed, reason, nil
		}
	}
	
	return false, "No matching policy rules", nil
}

func (s *policyService) UpdatePolicyRule(ctx context.Context, rule *models.PolicyRule) error {
	// Validate the condition JSON
	if err := s.validateConditionJSON(rule.Condition); err != nil {
		return fmt.Errorf("invalid condition JSON: %w", err)
	}
	
	// Validate effect
	if rule.Effect != "allow" && rule.Effect != "deny" {
		return fmt.Errorf("effect must be 'allow' or 'deny'")
	}
	
	return s.repos.PolicyRule.UpdatePolicyRule(ctx, rule)
}

func (s *policyService) DeletePolicyRule(ctx context.Context, id uint) error {
	return s.repos.PolicyRule.DeletePolicyRule(ctx, id)
}

func (s *policyService) ActivatePolicyRule(ctx context.Context, id uint) error {
	return s.repos.PolicyRule.ActivatePolicyRule(ctx, id)
}

func (s *policyService) DeactivatePolicyRule(ctx context.Context, id uint) error {
	return s.repos.PolicyRule.DeactivatePolicyRule(ctx, id)
}

// Helper methods

func (s *policyService) validateConditionJSON(condition string) error {
	var conditionMap map[string]interface{}
	return json.Unmarshal([]byte(condition), &conditionMap)
}

func (s *policyService) evaluateCondition(conditionJSON string, context *models.PolicyEvaluationContext) (bool, error) {
	var condition map[string]interface{}
	if err := json.Unmarshal([]byte(conditionJSON), &condition); err != nil {
		return false, err
	}
	
	return s.evaluateConditionMap(condition, context)
}

func (s *policyService) evaluateConditionMap(condition map[string]interface{}, context *models.PolicyEvaluationContext) (bool, error) {
	// Handle logical operators
	if andConditions, ok := condition["and"].([]interface{}); ok {
		for _, cond := range andConditions {
			if condMap, ok := cond.(map[string]interface{}); ok {
				match, err := s.evaluateConditionMap(condMap, context)
				if err != nil {
					return false, err
				}
				if !match {
					return false, nil
				}
			}
		}
		return true, nil
	}
	
	if orConditions, ok := condition["or"].([]interface{}); ok {
		for _, cond := range orConditions {
			if condMap, ok := cond.(map[string]interface{}); ok {
				match, err := s.evaluateConditionMap(condMap, context)
				if err != nil {
					return false, err
				}
				if match {
					return true, nil
				}
			}
		}
		return false, nil
	}
	
	if notCondition, ok := condition["not"].(map[string]interface{}); ok {
		match, err := s.evaluateConditionMap(notCondition, context)
		if err != nil {
			return false, err
		}
		return !match, nil
	}
	
	// Handle field comparisons
	if field, ok := condition["field"].(string); ok {
		operator, opOk := condition["operator"].(string)
		value := condition["value"]
		
		if !opOk {
			return false, fmt.Errorf("missing operator in condition")
		}
		
		contextValue := s.getContextValue(field, context)
		return s.compareValues(contextValue, operator, value)
	}
	
	return false, fmt.Errorf("invalid condition format")
}

func (s *policyService) getContextValue(field string, context *models.PolicyEvaluationContext) interface{} {
	switch field {
	case "user_id":
		return context.UserID
	case "tenant_id":
		return context.TenantID
	case "workspace_id":
		return context.WorkspaceID
	case "time":
		return context.Time
	case "ip_address":
		return context.IPAddress
	case "user_agent":
		return context.UserAgent
	default:
		if strings.HasPrefix(field, "custom.") {
			customField := strings.TrimPrefix(field, "custom.")
			if context.Custom != nil {
				return context.Custom[customField]
			}
		}
		return nil
	}
}

func (s *policyService) compareValues(contextValue interface{}, operator string, conditionValue interface{}) (bool, error) {
	switch operator {
	case "eq", "equals":
		return contextValue == conditionValue, nil
	case "ne", "not_equals":
		return contextValue != conditionValue, nil
	case "in":
		if list, ok := conditionValue.([]interface{}); ok {
			for _, item := range list {
				if contextValue == item {
					return true, nil
				}
			}
			return false, nil
		}
		return false, fmt.Errorf("'in' operator requires array value")
	case "not_in":
		if list, ok := conditionValue.([]interface{}); ok {
			for _, item := range list {
				if contextValue == item {
					return false, nil
				}
			}
			return true, nil
		}
		return false, fmt.Errorf("'not_in' operator requires array value")
	case "contains":
		if str, ok := contextValue.(string); ok {
			if substr, ok := conditionValue.(string); ok {
				return strings.Contains(str, substr), nil
			}
		}
		return false, nil
	case "starts_with":
		if str, ok := contextValue.(string); ok {
			if prefix, ok := conditionValue.(string); ok {
				return strings.HasPrefix(str, prefix), nil
			}
		}
		return false, nil
	case "ends_with":
		if str, ok := contextValue.(string); ok {
			if suffix, ok := conditionValue.(string); ok {
				return strings.HasSuffix(str, suffix), nil
			}
		}
		return false, nil
	case "exists":
		return contextValue != nil, nil
	case "not_exists":
		return contextValue == nil, nil
	default:
		return false, fmt.Errorf("unsupported operator: %s", operator)
	}
}