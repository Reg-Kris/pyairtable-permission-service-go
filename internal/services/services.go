package services

import (
	"log/slog"

	"github.com/redis/go-redis/v9"
	
	"github.com/pyairtable/permission-service/internal/config"
	"github.com/pyairtable/permission-service/internal/repositories"
)

type Services struct {
	Permission PermissionServiceInterface
	Role       RoleServiceInterface
	Policy     PolicyServiceInterface
	Audit      AuditServiceInterface
	
	config *config.Config
	logger *slog.Logger
	repos  *repositories.Repositories
}

func New(repos *repositories.Repositories, config *config.Config, logger *slog.Logger, redisClient *redis.Client) *Services {
	return &Services{
		Permission: NewPermissionService(repos, logger, redisClient),
		Role:       NewRoleService(repos, logger),
		Policy:     NewPolicyService(repos, logger),
		Audit:      NewAuditService(repos, logger),
		
		config: config,
		logger: logger,
		repos:  repos,
	}
}