package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/cors"
	"github.com/gofiber/fiber/v3/middleware/helmet"
	"github.com/gofiber/fiber/v3/middleware/limiter"
	fiberlogger "github.com/gofiber/fiber/v3/middleware/logger"
	"github.com/gofiber/fiber/v3/middleware/recover"
	"github.com/gofiber/fiber/v3/middleware/requestid"
	"gorm.io/gorm"

	"github.com/pyairtable/permission-service/internal/config"
	"github.com/pyairtable/permission-service/internal/handlers"
	"github.com/pyairtable/permission-service/internal/middleware"
	"github.com/pyairtable/permission-service/internal/models"
	"github.com/pyairtable/permission-service/internal/repositories"
	"github.com/pyairtable/permission-service/internal/services"
	"github.com/pyairtable/permission-service/pkg/database"
	pkglogger "github.com/pyairtable/permission-service/pkg/logger"
	"github.com/pyairtable/permission-service/pkg/metrics"
	pkgredis "github.com/pyairtable/permission-service/pkg/redis"
)


func main() {
	// Load configuration
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}

	// Initialize logger
	logger := pkglogger.New(cfg.LogLevel)

	// Initialize database
	db, err := database.New(cfg.Database)
	if err != nil {
		logger.Error("Failed to connect to database", "error", err)
		os.Exit(1)
	}

	// Run migrations
	if err := runMigrations(db); err != nil {
		logger.Error("Failed to run migrations", "error", err)
		os.Exit(1)
	}

	// Initialize Redis
	redisClient, err := pkgredis.New(cfg.Redis)
	if err != nil {
		logger.Error("Failed to connect to Redis", "error", err)
		os.Exit(1)
	}

	// Initialize metrics
	metricsRegistry := metrics.NewRegistry()

	// Initialize repositories
	repos := repositories.New(db, redisClient)

	// Initialize services
	svcs := services.New(repos, cfg, logger, redisClient)

	// Initialize handlers
	handlers := handlers.New(svcs, logger)

	// Create Fiber app
	app := fiber.New(fiber.Config{
		ErrorHandler: middleware.ErrorHandler(logger),
		ReadTimeout:  time.Second * 30,
		WriteTimeout: time.Second * 30,
		IdleTimeout:  time.Second * 60,
	})

	// Middleware
	app.Use(recover.New())
	app.Use(requestid.New())
	app.Use(fiberlogger.New(fiberlogger.Config{
		Format: "[${time}] ${status} - ${method} ${path} - ${latency}\n",
	}))
	app.Use(helmet.New())
	app.Use(cors.New(cors.Config{
		AllowOrigins:     strings.Join(cfg.CORS.GetAllowedOrigins(), ","),
		AllowMethods:     "GET,POST,PUT,DELETE,OPTIONS",
		AllowHeaders:     "Origin,Content-Type,Accept,Authorization",
		AllowCredentials: true,
	}))

	// Rate limiting
	app.Use(limiter.New(limiter.Config{
		Max:        100,
		Expiration: time.Minute,
	}))

	// Metrics middleware
	app.Use(middleware.Metrics(metricsRegistry))

	// Routes
	setupRoutes(app, handlers, cfg)

	// Health check endpoint
	app.Get("/health", func(c fiber.Ctx) error {
		return c.JSON(fiber.Map{
			"status":    "healthy",
			"service":   "permission-service",
			"timestamp": time.Now(),
		})
	})

	// Metrics endpoint - simplified for compatibility
	app.Get("/metrics", func(c fiber.Ctx) error {
		// TODO: Implement proper Prometheus metrics endpoint
		// For now, return a basic metrics response
		return c.SendString("# TYPE http_requests_total counter\nhttp_requests_total 0\n")
	})

	// Graceful shutdown
	go func() {
		sigterm := make(chan os.Signal, 1)
		signal.Notify(sigterm, syscall.SIGINT, syscall.SIGTERM)
		<-sigterm

		logger.Info("Shutting down server...")

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		err := app.ShutdownWithContext(ctx)
		if err != nil {
			logger.Error("Server shutdown error", "error", err)
		}
	}()

	// Start server
	port := fmt.Sprintf(":%s", cfg.Server.Port)
	logger.Info("Starting permission-service server", "port", port)

	if err := app.Listen(port); err != nil {
		logger.Error("Server startup error", "error", err)
		os.Exit(1)
	}
}

func setupRoutes(app *fiber.App, h *handlers.Handlers, cfg *config.Config) {
	// Public health check routes
	app.Get("/ping", h.Ping)
	app.Get("/health", h.Health)
	
	api := app.Group("/api/v1")

	// JWT middleware for protected routes
	protected := api.Use(middleware.JWT(cfg.JWT.Secret))

	// Permission check endpoints (high performance, frequently called)
	permissions := protected.Group("/permissions")
	permissions.Post("/check", h.CheckPermission)
	permissions.Post("/bulk-check", h.CheckPermissions)
	
	// User permission endpoints
	permissions.Get("/user/:userId", h.GetUserPermissions)
	permissions.Get("/user/:userId/roles", h.GetUserRoles)
	
	// Permission management endpoints
	permissions.Post("/grant", h.GrantPermission)
	permissions.Post("/revoke", h.RevokePermission)
	
	// Resource permission endpoints
	permissions.Get("/resource/:resourceId", h.GetResourcePermissions)
	
	// Role management endpoints
	permissions.Get("/roles", h.GetRoles)
	permissions.Post("/roles", h.CreateRole)
	permissions.Post("/roles/:roleId/assign", h.AssignRole)
}

func runMigrations(db *gorm.DB) error {
	return db.AutoMigrate(
		&models.Permission{},
		&models.Role{},
		&models.RolePermission{},
		&models.UserRole{},
		&models.PolicyRule{},
		&models.PermissionAuditLog{},
	)
}