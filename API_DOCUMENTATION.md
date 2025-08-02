# PyAirtable Permission Service API Documentation

## Overview
The PyAirtable Permission Service provides fine-grained access control for all resources in the PyAirtable ecosystem. It supports high-performance permission checks, role-based access control (RBAC), attribute-based access control (ABAC), and comprehensive audit logging.

## Base URL
```
https://api.pyairtable.com/permission-service/api/v1
```

## Authentication
All API endpoints require JWT authentication via the `Authorization` header:
```
Authorization: Bearer <jwt_token>
```

## API Endpoints

### Permission Checks

#### Check Single Permission
**POST** `/permissions/check`

Check if a user has permission to perform an action on a resource.

**Request Body:**
```json
{
  "user_id": "string",
  "resource_type": "tenant|workspace|table|record|view|field",
  "resource_id": "string",
  "action": "read|write|create|update|delete|share|admin",
  "context": {
    "tenant_id": "string",
    "workspace_id": "string",
    "custom": {}
  }
}
```

**Response:**
```json
{
  "allowed": true,
  "reason": "Direct permission",
  "cache_hit": false,
  "checked_at": "2024-01-15T10:30:00Z"
}
```

**Performance:** ~2ms average response time with caching

#### Bulk Permission Check
**POST** `/permissions/bulk-check`

Check multiple permissions in a single request for optimal performance.

**Request Body:**
```json
{
  "user_id": "string",
  "checks": [
    {
      "resource_type": "table",
      "resource_id": "table_123",
      "action": "read"
    },
    {
      "resource_type": "table",
      "resource_id": "table_456",
      "action": "write"
    }
  ],
  "context": {
    "tenant_id": "string"
  }
}
```

**Response:**
```json
{
  "results": [
    {
      "resource_type": "table",
      "resource_id": "table_123",
      "action": "read",
      "allowed": true,
      "reason": "Role permission: Editor"
    },
    {
      "resource_type": "table",
      "resource_id": "table_456",
      "action": "write",
      "allowed": false,
      "reason": "No matching permission found"
    }
  ],
  "cache_hits": 1,
  "checked_at": "2024-01-15T10:30:00Z"
}
```

**Performance:** ~5ms for 10 checks

### Permission Management

#### Grant Permission
**POST** `/permissions/grant`

Grant a specific permission to a user.

**Request Body:**
```json
{
  "user_id": "string",
  "resource_type": "table",
  "resource_id": "table_123",
  "action": "read",
  "granted_by": "admin_user",
  "expires_at": "2024-12-31T23:59:59Z",
  "context": {
    "tenant_id": "tenant_123",
    "workspace_id": "workspace_456"
  }
}
```

**Response:**
```json
{
  "message": "Permission granted successfully"
}
```

#### Revoke Permission
**POST** `/permissions/revoke`

Revoke a specific permission from a user.

**Request Body:**
```json
{
  "user_id": "string",
  "resource_type": "table",
  "resource_id": "table_123",
  "action": "read",
  "revoked_by": "admin_user"
}
```

**Response:**
```json
{
  "message": "Permission revoked successfully"
}
```

### User Permissions

#### Get User Permissions
**GET** `/permissions/user/{userId}`

Get all permissions and roles for a specific user.

**Response:**
```json
{
  "user_id": "user_123",
  "permissions": [
    {
      "id": 1,
      "resource_type": "table",
      "resource_id": "table_123",
      "action": "read",
      "granted": true,
      "granted_by": "admin",
      "expires_at": null,
      "created_at": "2024-01-15T10:00:00Z"
    }
  ],
  "roles": [
    {
      "id": 1,
      "role_id": 5,
      "role_name": "Table Editor",
      "resource_type": "workspace",
      "resource_id": "workspace_123",
      "granted_by": "admin",
      "expires_at": null,
      "created_at": "2024-01-15T09:00:00Z"
    }
  ],
  "retrieved_at": "2024-01-15T10:30:00Z"
}
```

#### Get User Roles
**GET** `/permissions/user/{userId}/roles`

Get all roles assigned to a user.

**Response:**
```json
{
  "user_id": "user_123",
  "roles": [
    {
      "id": 1,
      "role_id": 5,
      "role_name": "Table Editor",
      "resource_type": "workspace",
      "resource_id": "workspace_123",
      "granted_by": "admin",
      "expires_at": null,
      "created_at": "2024-01-15T09:00:00Z"
    }
  ]
}
```

### Resource Permissions

#### Get Resource Permissions
**GET** `/permissions/resource/{resourceId}?resource_type=table`

Get all permissions for a specific resource.

**Query Parameters:**
- `resource_type` (required): The type of resource (tenant, workspace, table, etc.)

**Response:**
```json
{
  "resource_type": "table",
  "resource_id": "table_123",
  "permissions": [
    {
      "id": 1,
      "user_id": "user_123",
      "action": "read",
      "granted": true,
      "granted_by": "admin",
      "expires_at": null,
      "created_at": "2024-01-15T10:00:00Z"
    }
  ],
  "retrieved_at": "2024-01-15T10:30:00Z"
}
```

### Role Management

#### List Roles
**GET** `/permissions/roles?tenant_id=tenant_123`

Get all available roles, optionally filtered by tenant.

**Query Parameters:**
- `tenant_id` (optional): Filter roles by tenant

**Response:**
```json
{
  "roles": [
    {
      "id": 1,
      "name": "Table Editor",
      "description": "Can edit all tables in workspace",
      "is_system": false,
      "tenant_id": "tenant_123",
      "permissions": [
        {
          "id": 1,
          "resource_type": "table",
          "action": "read"
        },
        {
          "id": 2,
          "resource_type": "table",
          "action": "write"
        }
      ],
      "created_at": "2024-01-15T09:00:00Z",
      "updated_at": "2024-01-15T09:00:00Z"
    }
  ]
}
```

#### Create Role
**POST** `/permissions/roles`

Create a new role.

**Request Body:**
```json
{
  "name": "Table Manager",
  "description": "Can manage all aspects of tables",
  "tenant_id": "tenant_123"
}
```

**Response:**
```json
{
  "id": 5,
  "name": "Table Manager",
  "description": "Can manage all aspects of tables",
  "is_system": false,
  "tenant_id": "tenant_123",
  "created_at": "2024-01-15T10:30:00Z",
  "updated_at": "2024-01-15T10:30:00Z"
}
```

#### Assign Role
**POST** `/permissions/roles/{roleId}/assign`

Assign a role to a user.

**Request Body:**
```json
{
  "user_id": "user_123",
  "resource_type": "workspace",
  "resource_id": "workspace_456",
  "assigned_by": "admin",
  "expires_at": "2024-12-31T23:59:59Z"
}
```

**Response:**
```json
{
  "message": "Role assigned successfully"
}
```

### Health & Monitoring

#### Basic Health Check
**GET** `/ping`

Simple health check endpoint.

**Response:**
```json
{
  "status": "ok",
  "service": "permission-service",
  "timestamp": "2024-01-15T10:30:00Z"
}
```

#### Detailed Health Status
**GET** `/health`

Comprehensive health check with dependency status.

**Response:**
```json
{
  "status": "healthy",
  "database_ok": true,
  "redis_ok": true,
  "cache_stats": {
    "hits": 12543,
    "misses": 1234,
    "hit_rate": 0.91,
    "evictions": 45,
    "size": 1048576,
    "collected_at": "2024-01-15T10:30:00Z"
  },
  "checked_at": "2024-01-15T10:30:00Z"
}
```

## Resource Types

| Type | Description | Parent |
|------|-------------|---------|
| `tenant` | Organization level | - |
| `workspace` | Workspace level | tenant |
| `table` | Table level | workspace |
| `record` | Record level | table |
| `view` | View level | table |
| `field` | Field level | table |

## Actions

| Action | Description |
|--------|-------------|
| `read` | View/read access |
| `write` | Modify access (includes create/update) |
| `create` | Create new resources |
| `update` | Update existing resources |
| `delete` | Delete resources |
| `share` | Share with others |
| `admin` | Administrative access |

## Permission Inheritance

Permissions follow a hierarchical model:
```
Tenant (admin)
├── Workspace (read) → Inherits tenant admin
    ├── Table (write) → Inherits workspace read + tenant admin
        ├── Record → Inherits table write + workspace read + tenant admin
        ├── View → Inherits table write + workspace read + tenant admin
        └── Field → Inherits table write + workspace read + tenant admin
```

## Error Responses

All endpoints return consistent error responses:

```json
{
  "error": "Error message",
  "details": "Additional error details (optional)"
}
```

### HTTP Status Codes

| Code | Description |
|------|-------------|
| 200 | Success |
| 201 | Created |
| 400 | Bad Request |
| 401 | Unauthorized |
| 403 | Forbidden |
| 404 | Not Found |
| 429 | Too Many Requests |
| 500 | Internal Server Error |

## Rate Limits

- **Permission Checks**: 1000 requests per minute per user
- **Permission Management**: 100 requests per minute per user
- **Role Management**: 50 requests per minute per user

## Performance Characteristics

- **Average Response Time**: 2-5ms for cached requests
- **Cache Hit Rate**: >90% in typical workloads
- **Throughput**: 10,000+ permission checks per second
- **Database Connection Pool**: 25 connections
- **Redis Cache TTL**: 5 minutes for permissions, 10 minutes for user data

## Best Practices

1. **Use Bulk Checks**: When checking multiple permissions, use the bulk endpoint
2. **Leverage Inheritance**: Structure resources hierarchically to reduce explicit permissions
3. **Cache Effectively**: The service provides intelligent caching; avoid client-side caching
4. **Monitor Performance**: Use the `/health` endpoint for monitoring cache performance
5. **Role-Based Design**: Use roles for common permission patterns instead of individual permissions

## SDK Integration

This service integrates with other PyAirtable services via:
- HTTP API calls for permission checks
- gRPC for high-performance internal communication
- Event-driven cache invalidation via message queues

## Security Considerations

- All API calls require valid JWT tokens
- Rate limiting prevents abuse
- Audit logging tracks all permission changes
- Redis cache should be secured and not publicly accessible
- Database connections use SSL/TLS encryption