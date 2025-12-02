# Enterprise Project Management Platform API

A comprehensive REST API for enterprise project management built with FastAPI. This is an example repository demonstrating [Bauform](https://bauformsoftware.com)'s ability to generate production-ready APIs with 40+ endpoints.

## Features

- **41 Endpoints** across 7 resource modules
- **JWT Authentication** with access and refresh tokens
- **Role-Based Access Control** (Admin, Manager, Member, Viewer)
- **API Key Authentication** for service-to-service calls
- **Session Management** with token blacklisting
- **Rate Limiting** (100 requests/minute per user)
- **Audit Logging** for sensitive operations
- **Request Logging** with timing and request IDs

## API Modules

| Module | Endpoints | Description |
|--------|-----------|-------------|
| **Auth** | 12 | Registration, login, refresh, logout, password reset, email verification |
| **Users** | 6 | User management with pagination, filtering, time reports |
| **Projects** | 10 | Project CRUD, members, stats, status, timeline |
| **Tasks** | 12 | Task CRUD, assignments, status, comments, attachments, history |
| **Members** | 8 | Project membership management with roles and permissions |
| **Sessions** | 9 | Session management, validation, cleanup |
| **Notifications** | 6 | User notifications with preferences |
| **Time Tracking** | 6 | Time entries with project/user reports |

## Quick Start

### Prerequisites

- Python 3.11+
- pip

### Installation

```bash
# Clone the repository
git clone https://github.com/tekodu/enterprise-project-management-api.git
cd enterprise-project-management-api

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### Configuration

Set required environment variables:

```bash
# Generate a secure JWT secret
export JWT_SECRET_KEY=$(python -c "import secrets; print(secrets.token_urlsafe(64))")

# Optional: Set environment
export ENVIRONMENT=development

# Optional: Configure CORS origins (comma-separated)
export CORS_ORIGINS="http://localhost:3000,https://app.example.com"
```

### Run the Server

```bash
uvicorn api_module:app --reload --host 0.0.0.0 --port 8000
```

The API will be available at `http://localhost:8000`

### Interactive Documentation

- **Swagger UI**: http://localhost:8000/docs
- **ReDoc**: http://localhost:8000/redoc
- **OpenAPI JSON**: http://localhost:8000/openapi.json

## Project Structure

```
enterprise-project-management-api/
├── api_module.py          # Main FastAPI application
├── auth.py                # Authentication & authorization
├── database.py            # In-memory database with indexing
├── models.py              # Pydantic models (1300+ lines)
├── routes/
│   ├── __init__.py
│   ├── auth.py            # Auth endpoints
│   ├── user.py            # User management
│   ├── project.py         # Project management
│   ├── task.py            # Task management
│   ├── member.py          # Project members
│   ├── session.py         # Session management
│   └── notification.py    # Notifications
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── API_DOCS.md
└── openapi.json
```

## Authentication

### JWT Bearer Token

```bash
# Register a new user
curl -X POST http://localhost:8000/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email": "user@example.com", "password": "SecurePass123!", "first_name": "John", "last_name": "Doe"}'

# Login to get tokens
curl -X POST http://localhost:8000/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email": "user@example.com", "password": "SecurePass123!"}'

# Use the access token for authenticated requests
curl -X GET http://localhost:8000/users/me \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

### API Key (Service-to-Service)

```bash
# Generate API key (requires Admin/Manager role)
curl -X POST http://localhost:8000/auth/api-keys \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"

# Use API key
curl -X GET http://localhost:8000/projects \
  -H "X-API-Key: YOUR_API_KEY"
```

## Docker Deployment

### Using Docker

```bash
docker build -t enterprise-pm-api .
docker run -p 8000:8000 -e JWT_SECRET_KEY=your-secret-key enterprise-pm-api
```

### Using Docker Compose

```bash
docker-compose up -d
```

## API Examples

### Create a Project

```bash
curl -X POST http://localhost:8000/projects \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Q1 Product Launch",
    "description": "Launch new product features",
    "start_date": "2024-01-01",
    "end_date": "2024-03-31"
  }'
```

### Create a Task

```bash
curl -X POST http://localhost:8000/projects/{project_id}/tasks \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "title": "Design mockups",
    "description": "Create UI mockups for new features",
    "priority": "high",
    "due_date": "2024-01-15T00:00:00Z"
  }'
```

### Log Time Entry

```bash
curl -X POST http://localhost:8000/time-entries \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "task_id": "task-uuid",
    "hours": 4.5,
    "date": "2024-01-10",
    "description": "Worked on design mockups"
  }'
```

## Security Features

- **Password Requirements**: Minimum 8 characters with uppercase, lowercase, digit, and special character
- **Rate Limiting**: 100 requests/minute per IP
- **Token Blacklisting**: Logout invalidates tokens
- **Audit Logging**: All sensitive operations are logged
- **XSS Protection**: Input sanitization on all text fields
- **CORS Configuration**: Configurable allowed origins

## Health Check

```bash
curl http://localhost:8000/health
```

Response:
```json
{
  "status": "healthy",
  "version": "1.0.0",
  "timestamp": "2024-01-10T12:00:00Z",
  "uptime_seconds": 3600,
  "environment": "development"
}
```

## License

MIT License - See [LICENSE](LICENSE) for details.

## Generated By

This API was generated by [Bauform](https://bauformsoftware.com) - Production-ready code generation for backend APIs.

---

**Note**: This is a demonstration API with an in-memory database. For production use, integrate with a persistent database like PostgreSQL.

