# Auth - Login & Protect

Week 4 Backend AI Engineering assignment: real authentication with hashed passwords and a protected route.

## What this service does

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/health` | No | Health check + DB connectivity |
| `POST` | `/register` | No | Create user (password stored as bcrypt hash) |
| `POST` | `/login` | No | Verify credentials, return JWT |
| `GET` | `/me` | Yes | Current user profile (**protected**) |
| `GET` | `/protected` | Yes | Sample protected route |

Unauthenticated requests to protected routes return **401 Unauthorized**.  
If a valid token refers to a deleted user, `/me` returns **403 Forbidden**.

## Run

```bash
copy .env.example .env
docker compose up --build
```

Server: http://localhost:3000

## Try it

### 1. Register

```bash
curl -X POST http://localhost:3000/register ^
  -H "Content-Type: application/json" ^
  -d "{\"email\":\"demo@example.com\",\"password\":\"password123\"}"
```

Response includes `user` and `token`. The DB stores only `password_hash`, never the plain password.

### 2. Login

```bash
curl -X POST http://localhost:3000/login ^
  -H "Content-Type: application/json" ^
  -d "{\"email\":\"demo@example.com\",\"password\":\"password123\"}"
```

### 3. Access protected route (with token)

```bash
curl http://localhost:3000/me -H "Authorization: Bearer YOUR_TOKEN_HERE"
curl http://localhost:3000/protected -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 4. Prove unauthenticated access is rejected (401)

```bash
curl -i http://localhost:3000/me
curl -i http://localhost:3000/protected
```

Expected: `401` with an error JSON body.

## Security notes

- Passwords are hashed with **bcrypt** before insert.
- Sessions are represented by **JWT** (`Authorization: Bearer <token>`).
- Change `JWT_SECRET` in `.env` before any real deployment.
