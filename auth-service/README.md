# 🔐 Spring Boot JWT Security POC — Interview Ready

## Architecture Overview

```
┌──────────────────────────────────────────────────────────────┐
│                     CLIENT (Postman/Browser)                 │
└────────────────┬──────────────────────────┬─────────────────┘
                 │                          │
        POST /api/auth/login        GET /api/products
        (no token)                  Authorization: Bearer <JWT>
                 │                          │
                 ▼                          ▼
    ┌────────────────────┐     ┌──────────────────────┐
    │   AUTH-SERVICE     │     │   PRODUCT-SERVICE    │
    │   Port: 8081       │     │   Port: 8082         │
    │                    │     │                      │
    │  ✅ Issues JWT      │     │  ✅ Validates JWT     │
    │  ✅ BCrypt hash     │     │  ✅ No DB call        │
    │  ✅ Refresh token   │     │  ✅ Role from claim   │
    │  ✅ H2 + JPA       │     │  ✅ In-memory store   │
    └────────────────────┘     └──────────────────────┘
           SHARED SECRET KEY (HS256) — both services use same key
```

---

## 🚀 Quick Start

```bash
# Terminal 1 — Auth Service (port 8081)
cd auth-service && mvn spring-boot:run

# Terminal 2 — Product Service (port 8082)
cd product-service && mvn spring-boot:run

# Pre-seeded accounts:
# admin / Admin@123  → ROLE_ADMIN
# john  / User@123   → ROLE_USER
```

---

## 📋 All API Endpoints

### Auth Service (8081)

| Method | Endpoint                      | Auth   | Role       | Description         |
|--------|-------------------------------|--------|------------|---------------------|
| POST   | /api/auth/register            | None   | -          | Register new user   |
| POST   | /api/auth/login               | None   | -          | Get JWT token       |
| POST   | /api/auth/refresh             | None   | -          | Refresh access token|
| POST   | /api/auth/logout              | Bearer | USER/ADMIN | Invalidate token    |
| GET    | /api/user/me                  | Bearer | USER/ADMIN | Current user info   |
| GET    | /api/user/profile/{username}  | Bearer | owner/ADMIN| Profile by username |
| GET    | /api/admin/dashboard          | Bearer | ADMIN only | Admin dashboard     |
| GET    | /api/admin/users              | Bearer | ADMIN only | User list           |

### Product Service (8082)

| Method | Endpoint              | Auth   | Role        | Description        |
|--------|-----------------------|--------|-------------|--------------------|
| GET    | /api/products         | Bearer | USER/ADMIN  | List all products  |
| GET    | /api/products/{id}    | Bearer | USER/ADMIN  | Get one product    |
| GET    | /api/products/my-access| Bearer | USER/ADMIN | Token info demo    |
| POST   | /api/products         | Bearer | ADMIN only  | Create product     |
| PUT    | /api/products/{id}    | Bearer | ADMIN only  | Update product     |
| DELETE | /api/products/{id}    | Bearer | ADMIN only  | Delete product     |

---

## 🧪 Test Scenarios (Postman Collection)

### 1. Login as ADMIN
```json
POST http://localhost:8081/api/auth/login
{
  "username": "admin",
  "password": "Admin@123"
}
```

### 2. Login as USER
```json
POST http://localhost:8081/api/auth/login
{
  "username": "john",
  "password": "User@123"
}
```

### 3. Access Products (USER token → 200)
```
GET http://localhost:8082/api/products
Authorization: Bearer <USER_TOKEN>
```

### 4. Create Product (USER token → 403 Forbidden!)
```json
POST http://localhost:8082/api/products
Authorization: Bearer <USER_TOKEN>
{ "name": "Phone", "category": "Electronics", "price": 15000 }
```

### 5. Create Product (ADMIN token → 201 Created)
```json
POST http://localhost:8082/api/products
Authorization: Bearer <ADMIN_TOKEN>
{ "name": "Phone", "category": "Electronics", "price": 15000 }
```

### 6. Refresh Token
```json
POST http://localhost:8081/api/auth/refresh
{ "refreshToken": "<REFRESH_TOKEN_FROM_LOGIN>" }
```

### 7. Access Admin Dashboard (USER token → 403)
```
GET http://localhost:8081/api/admin/dashboard
Authorization: Bearer <USER_TOKEN>
```

### 8. No token → 401 Unauthorized
```
GET http://localhost:8082/api/products
(no Authorization header)
```

---

## 🎯 INTERVIEW CONCEPTS CHEATSHEET

---

### ✅ CONCEPT 1: What is JWT?

```
JWT = JSON Web Token (RFC 7519)
Format: Base64(Header).Base64(Payload).Signature

HEADER:  { "alg": "HS256", "typ": "JWT" }
PAYLOAD: { "sub": "admin", "role": "ROLE_ADMIN", "iat": 1700000000, "exp": 1700000900 }
SIGN:    HMACSHA256(base64(header) + "." + base64(payload), secretKey)
```

**Interview answer:**
> JWT is a compact, self-contained token. The server signs it with a secret key.
> Any service with the same key can verify the signature — no DB lookup needed.
> The payload is Base64-encoded (NOT encrypted!) — never store passwords in it.

---

### ✅ CONCEPT 2: Authentication vs Authorization

| Concept        | Question              | HTTP Code | Spring Handler         |
|----------------|-----------------------|-----------|------------------------|
| Authentication | WHO are you?          | 401       | AuthenticationEntryPoint|
| Authorization  | WHAT can you do?      | 403       | AccessDeniedHandler    |

```java
// 401 → CustomAuthEntryPoint (no token / invalid token)
// 403 → CustomAccessDeniedHandler (token valid but role insufficient)
```

---

### ✅ CONCEPT 3: Spring Security Filter Chain Order

```
HTTP Request
    │
    ▼
┌─────────────────────────────────────────────┐
│           SecurityFilterChain               │
│                                             │
│  1. CorsFilter                              │
│  2. CsrfFilter (disabled for REST)          │
│  3. ──► JwtAuthenticationFilter ◄── OURS   │
│  4. UsernamePasswordAuthenticationFilter    │
│  5. ExceptionTranslationFilter              │
│  6. FilterSecurityInterceptor               │
└─────────────────────────────────────────────┘
    │
    ▼
Controller Method
```

**Key interview point:** `.addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class)`
Our JWT filter runs BEFORE Spring's built-in auth filter.

---

### ✅ CONCEPT 4: SecurityContextHolder

```java
// SET (in JwtAuthenticationFilter):
SecurityContextHolder.getContext().setAuthentication(authToken);

// GET (anywhere in the app):
Authentication auth = SecurityContextHolder.getContext().getAuthentication();
String username = auth.getName();
Collection<GrantedAuthority> roles = auth.getAuthorities();

// CLEAR (on logout):
SecurityContextHolder.clearContext();
```

> Thread-local storage. Holds Authentication for the duration of the request.
> With STATELESS sessions, it's cleared after each request automatically.

---

### ✅ CONCEPT 5: UserDetails & UserDetailsService

```java
// UserDetails — what Spring Security needs about a user:
interface UserDetails {
    String getUsername();
    String getPassword();
    Collection<GrantedAuthority> getAuthorities();  // roles
    boolean isEnabled();
    boolean isAccountNonExpired();
    boolean isAccountNonLocked();
    boolean isCredentialsNonExpired();
}

// UserDetailsService — how Spring loads the user:
interface UserDetailsService {
    UserDetails loadUserByUsername(String username) throws UsernameNotFoundException;
}
```

> We implement UserDetails directly on the User entity (avoids wrapper class).
> UserDetailsService is called during login (DaoAuthenticationProvider) and
> during JWT validation (JwtAuthenticationFilter).

---

### ✅ CONCEPT 6: BCryptPasswordEncoder

```java
// ENCODE (on register):
passwordEncoder.encode("Admin@123") → "$2a$10$7KLY4r5..."

// VERIFY (on login — internally by DaoAuthenticationProvider):
passwordEncoder.matches("Admin@123", storedHash) → true/false
```

**Why BCrypt?**
- Adaptive work factor (default: 10 rounds = 2^10 iterations)
- Each hash has unique salt → same password hashes differently
- Intentionally slow → resists brute-force

---

### ✅ CONCEPT 7: Method-Level Security

```java
@EnableMethodSecurity(prePostEnabled = true)  // enable in config

// @PreAuthorize — evaluates BEFORE method, throws AccessDeniedException if false
@PreAuthorize("hasRole('ADMIN')")
@PreAuthorize("hasAnyRole('USER', 'ADMIN')")
@PreAuthorize("hasAuthority('ROLE_ADMIN')")
@PreAuthorize("#username == authentication.principal.username or hasRole('ADMIN')")

// @PostAuthorize — evaluates AFTER method (can check return value)
@PostAuthorize("returnObject.createdBy == authentication.name")

// @Secured — simpler, no SpEL
@Secured({"ROLE_ADMIN", "ROLE_USER"})
```

**hasRole vs hasAuthority:**
- `hasRole("ADMIN")` → automatically prepends ROLE_ → checks ROLE_ADMIN
- `hasAuthority("ROLE_ADMIN")` → checks exact string

---

### ✅ CONCEPT 8: CSRF — Why Disabled for REST APIs?

```java
.csrf(AbstractHttpConfigurer::disable)
```

CSRF attacks exploit **browser cookie** session mechanism.
REST APIs use JWT in `Authorization` header (not cookies) — browsers cannot
automatically send headers cross-origin → CSRF is not applicable.

**Rule:** Disable CSRF only if API is stateless + uses header-based auth.

---

### ✅ CONCEPT 9: Session Management — STATELESS

```java
.sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
```

| Policy         | Behaviour                             |
|----------------|---------------------------------------|
| STATELESS      | Never create session (JWT apps)       |
| IF_REQUIRED    | Create session only if needed (default)|
| ALWAYS         | Always create session                 |
| NEVER          | Never create, but use if exists       |

---

### ✅ CONCEPT 10: Access Token vs Refresh Token

```
┌──────────────────┬────────────────────────────────────────┐
│                  │ Access Token    │ Refresh Token        │
├──────────────────┼─────────────────┼──────────────────────┤
│ Expiry           │ 15 minutes      │ 24 hours             │
│ Used For         │ Every API call  │ Get new access token │
│ Sent To          │ All services    │ Auth-service only    │
│ Contains         │ username + role │ username only        │
│ Stored           │ Memory/Local    │ DB + client          │
└──────────────────┴─────────────────┴──────────────────────┘

Flow:
Login → accessToken + refreshToken
↓ (15 min later)
accessToken expires → 401
↓
POST /auth/refresh {refreshToken} → new accessToken
↓
Continue API calls
```

---

### ✅ CONCEPT 11: DaoAuthenticationProvider Flow

```
AuthenticationManager.authenticate(UsernamePasswordAuthenticationToken)
    │
    ▼
DaoAuthenticationProvider
    ├── UserDetailsService.loadUserByUsername(username)
    │        └── UserRepository.findByUsername(username)
    │
    └── PasswordEncoder.matches(rawPassword, storedHash)
              ├── match  → Authentication SUCCESS → return authenticated token
              └── no match → BadCredentialsException → 401
```

---

### ✅ CONCEPT 12: CORS — Why Configure in Spring Security?

Spring Security's filter chain runs **before** Spring MVC.
If you configure CORS only in `@CrossOrigin` or MVC config, the preflight OPTIONS
request gets blocked by security before reaching MVC.
→ Always configure CORS in `SecurityFilterChain`.

---

### ✅ CONCEPT 13: JWT Claims

```
Registered Claims (standard):
  sub  = Subject (username)
  iat  = IssuedAt (Unix timestamp)
  exp  = Expiration (Unix timestamp)
  iss  = Issuer (your-app-name)
  aud  = Audience

Custom Claims (our POC):
  role = "ROLE_ADMIN" or "ROLE_USER"
```

> Claims are BASE64 ENCODED — not encrypted. Anyone can decode them.
> Use HTTPS always. Never put sensitive data (passwords, PII) in JWT payload.

---

### ✅ CONCEPT 14: Microservice JWT Pattern

```
auth-service               product-service
     │                           │
     │  generates token           │  validates token
     │  signs with SECRET        │  verifies with SECRET
     │                           │
     └──────── SAME SECRET ──────┘
                  │
         No inter-service call needed!
         Token is self-validating.
```

product-service extracts role directly from JWT claim →
no need to call auth-service for every request → scalable, decoupled.

---

## 📁 Project Structure

```
jwt-security-poc/
│
├── auth-service/                          ← Issues & manages JWT
│   └── src/main/java/com/poc/auth/
│       ├── AuthServiceApplication.java
│       ├── config/
│       │   ├── SecurityConfig.java        ← ✅ SecurityFilterChain, CORS, CSRF
│       │   ├── GlobalExceptionHandler.java← ✅ 401/403 error responses
│       │   └── DataSeeder.java            ← Seeds admin/user on startup
│       ├── controller/
│       │   └── AuthController.java        ← ✅ @PreAuthorize examples
│       ├── dto/
│       │   ├── LoginRequest.java
│       │   ├── RegisterRequest.java
│       │   ├── AuthResponse.java          ← accessToken + refreshToken
│       │   └── RefreshTokenRequest.java
│       ├── entity/
│       │   ├── User.java                  ← ✅ Implements UserDetails
│       │   └── Role.java                  ← USER, ADMIN enum
│       ├── repository/
│       │   └── UserRepository.java
│       ├── security/
│       │   ├── JwtService.java            ← ✅ Token generate/validate/claims
│       │   ├── JwtAuthenticationFilter.java ← ✅ OncePerRequestFilter
│       │   ├── CustomUserDetailsService.java← ✅ UserDetailsService impl
│       │   ├── CustomAuthEntryPoint.java  ← ✅ 401 handler
│       │   └── CustomAccessDeniedHandler.java← ✅ 403 handler
│       └── service/
│           └── AuthService.java           ← ✅ AuthenticationManager.authenticate()
│
└── product-service/                       ← Validates JWT, no issuance
    └── src/main/java/com/poc/product/
        ├── ProductServiceApplication.java
        ├── config/
        │   └── SecurityConfig.java        ← ✅ HTTP method-based auth
        ├── controller/
        │   └── ProductController.java     ← ✅ Layered auth demo
        ├── dto/
        │   └── ProductResponse.java
        ├── security/
        │   ├── JwtService.java            ← Validation only (no UserDetailsService)
        │   └── JwtAuthenticationFilter.java← ✅ Extracts role from claim
        └── service/
            └── ProductService.java        ← In-memory store
```

---

## ⚠️ Common Interview Gotchas

| Question | Answer |
|----------|--------|
| JWT is encrypted? | ❌ No — Base64 encoded only. Use JWE for encryption. |
| Can you invalidate a JWT? | ❌ Not natively — use token blacklist (Redis) or short expiry |
| Why STATELESS for JWT? | Each request is self-contained — no session lookup needed |
| ROLE_ prefix? | `hasRole("ADMIN")` → checks `ROLE_ADMIN`. `hasAuthority()` checks exact string |
| Where store JWT on client? | HttpOnly cookie (XSS-safe) or memory (not localStorage — XSS risk) |
| Difference OncePerRequestFilter vs GenericFilterBean? | OncePerRequestFilter guarantees single execution per request |

