# Auth Service

API REST de autenticación y gestión de usuarios construida con Spring Boot 3.2 y Java 17.

## Características

- Registro con verificación de email
- Login con JWT (access token 15 min + refresh token 30 días)
- Rotación de refresh tokens con reuse detection
- Blacklist de tokens en Redis
- Rate limiting en login (5 intentos / 15 min)
- Reset de contraseña por email
- OAuth2 con Google
- CRUD de usuarios con control de acceso por rol (USER / ADMIN)

## Stack

| Capa | Tecnología |
|---|---|
| Framework | Spring Boot 3.2 |
| Base de datos | PostgreSQL 15 |
| Cache / Blacklist | Redis 7 |
| ORM | Spring Data JPA / Hibernate |
| Tokens | JJWT 0.12.5 (HS256) |
| Contraseñas | BCrypt (factor 12) |
| Email local | Mailpit |
| Build | Maven |

---

## Requisitos

- Java 17+
- Maven 3.8+
- Docker y Docker Compose

---

## Configuración

### 1. Variables de entorno

Copia `src/main/resources/application.properties` y ajusta los valores sensibles para producción:

```properties
# Base de datos
spring.datasource.url=jdbc:postgresql://localhost:5432/auth_db
spring.datasource.username=TU_USUARIO
spring.datasource.password=TU_PASSWORD

# JWT (genera una clave base64 de 256 bits)
# openssl rand -base64 32
jwt.secret=TU_CLAVE_BASE64

# Google OAuth2 (opcional)
GOOGLE_CLIENT_ID=tu-client-id
GOOGLE_CLIENT_SECRET=tu-client-secret
```

### 2. Infraestructura local

Levanta PostgreSQL, Redis y Mailpit con Docker Compose:

```bash
docker-compose up -d
```

Servicios disponibles:
- PostgreSQL: `localhost:5432`
- Redis: `localhost:6379`
- Mailpit (SMTP): `localhost:1025`
- Mailpit (Web UI): `http://localhost:8025`

### 3. Arrancar la aplicación

```bash
mvn spring-boot:run
```

La API queda disponible en `http://localhost:8080`.

---

## Endpoints

### Autenticación

| Método | Ruta | Auth | Descripción |
|---|---|---|---|
| POST | `/auth/register` | — | Registrar nuevo usuario |
| GET | `/auth/verify-email?token=` | — | Verificar email |
| POST | `/auth/resend-verification` | — | Reenviar email de verificación |
| POST | `/auth/login` | — | Login (devuelve accessToken + refreshToken) |
| POST | `/auth/refresh` | — | Rotar refresh token |
| POST | `/auth/logout` | Bearer | Cerrar sesión |
| POST | `/auth/password-reset/request` | — | Solicitar reset de contraseña |
| POST | `/auth/password-reset/confirm` | — | Confirmar reset con token |
| GET | `/auth/oauth2/google` | — | Iniciar login con Google (navegador) |

### Usuarios

| Método | Ruta | Auth | Descripción |
|---|---|---|---|
| GET | `/users/me` | Bearer | Perfil del usuario autenticado |
| GET | `/users` | Bearer + ADMIN | Listar todos los usuarios |
| GET | `/users/{id}` | Bearer | Ver perfil (ADMIN o propio) |
| PUT | `/users/{id}` | Bearer | Actualizar displayName / email (ADMIN o propio) |
| DELETE | `/users/{id}` | Bearer | Eliminar cuenta (ADMIN o propio) |

---

## Flujo de tokens

```
Login
  └─> accessToken  (JWT, HS256, 15 min)   → usar en Authorization: Bearer
  └─> refreshToken (opaco, 30 días)        → usar en POST /auth/refresh

POST /auth/refresh  { "refreshToken": "..." }
  └─> nuevo accessToken + nuevo refreshToken
  └─> el refreshToken anterior queda invalidado (rotación)
  └─> si se reutiliza un token ya rotado → todas las sesiones del usuario se revocan
```

---

## Roles

| Rol | Descripción |
|---|---|
| `USER` | Rol por defecto al registrarse. Solo puede operar sobre su propio perfil. |
| `ADMIN` | Puede ver, editar y eliminar cualquier usuario, y listar todos los usuarios. |

Para promover un usuario a ADMIN, actualiza directamente la BD:

```sql
UPDATE users SET role = 'ADMIN' WHERE email = 'tu@email.com';
```

---

## Pruebas con tests.http

El archivo `tests.http` incluye todos los requests en orden lógico y puede ejecutarse directamente desde VS Code o Kiro con la extensión REST Client.

**Flujo básico:**

1. `POST /auth/register` → registrar usuario
2. Abrir Mailpit en `http://localhost:8025` → copiar el token de verificación
3. `GET /auth/verify-email?token=...` → activar la cuenta
4. `POST /auth/login` → copiar `accessToken`, `refreshToken` y `userId` a las variables del archivo
5. `GET /auth/me` → verificar que el token funciona (`200 OK`)
6. `POST /auth/refresh` → obtener nuevo par de tokens
7. `POST /auth/logout` → cerrar sesión
8. `GET /auth/me` → verificar que el token fue bloqueado (`401 Unauthorized`)

**Verificar blacklist en Redis:**

```bash
docker exec -it auth_redis redis-cli KEYS "jwt:blacklist:*"
docker exec -it auth_redis redis-cli TTL "jwt:blacklist:<tokenId>"
```

---

## OAuth2 con Google (opcional)

Para habilitar el login con Google:

1. Crear un proyecto en [Google Cloud Console](https://console.cloud.google.com)
2. Activar la API de Google+
3. Crear credenciales OAuth2 con el redirect URI: `http://localhost:8080/auth/oauth2/callback`
4. Configurar las variables de entorno `GOOGLE_CLIENT_ID` y `GOOGLE_CLIENT_SECRET`
5. Abrir en el navegador: `http://localhost:8080/auth/oauth2/google`

---

## Seguridad

- Las contraseñas se almacenan únicamente como hash BCrypt (factor 12)
- Los refresh tokens se almacenan como hash SHA-256, nunca en claro
- Los JWTs revocados se guardan en Redis con TTL igual al tiempo restante del token
- Rate limiting en login: 5 intentos fallidos por email en ventana de 15 minutos
- El reset de contraseña invalida todas las sesiones activas del usuario
