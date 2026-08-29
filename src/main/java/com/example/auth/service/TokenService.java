package com.example.auth.service;

import com.example.auth.domain.User;
import com.example.auth.dto.AuthResult;
import com.example.auth.dto.TokenClaims;

public interface TokenService {

    /**
     * Genera un access token JWT (exp = 15 min) y un refresh token opaco (exp = 30 días).
     * Persiste la Session y el RefreshToken en BD.
     * Devuelve el AuthResult completo con ambos tokens.
     */
    AuthResult generateTokenPair(User user);

    /**
     * Parsea y valida la firma y expiración del access token JWT.
     * Comprueba que no esté en la blacklist de Redis.
     * Lanza InvalidTokenException si es inválido, expirado o en blacklist.
     */
    TokenClaims validateToken(String token);

    /**
     * Agrega el jti del access token a la blacklist de Redis con TTL = tiempo restante.
     */
    void invalidateToken(String token);

    /**
     * Rotación de refresh token:
     * - Valida que el token exista, esté activo y no haya expirado.
     * - Marca el token actual como inactivo.
     * - Emite un nuevo par (accessToken + refreshToken).
     * - Si el token ya fue usado (reuse detection), invalida toda la familia del usuario.
     * Lanza InvalidTokenException si el token es inválido o fue reutilizado.
     */
    AuthResult rotateRefreshToken(String rawRefreshToken);
}
