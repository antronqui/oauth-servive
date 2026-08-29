package com.example.auth.service;

import com.example.auth.domain.RefreshToken;
import com.example.auth.domain.Role;
import com.example.auth.domain.Session;
import com.example.auth.domain.User;
import com.example.auth.dto.AuthResult;
import com.example.auth.dto.TokenClaims;
import com.example.auth.exception.InvalidTokenException;
import com.example.auth.repository.RefreshTokenRepository;
import com.example.auth.repository.SessionRepository;
import com.example.auth.repository.UserRepository;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.UUID;

@Service
public class TokenServiceImpl implements TokenService {

    private static final String BLACKLIST_PREFIX = "jwt:blacklist:";
    private static final long ACCESS_TOKEN_MINUTES = 15;
    private static final long REFRESH_TOKEN_DAYS = 30;

    private final SecretKey signingKey;
    private final SessionRepository sessionRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final UserRepository userRepository;
    private final StringRedisTemplate redisTemplate;
    private final SecureRandom secureRandom = new SecureRandom();

    public TokenServiceImpl(
            @Value("${jwt.secret:}") String jwtSecretBase64,
            SessionRepository sessionRepository,
            RefreshTokenRepository refreshTokenRepository,
            UserRepository userRepository,
            StringRedisTemplate redisTemplate) {
        this.sessionRepository = sessionRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.userRepository = userRepository;
        this.redisTemplate = redisTemplate;
        if (jwtSecretBase64 == null || jwtSecretBase64.isBlank()) {
            this.signingKey = Jwts.SIG.HS256.key().build();
        } else {
            byte[] keyBytes = Base64.getDecoder().decode(jwtSecretBase64);
            this.signingKey = Keys.hmacShaKeyFor(keyBytes);
        }
    }

    @Override
    @Transactional
    public AuthResult generateTokenPair(User user) {
        // --- Access token (JWT, 15 min) ---
        String tokenId = UUID.randomUUID().toString();
        Instant now = Instant.now();
        Instant accessExpiry = now.plus(ACCESS_TOKEN_MINUTES, ChronoUnit.MINUTES);

        String accessToken = Jwts.builder()
                .subject(user.getId().toString())
                .id(tokenId)
                .claim("email", user.getEmail())
                .claim("role", user.getRole().name())
                .issuedAt(Date.from(now))
                .expiration(Date.from(accessExpiry))
                .signWith(signingKey)
                .compact();

        // Persiste la sesión asociada al access token
        Session session = new Session();
        session.setUserId(user.getId());
        session.setTokenId(tokenId);
        session.setExpiresAt(accessExpiry);
        session.setActive(true);
        sessionRepository.save(session);

        // --- Refresh token (opaco, 30 días) ---
        String rawRefreshToken = generateRawRefreshToken();
        Instant refreshExpiry = now.plus(REFRESH_TOKEN_DAYS, ChronoUnit.DAYS);

        RefreshToken refreshToken = new RefreshToken();
        refreshToken.setTokenHash(hashToken(rawRefreshToken));
        refreshToken.setUserId(user.getId());
        refreshToken.setExpiresAt(refreshExpiry);
        refreshToken.setActive(true);
        refreshTokenRepository.save(refreshToken);

        long expiresIn = Duration.between(now, accessExpiry).getSeconds();
        return new AuthResult(accessToken, rawRefreshToken, expiresIn, user.getId(), user.getEmail());
    }

    @Override
    public TokenClaims validateToken(String token) {
        try {
            Claims claims = Jwts.parser()
                    .verifyWith(signingKey)
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();

            String tokenId = claims.getId();
            // Verifica la blacklist en Redis
            if (Boolean.TRUE.equals(redisTemplate.hasKey(BLACKLIST_PREFIX + tokenId))) {
                throw new InvalidTokenException("Token has been invalidated");
            }

            UUID userId = UUID.fromString(claims.getSubject());
            String email = claims.get("email", String.class);
            String roleStr = claims.get("role", String.class);
            Role role = roleStr != null ? Role.valueOf(roleStr) : Role.USER;
            return new TokenClaims(userId, email, tokenId, role);

        } catch (JwtException | IllegalArgumentException e) {
            throw new InvalidTokenException("Invalid or expired token: " + e.getMessage());
        }
    }

    @Override
    public void invalidateToken(String token) {
        try {
            Claims claims = Jwts.parser()
                    .verifyWith(signingKey)
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();

            String tokenId = claims.getId();
            // TTL = tiempo restante del token para que Redis limpie automáticamente
            Instant expiry = claims.getExpiration().toInstant();
            Duration ttl = Duration.between(Instant.now(), expiry);
            if (!ttl.isNegative()) {
                redisTemplate.opsForValue().set(BLACKLIST_PREFIX + tokenId, "1", ttl);
            }
        } catch (JwtException | IllegalArgumentException e) {
            throw new InvalidTokenException("Cannot invalidate token: " + e.getMessage());
        }
    }

    @Override
    @Transactional
    public AuthResult rotateRefreshToken(String rawRefreshToken) {
        String tokenHash = hashToken(rawRefreshToken);

        RefreshToken stored = refreshTokenRepository.findByTokenHash(tokenHash)
                .orElseThrow(() -> new InvalidTokenException("Refresh token not found"));

        // Reuse detection: si el token ya fue rotado, invalida toda la familia del usuario
        if (!stored.isActive()) {
            refreshTokenRepository.deactivateAllByUserId(stored.getUserId());
            sessionRepository.deactivateAllByUserId(stored.getUserId());
            throw new InvalidTokenException("Refresh token reuse detected — all sessions revoked");
        }

        if (stored.getExpiresAt().isBefore(Instant.now())) {
            stored.setActive(false);
            refreshTokenRepository.save(stored);
            throw new InvalidTokenException("Refresh token has expired");
        }

        // Carga el usuario para reconstruir los claims del nuevo access token
        User user = userRepository.findById(stored.getUserId())
                .orElseThrow(() -> new InvalidTokenException("User not found for refresh token"));

        // Marca el token actual como inactivo antes de emitir el nuevo
        stored.setActive(false);
        refreshTokenRepository.save(stored);

        // Emite el nuevo par
        AuthResult result = generateTokenPair(user);

        // Auditoría: el token viejo registra el ID del nuevo refresh token
        String newHash = hashToken(result.refreshToken());
        refreshTokenRepository.findByTokenHash(newHash).ifPresent(newToken -> {
            stored.setReplacedByTokenId(newToken.getId());
            refreshTokenRepository.save(stored);
        });

        return result;
    }

    // --- helpers ---

    private String generateRawRefreshToken() {
        byte[] bytes = new byte[48]; // 384 bits de entropía
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String hashToken(String raw) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(raw.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }
}
