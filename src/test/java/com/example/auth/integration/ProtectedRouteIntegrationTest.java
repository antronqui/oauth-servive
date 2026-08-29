package com.example.auth.integration;

import com.example.auth.domain.AccountStatus;
import com.example.auth.domain.AuthProvider;
import com.example.auth.domain.User;
import com.example.auth.service.TokenService;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import javax.crypto.SecretKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.UUID;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Integration tests for protected routes.
 * Validates Requirements 3.5 and 7.2.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ProtectedRouteIntegrationTest {

    // Same secret configured in application-test.properties for jwt.secret
    private static final String TEST_SECRET =
            "dGVzdC1zZWNyZXQta2V5LXRoYXQtaXMtMzItYnl0ZXMhISE="; // "test-secret-key-that-is-32-bytes!!!"

    @Autowired
    private MockMvc mockMvc;

    // Use the Spring context's TokenService so blacklist state is shared
    @Autowired
    private TokenService tokenService;

    private User buildActiveUser() {
        User user = new User();
        user.setId(UUID.randomUUID());
        user.setEmail("integration-test@example.com");
        user.setProvider(AuthProvider.LOCAL);
        user.setStatus(AccountStatus.ACTIVE);
        return user;
    }

    /**
     * Test 1: GET /api/test without Authorization header → 401
     * Validates: Requirements 3.5
     */
    @Test
    void protectedRoute_withoutToken_returns401() throws Exception {
        mockMvc.perform(get("/api/test"))
                .andExpect(status().isUnauthorized());
    }

    /**
     * Test 2: GET /api/test with valid JWT → 200
     * Validates: Requirements 3.5
     */
    @Test
    void protectedRoute_withValidToken_returns200() throws Exception {
        String token = tokenService.generateToken(buildActiveUser());

        mockMvc.perform(get("/api/test")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk());
    }

    /**
     * Test 3: GET /api/test with expired JWT → 401
     * Validates: Requirements 7.2
     */
    @Test
    void protectedRoute_withExpiredToken_returns401() throws Exception {
        String expiredToken = buildExpiredToken();

        mockMvc.perform(get("/api/test")
                        .header("Authorization", "Bearer " + expiredToken))
                .andExpect(status().isUnauthorized());
    }

    /**
     * Test 4: GET /api/test with blacklisted (invalidated) JWT → 401
     * Validates: Requirements 3.5, 7.2
     */
    @Test
    void protectedRoute_withBlacklistedToken_returns401() throws Exception {
        String token = tokenService.generateToken(buildActiveUser());
        tokenService.invalidateToken(token);

        mockMvc.perform(get("/api/test")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isUnauthorized());
    }

    /**
     * Builds a JWT that is already expired (issued and expired 1 hour ago),
     * signed with the same key as the application context.
     */
    private String buildExpiredToken() {
        byte[] keyBytes = Base64.getDecoder().decode(TEST_SECRET);
        SecretKey key = Keys.hmacShaKeyFor(keyBytes);

        Instant past = Instant.now().minus(2, ChronoUnit.HOURS);
        Instant expiredAt = Instant.now().minus(1, ChronoUnit.HOURS);

        return Jwts.builder()
                .subject(UUID.randomUUID().toString())
                .id(UUID.randomUUID().toString())
                .claim("email", "expired@example.com")
                .issuedAt(Date.from(past))
                .expiration(Date.from(expiredAt))
                .signWith(key)
                .compact();
    }
}
