package com.example.auth.service;

import com.example.auth.domain.AccountStatus;
import com.example.auth.domain.AuthProvider;
import com.example.auth.domain.User;
import com.example.auth.exception.InvalidTokenException;
import com.example.auth.repository.SessionRepository;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import net.jqwik.api.*;
import org.assertj.core.api.Assertions;
import org.mockito.Mockito;

import javax.crypto.SecretKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.UUID;

/**
 * Property-based tests for TokenService.
 *
 * **Validates: Requirements 7.2**
 */
class TokenServicePropertyTest {

    // A fixed 256-bit key (base64-encoded) used across all test instances
    private static final String TEST_SECRET_BASE64 =
            Base64.getEncoder().encodeToString(new byte[32]); // 32 zero-bytes = 256 bits

    private static final SecretKey SIGNING_KEY =
            Keys.hmacShaKeyFor(Base64.getDecoder().decode(TEST_SECRET_BASE64));

    private TokenServiceImpl buildTokenService() {
        SessionRepository sessionRepository = Mockito.mock(SessionRepository.class);
        Mockito.when(sessionRepository.save(Mockito.any())).thenAnswer(inv -> inv.getArgument(0));
        return new TokenServiceImpl(TEST_SECRET_BASE64, sessionRepository);
    }

    private User buildUser() {
        User user = new User();
        user.setId(UUID.randomUUID());
        user.setEmail("test@example.com");
        user.setProvider(AuthProvider.LOCAL);
        user.setStatus(AccountStatus.ACTIVE);
        return user;
    }

    /**
     * Builds a JWT whose exp is in the past by the given number of seconds.
     */
    private String buildExpiredToken(int secondsInThePast) {
        Instant now = Instant.now();
        Instant expiry = now.minus(secondsInThePast, ChronoUnit.SECONDS);
        return Jwts.builder()
                .subject(UUID.randomUUID().toString())
                .id(UUID.randomUUID().toString())
                .claim("email", "test@example.com")
                .issuedAt(Date.from(expiry.minus(1, ChronoUnit.HOURS)))
                .expiration(Date.from(expiry))
                .signWith(SIGNING_KEY)
                .compact();
    }

    // Feature: user-authentication, Property 17: Tokens JWT expirados son rechazados
    @Property(tries = 100)
    void expiredTokenIsAlwaysRejected(@ForAll("secondsInThePast") int secondsInThePast) {
        TokenServiceImpl tokenService = buildTokenService();
        String expiredToken = buildExpiredToken(secondsInThePast);

        Assertions.assertThatThrownBy(() -> tokenService.validateToken(expiredToken))
                .isInstanceOf(InvalidTokenException.class);
    }

    // Feature: user-authentication, Property 13: Logout invalida el token; token invalidado es rechazado
    @Property(tries = 100)
    void invalidatedTokenIsAlwaysRejected(@ForAll("userEmails") String email) {
        TokenServiceImpl tokenService = buildTokenService();
        User user = buildUser();
        user.setEmail(email);

        String token = tokenService.generateToken(user);

        // Token must be valid before invalidation
        Assertions.assertThatCode(() -> tokenService.validateToken(token))
                .doesNotThrowAnyException();

        // Invalidate (logout)
        tokenService.invalidateToken(token);

        // Token must be rejected after invalidation
        Assertions.assertThatThrownBy(() -> tokenService.validateToken(token))
                .isInstanceOf(InvalidTokenException.class);
    }

    @Provide
    Arbitrary<Integer> secondsInThePast() {
        // Between 1 and 3600 seconds in the past
        return Arbitraries.integers().between(1, 3600);
    }

    @Provide
    Arbitrary<String> userEmails() {
        // Generate simple valid-looking email addresses
        return Arbitraries.strings()
                .withCharRange('a', 'z')
                .ofMinLength(3)
                .ofMaxLength(10)
                .map(local -> local + "@example.com");
    }
}
