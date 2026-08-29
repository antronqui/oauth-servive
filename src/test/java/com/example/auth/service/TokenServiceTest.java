package com.example.auth.service;

import com.example.auth.domain.AccountStatus;
import com.example.auth.domain.AuthProvider;
import com.example.auth.domain.User;
import com.example.auth.dto.TokenClaims;
import com.example.auth.exception.InvalidTokenException;
import com.example.auth.repository.SessionRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class TokenServiceTest {

    // Fixed 256-bit (32-byte) base64-encoded secret key for deterministic tests
    private static final String TEST_SECRET =
            "dGVzdC1zZWNyZXQta2V5LXRoYXQtaXMtMzItYnl0ZXMhISE="; // "test-secret-key-that-is-32-bytes!!!"

    @Mock
    private SessionRepository sessionRepository;

    private TokenService tokenService;

    @BeforeEach
    void setUp() {
        tokenService = new TokenServiceImpl(TEST_SECRET, sessionRepository);
    }

    private User buildActiveUser() {
        User user = new User();
        user.setId(UUID.randomUUID());
        user.setEmail("user@example.com");
        user.setProvider(AuthProvider.LOCAL);
        user.setStatus(AccountStatus.ACTIVE);
        return user;
    }

    // Test 1 (Req 7.1): generateToken returns a non-null, non-empty JWT string
    @Test
    void generateToken_returnsNonNullNonEmptyJwt() {
        User user = buildActiveUser();

        String token = tokenService.generateToken(user);

        assertThat(token).isNotNull();
        assertThat(token).isNotBlank();
        // JWT format: three base64url segments separated by dots
        assertThat(token.split("\\.")).hasSize(3);
    }

    // Test 2: validateToken on a valid token returns correct TokenClaims (userId, email match)
    @Test
    void validateToken_validToken_returnsCorrectClaims() {
        User user = buildActiveUser();

        String token = tokenService.generateToken(user);
        TokenClaims claims = tokenService.validateToken(token);

        assertThat(claims).isNotNull();
        assertThat(claims.userId()).isEqualTo(user.getId());
        assertThat(claims.email()).isEqualTo(user.getEmail());
        assertThat(claims.tokenId()).isNotNull();
    }

    // Test 3 (Req 5.2): invalidated token is rejected on subsequent requests
    @Test
    void validateToken_afterInvalidation_throwsInvalidTokenException() {
        User user = buildActiveUser();

        String token = tokenService.generateToken(user);
        // Confirm it's valid before invalidation
        assertThat(tokenService.validateToken(token)).isNotNull();

        tokenService.invalidateToken(token);

        assertThatThrownBy(() -> tokenService.validateToken(token))
                .isInstanceOf(InvalidTokenException.class);
    }

    // Test 4 (Req 7.2): token with altered signature is rejected
    @Test
    void validateToken_tamperedSignature_throwsInvalidTokenException() {
        User user = buildActiveUser();

        String token = tokenService.generateToken(user);
        // Tamper the last 6 characters of the signature (third segment)
        String tampered = token.substring(0, token.length() - 6) + "XXXXXX";

        assertThatThrownBy(() -> tokenService.validateToken(tampered))
                .isInstanceOf(InvalidTokenException.class);
    }
}
