package com.example.auth.service;

import com.example.auth.domain.Session;
import com.example.auth.dto.TokenClaims;
import com.example.auth.exception.InvalidTokenException;
import com.example.auth.repository.SessionRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class LogoutServiceTest {

    @Mock
    private TokenService tokenService;

    @Mock
    private SessionRepository sessionRepository;

    private LogoutService logoutService;

    private static final String VALID_TOKEN = "valid.jwt.token";
    private static final String TOKEN_ID = "jti-abc-123";

    @BeforeEach
    void setUp() {
        logoutService = new LogoutServiceImpl(tokenService, sessionRepository);
    }

    // Test 1 (Req 5.1, 5.2): logout() calls invalidateToken and deactivates the session
    @Test
    void logout_validToken_invalidatesTokenAndDeactivatesSession() {
        UUID userId = UUID.randomUUID();
        TokenClaims claims = new TokenClaims(userId, "user@example.com", TOKEN_ID);

        Session session = new Session();
        session.setId(UUID.randomUUID());
        session.setUserId(userId);
        session.setTokenId(TOKEN_ID);
        session.setExpiresAt(Instant.now().plusSeconds(3600));
        session.setActive(true);

        when(tokenService.validateToken(VALID_TOKEN)).thenReturn(claims);
        when(sessionRepository.findByTokenId(TOKEN_ID)).thenReturn(Optional.of(session));

        logoutService.logout(VALID_TOKEN);

        verify(tokenService).invalidateToken(VALID_TOKEN);
        verify(sessionRepository).save(session);
        assert !session.isActive();
    }

    // Test 2 (Req 5.2): already-invalid token causes validateToken to throw InvalidTokenException,
    // which logout() propagates
    @Test
    void logout_alreadyInvalidToken_propagatesInvalidTokenException() {
        when(tokenService.validateToken(VALID_TOKEN))
                .thenThrow(new InvalidTokenException("Token is already invalidated"));

        assertThatThrownBy(() -> logoutService.logout(VALID_TOKEN))
                .isInstanceOf(InvalidTokenException.class);

        verify(tokenService, never()).invalidateToken(any());
        verify(sessionRepository, never()).findByTokenId(any());
    }

    // Test 3: valid token with no associated session still succeeds (graceful handling)
    @Test
    void logout_validTokenNoSession_succeedsGracefully() {
        UUID userId = UUID.randomUUID();
        TokenClaims claims = new TokenClaims(userId, "user@example.com", TOKEN_ID);

        when(tokenService.validateToken(VALID_TOKEN)).thenReturn(claims);
        when(sessionRepository.findByTokenId(TOKEN_ID)).thenReturn(Optional.empty());

        logoutService.logout(VALID_TOKEN);

        verify(tokenService).invalidateToken(VALID_TOKEN);
        verify(sessionRepository, never()).save(any());
    }
}
