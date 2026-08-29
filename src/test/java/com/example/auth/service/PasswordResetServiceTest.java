package com.example.auth.service;

import com.example.auth.domain.AccountStatus;
import com.example.auth.domain.AuthProvider;
import com.example.auth.domain.PasswordResetToken;
import com.example.auth.domain.User;
import com.example.auth.exception.InvalidTokenException;
import com.example.auth.exception.TokenExpiredException;
import com.example.auth.repository.PasswordResetTokenRepository;
import com.example.auth.repository.SessionRepository;
import com.example.auth.repository.UserRepository;
import com.example.auth.validation.PasswordValidator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class PasswordResetServiceTest {

    @Mock private UserRepository userRepository;
    @Mock private PasswordResetTokenRepository passwordResetTokenRepository;
    @Mock private EmailService emailService;
    @Mock private PasswordValidator passwordValidator;
    @Mock private PasswordEncoder passwordEncoder;
    @Mock private SessionRepository sessionRepository;

    private PasswordResetService service;

    @BeforeEach
    void setUp() {
        service = new PasswordResetServiceImpl(
                userRepository,
                passwordResetTokenRepository,
                emailService,
                passwordValidator,
                passwordEncoder,
                sessionRepository
        );
    }

    // Requirements: 6.2 — unregistered email returns same void response (no exception, no email sent)
    @Test
    void requestReset_unregisteredEmail_returnsVoidWithoutCallingEmailService() {
        when(userRepository.findByEmail("unknown@example.com")).thenReturn(Optional.empty());

        assertThatCode(() -> service.requestReset("unknown@example.com"))
                .doesNotThrowAnyException();

        verify(emailService, never()).sendPasswordResetEmail(any(), any());
    }

    // Requirements: 6.2 — registered email calls emailService (same void return as unregistered)
    @Test
    void requestReset_registeredEmail_callsEmailService() {
        UUID userId = UUID.randomUUID();
        User user = buildUser(userId);
        when(userRepository.findByEmail(user.getEmail())).thenReturn(Optional.of(user));
        when(passwordResetTokenRepository.save(any(PasswordResetToken.class)))
                .thenAnswer(inv -> inv.getArgument(0));

        assertThatCode(() -> service.requestReset(user.getEmail()))
                .doesNotThrowAnyException();

        verify(emailService).sendPasswordResetEmail(eq(user.getEmail()), any());
    }

    // Requirements: 6.4 — expired token is rejected with TokenExpiredException
    @Test
    void confirmReset_expiredToken_throwsTokenExpiredException() {
        String tokenValue = UUID.randomUUID().toString();
        PasswordResetToken token = buildToken(tokenValue, Instant.now().minus(1, ChronoUnit.HOURS), false);
        when(passwordResetTokenRepository.findByToken(tokenValue)).thenReturn(Optional.of(token));

        assertThatThrownBy(() -> service.confirmReset(tokenValue, "NewPass1"))
                .isInstanceOf(TokenExpiredException.class);

        verify(userRepository, never()).save(any());
        verify(sessionRepository, never()).deactivateAllByUserId(any());
    }

    // Requirements: 6.3 — successful reset deactivates all active sessions
    @Test
    void confirmReset_validToken_deactivatesAllSessions() {
        UUID userId = UUID.randomUUID();
        String tokenValue = UUID.randomUUID().toString();
        String newPassword = "NewPass1";

        PasswordResetToken token = buildToken(tokenValue, Instant.now().plus(1, ChronoUnit.HOURS), false);
        token.setUserId(userId);
        User user = buildUser(userId);

        when(passwordResetTokenRepository.findByToken(tokenValue)).thenReturn(Optional.of(token));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(passwordEncoder.encode(newPassword)).thenReturn("hashed");
        when(userRepository.save(any(User.class))).thenAnswer(inv -> inv.getArgument(0));
        when(passwordResetTokenRepository.save(any(PasswordResetToken.class))).thenAnswer(inv -> inv.getArgument(0));

        service.confirmReset(tokenValue, newPassword);

        verify(sessionRepository).deactivateAllByUserId(userId);
    }

    // Already-used token throws InvalidTokenException
    @Test
    void confirmReset_alreadyUsedToken_throwsInvalidTokenException() {
        String tokenValue = UUID.randomUUID().toString();
        PasswordResetToken token = buildToken(tokenValue, Instant.now().plus(1, ChronoUnit.HOURS), true);
        when(passwordResetTokenRepository.findByToken(tokenValue)).thenReturn(Optional.of(token));

        assertThatThrownBy(() -> service.confirmReset(tokenValue, "NewPass1"))
                .isInstanceOf(InvalidTokenException.class);

        verify(userRepository, never()).save(any());
        verify(sessionRepository, never()).deactivateAllByUserId(any());
    }

    // --- helpers ---

    private User buildUser(UUID id) {
        User u = new User();
        u.setId(id);
        u.setEmail("user@example.com");
        u.setProvider(AuthProvider.LOCAL);
        u.setStatus(AccountStatus.ACTIVE);
        u.setPasswordHash("oldHash");
        return u;
    }

    private PasswordResetToken buildToken(String tokenValue, Instant expiresAt, boolean used) {
        PasswordResetToken t = new PasswordResetToken();
        t.setId(UUID.randomUUID());
        t.setUserId(UUID.randomUUID());
        t.setToken(tokenValue);
        t.setExpiresAt(expiresAt);
        t.setUsed(used);
        return t;
    }
}
