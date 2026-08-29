package com.example.auth.service;

import com.example.auth.domain.AccountStatus;
import com.example.auth.domain.AuthProvider;
import com.example.auth.domain.User;
import com.example.auth.domain.VerificationToken;
import com.example.auth.exception.InvalidTokenException;
import com.example.auth.exception.TokenExpiredException;
import com.example.auth.repository.UserRepository;
import com.example.auth.repository.VerificationTokenRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class EmailVerificationServiceTest {

    @Mock private VerificationTokenRepository verificationTokenRepository;
    @Mock private UserRepository userRepository;

    private EmailVerificationService service;

    @BeforeEach
    void setUp() {
        service = new EmailVerificationServiceImpl(verificationTokenRepository, userRepository);
    }

    // Requirements: 2.2 — expired token is rejected
    @Test
    void verifyEmail_expiredToken_throwsTokenExpiredException() {
        String tokenValue = UUID.randomUUID().toString();
        VerificationToken token = buildToken(tokenValue, Instant.now().minus(1, ChronoUnit.HOURS), false);
        when(verificationTokenRepository.findByToken(tokenValue)).thenReturn(Optional.of(token));

        assertThatThrownBy(() -> service.verifyEmail(tokenValue))
                .isInstanceOf(TokenExpiredException.class);

        verify(userRepository, never()).save(any());
    }

    // Requirements: 2.3 — valid token activates an UNVERIFIED account
    @Test
    void verifyEmail_validToken_activatesUnverifiedAccount() {
        UUID userId = UUID.randomUUID();
        String tokenValue = UUID.randomUUID().toString();

        VerificationToken token = buildToken(tokenValue, Instant.now().plus(1, ChronoUnit.HOURS), false);
        token.setUserId(userId);

        User user = buildUser(userId, AccountStatus.UNVERIFIED);

        when(verificationTokenRepository.findByToken(tokenValue)).thenReturn(Optional.of(token));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(userRepository.save(any(User.class))).thenAnswer(inv -> inv.getArgument(0));
        when(verificationTokenRepository.save(any(VerificationToken.class))).thenAnswer(inv -> inv.getArgument(0));

        service.verifyEmail(tokenValue);

        verify(userRepository).save(argThat(u -> u.getStatus() == AccountStatus.ACTIVE));
        verify(verificationTokenRepository).save(argThat(t -> t.isUsed()));
    }

    // Requirements: 2.4 — resendVerificationEmail invalidates previous tokens before creating a new one
    @Test
    void resendVerificationEmail_invalidatesPreviousTokensBeforeCreatingNew() {
        String email = "user@example.com";
        UUID userId = UUID.randomUUID();
        User user = buildUser(userId, AccountStatus.UNVERIFIED);
        user.setEmail(email);

        when(userRepository.findByEmail(email)).thenReturn(Optional.of(user));
        when(verificationTokenRepository.save(any(VerificationToken.class))).thenAnswer(inv -> inv.getArgument(0));

        EmailService emailService = mock(EmailService.class);
        UserRegistrationService registrationService = new UserRegistrationServiceImpl(
                userRepository,
                verificationTokenRepository,
                null,
                null,
                null,
                emailService
        );

        registrationService.resendVerificationEmail(email);

        // invalidation must happen before a new token is saved
        var inOrder = inOrder(verificationTokenRepository);
        inOrder.verify(verificationTokenRepository).invalidateAllByUserId(eq(userId));
        inOrder.verify(verificationTokenRepository).save(any(VerificationToken.class));
    }

    // Token not found throws InvalidTokenException
    @Test
    void verifyEmail_tokenNotFound_throwsInvalidTokenException() {
        String tokenValue = "nonexistent-token";
        when(verificationTokenRepository.findByToken(tokenValue)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.verifyEmail(tokenValue))
                .isInstanceOf(InvalidTokenException.class);
    }

    // Already used token throws InvalidTokenException
    @Test
    void verifyEmail_alreadyUsedToken_throwsInvalidTokenException() {
        String tokenValue = UUID.randomUUID().toString();
        VerificationToken token = buildToken(tokenValue, Instant.now().plus(1, ChronoUnit.HOURS), true);
        when(verificationTokenRepository.findByToken(tokenValue)).thenReturn(Optional.of(token));

        assertThatThrownBy(() -> service.verifyEmail(tokenValue))
                .isInstanceOf(InvalidTokenException.class);

        verify(userRepository, never()).save(any());
    }

    // Valid token activates account and marks token as used
    @Test
    void verifyEmail_validToken_marksTokenAsUsed() {
        UUID userId = UUID.randomUUID();
        String tokenValue = UUID.randomUUID().toString();

        VerificationToken token = buildToken(tokenValue, Instant.now().plus(1, ChronoUnit.HOURS), false);
        token.setUserId(userId);

        User user = buildUser(userId, AccountStatus.UNVERIFIED);

        when(verificationTokenRepository.findByToken(tokenValue)).thenReturn(Optional.of(token));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(userRepository.save(any(User.class))).thenAnswer(inv -> inv.getArgument(0));
        when(verificationTokenRepository.save(any(VerificationToken.class))).thenAnswer(inv -> inv.getArgument(0));

        service.verifyEmail(tokenValue);

        verify(verificationTokenRepository).save(argThat(t -> t.isUsed()));
    }

    // --- helpers ---

    private VerificationToken buildToken(String tokenValue, Instant expiresAt, boolean used) {
        VerificationToken t = new VerificationToken();
        t.setId(UUID.randomUUID());
        t.setUserId(UUID.randomUUID());
        t.setToken(tokenValue);
        t.setExpiresAt(expiresAt);
        t.setUsed(used);
        return t;
    }

    private User buildUser(UUID id, AccountStatus status) {
        User u = new User();
        u.setId(id);
        u.setEmail("user@example.com");
        u.setProvider(AuthProvider.LOCAL);
        u.setStatus(status);
        return u;
    }
}
