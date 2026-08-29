package com.example.auth.service;

import com.example.auth.domain.AccountStatus;
import com.example.auth.domain.AuthProvider;
import com.example.auth.domain.User;
import com.example.auth.dto.AuthResult;
import com.example.auth.exception.AccountBlockedException;
import com.example.auth.exception.AccountNotVerifiedException;
import com.example.auth.exception.AuthenticationException;
import com.example.auth.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthenticationServiceTest {

    @Mock
    private UserRepository userRepository;

    @Mock
    private TokenService tokenService;

    @Mock
    private RateLimiter rateLimiter;

    private AuthenticationService authService;

    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();
    private static final String RAW_PASSWORD = "Password1";
    private static final String GENERIC_ERROR = "Invalid email or password";

    @BeforeEach
    void setUp() {
        authService = new AuthenticationServiceImpl(userRepository, tokenService, rateLimiter);
    }

    private User buildUser(AccountStatus status) {
        User user = new User();
        user.setId(UUID.randomUUID());
        user.setEmail("user@example.com");
        user.setPasswordHash(encoder.encode(RAW_PASSWORD));
        user.setProvider(AuthProvider.LOCAL);
        user.setStatus(status);
        return user;
    }

    // Test 1 (Req 3.1): valid credentials return AuthResult with non-null token
    @Test
    void login_validCredentials_returnsAuthResultWithToken() {
        User user = buildUser(AccountStatus.ACTIVE);
        when(rateLimiter.getRemainingBlockTime(user.getEmail())).thenReturn(Optional.empty());
        when(userRepository.findByEmail(user.getEmail())).thenReturn(Optional.of(user));
        when(tokenService.generateToken(user)).thenReturn("jwt-token-value");

        AuthResult result = authService.login(user.getEmail(), RAW_PASSWORD);

        assertThat(result).isNotNull();
        assertThat(result.token()).isNotNull();
        assertThat(result.token()).isEqualTo("jwt-token-value");
        assertThat(result.userId()).isEqualTo(user.getId());
        assertThat(result.email()).isEqualTo(user.getEmail());
        verify(rateLimiter).resetAttempts(user.getEmail());
    }

    // Test 2 (Req 3.2): UNVERIFIED account throws AccountNotVerifiedException
    @Test
    void login_unverifiedAccount_throwsAccountNotVerifiedException() {
        User user = buildUser(AccountStatus.UNVERIFIED);
        when(rateLimiter.getRemainingBlockTime(user.getEmail())).thenReturn(Optional.empty());
        when(userRepository.findByEmail(user.getEmail())).thenReturn(Optional.of(user));

        assertThatThrownBy(() -> authService.login(user.getEmail(), RAW_PASSWORD))
                .isInstanceOf(AccountNotVerifiedException.class);
    }

    // Test 3 (Req 3.2): wrong password throws AuthenticationException with generic message
    @Test
    void login_wrongPassword_throwsGenericAuthenticationException() {
        User user = buildUser(AccountStatus.ACTIVE);
        when(rateLimiter.getRemainingBlockTime(user.getEmail())).thenReturn(Optional.empty());
        when(userRepository.findByEmail(user.getEmail())).thenReturn(Optional.of(user));

        assertThatThrownBy(() -> authService.login(user.getEmail(), "WrongPass1"))
                .isInstanceOf(AuthenticationException.class)
                .hasMessage(GENERIC_ERROR);
    }

    // Test 4 (Req 3.2): unknown email throws AuthenticationException with identical message to wrong password
    @Test
    void login_unknownEmail_throwsSameGenericMessageAsWrongPassword() {
        String unknownEmail = "nobody@example.com";
        when(rateLimiter.getRemainingBlockTime(unknownEmail)).thenReturn(Optional.empty());
        when(userRepository.findByEmail(unknownEmail)).thenReturn(Optional.empty());

        // Capture message from unknown email case
        String unknownEmailMessage = null;
        try {
            authService.login(unknownEmail, RAW_PASSWORD);
        } catch (AuthenticationException e) {
            unknownEmailMessage = e.getMessage();
        }

        // Capture message from wrong password case
        User user = buildUser(AccountStatus.ACTIVE);
        when(rateLimiter.getRemainingBlockTime(user.getEmail())).thenReturn(Optional.empty());
        when(userRepository.findByEmail(user.getEmail())).thenReturn(Optional.of(user));

        String wrongPasswordMessage = null;
        try {
            authService.login(user.getEmail(), "WrongPass1");
        } catch (AuthenticationException e) {
            wrongPasswordMessage = e.getMessage();
        }

        assertThat(unknownEmailMessage).isNotNull();
        assertThat(wrongPasswordMessage).isNotNull();
        assertThat(unknownEmailMessage).isEqualTo(wrongPasswordMessage);
    }

    // Test 5: BLOCKED account throws AccountBlockedException
    @Test
    void login_blockedAccount_throwsAccountBlockedException() {
        User user = buildUser(AccountStatus.BLOCKED);
        when(rateLimiter.getRemainingBlockTime(user.getEmail())).thenReturn(Optional.empty());
        when(userRepository.findByEmail(user.getEmail())).thenReturn(Optional.of(user));

        assertThatThrownBy(() -> authService.login(user.getEmail(), RAW_PASSWORD))
                .isInstanceOf(AccountBlockedException.class);
    }
}
