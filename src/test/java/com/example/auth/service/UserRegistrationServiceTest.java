package com.example.auth.service;

import com.example.auth.domain.AccountStatus;
import com.example.auth.domain.AuthProvider;
import com.example.auth.domain.User;
import com.example.auth.domain.VerificationToken;
import com.example.auth.dto.UserRegistrationResult;
import com.example.auth.exception.DuplicateEmailException;
import com.example.auth.repository.UserRepository;
import com.example.auth.repository.VerificationTokenRepository;
import com.example.auth.validation.EmailValidator;
import com.example.auth.validation.PasswordValidator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class UserRegistrationServiceTest {

    @Mock private UserRepository userRepository;
    @Mock private VerificationTokenRepository verificationTokenRepository;
    @Mock private PasswordEncoder passwordEncoder;
    @Mock private EmailValidator emailValidator;
    @Mock private PasswordValidator passwordValidator;
    @Mock private EmailService emailService;

    private UserRegistrationService service;

    @BeforeEach
    void setUp() {
        service = new UserRegistrationServiceImpl(
                userRepository,
                verificationTokenRepository,
                passwordEncoder,
                emailValidator,
                passwordValidator,
                emailService
        );
    }

    // Requirements: 1.2
    @Test
    void register_duplicateEmail_throwsDuplicateEmailException() {
        String email = "existing@example.com";
        when(userRepository.existsByEmail(email)).thenReturn(true);

        assertThatThrownBy(() -> service.register(email, "Password1"))
                .isInstanceOf(DuplicateEmailException.class)
                .hasMessageContaining(email);

        verify(userRepository, never()).save(any());
    }

    // Requirements: 1.4
    @Test
    void register_emailServiceFails_returnsResultWithEmailSentFalse() {
        String email = "user@example.com";
        String rawPassword = "Password1";

        when(userRepository.existsByEmail(email)).thenReturn(false);
        when(passwordEncoder.encode(rawPassword)).thenReturn("hashed");

        User savedUser = new User();
        savedUser.setId(UUID.randomUUID());
        savedUser.setEmail(email);
        savedUser.setStatus(AccountStatus.UNVERIFIED);
        savedUser.setProvider(AuthProvider.LOCAL);
        when(userRepository.save(any(User.class))).thenReturn(savedUser);
        when(verificationTokenRepository.save(any(VerificationToken.class)))
                .thenAnswer(inv -> inv.getArgument(0));

        doThrow(new RuntimeException("SMTP unavailable"))
                .when(emailService).sendVerificationEmail(anyString(), anyString());

        UserRegistrationResult result = service.register(email, rawPassword);

        assertThat(result.emailSent()).isFalse();
        assertThat(result.email()).isEqualTo(email);
        assertThat(result.userId()).isEqualTo(savedUser.getId());
        // Account must still be saved despite email failure
        verify(userRepository).save(any(User.class));
        verify(verificationTokenRepository).save(any(VerificationToken.class));
    }

    // Requirements: 1.1
    @Test
    void register_validCredentials_returnsResultWithEmailSentTrue() {
        String email = "newuser@example.com";
        String rawPassword = "Password1";

        when(userRepository.existsByEmail(email)).thenReturn(false);
        when(passwordEncoder.encode(rawPassword)).thenReturn("hashed");

        User savedUser = new User();
        savedUser.setId(UUID.randomUUID());
        savedUser.setEmail(email);
        savedUser.setStatus(AccountStatus.UNVERIFIED);
        savedUser.setProvider(AuthProvider.LOCAL);
        when(userRepository.save(any(User.class))).thenReturn(savedUser);
        when(verificationTokenRepository.save(any(VerificationToken.class)))
                .thenAnswer(inv -> inv.getArgument(0));

        doNothing().when(emailService).sendVerificationEmail(anyString(), anyString());

        UserRegistrationResult result = service.register(email, rawPassword);

        assertThat(result.emailSent()).isTrue();
        assertThat(result.email()).isEqualTo(email);
        assertThat(result.userId()).isEqualTo(savedUser.getId());

        ArgumentCaptor<User> userCaptor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(userCaptor.capture());
        assertThat(userCaptor.getValue().getStatus()).isEqualTo(AccountStatus.UNVERIFIED);
        assertThat(userCaptor.getValue().getProvider()).isEqualTo(AuthProvider.LOCAL);
    }
}
