package com.example.auth.service;

import com.example.auth.domain.AccountStatus;
import com.example.auth.domain.AuthProvider;
import com.example.auth.domain.User;
import com.example.auth.dto.AuthResult;
import com.example.auth.dto.GoogleUserInfo;
import com.example.auth.exception.GoogleAuthException;
import com.example.auth.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class GoogleAuthServiceTest {

    @Mock
    private GoogleOAuthClient googleOAuthClient;

    @Mock
    private UserRepository userRepository;

    @Mock
    private TokenService tokenService;

    private GoogleAuthService googleAuthService;

    @BeforeEach
    void setUp() {
        googleAuthService = new GoogleAuthServiceImpl(googleOAuthClient, userRepository, tokenService);
    }

    // Test 1 (Req 4.5): first Google login with unknown email creates a new ACTIVE GOOGLE user
    @Test
    void handleCallback_newEmail_createsActiveGoogleUserAndReturnsAuthResult() {
        GoogleUserInfo googleUserInfo = new GoogleUserInfo("google-id-123", "new@example.com", "New User");
        when(googleOAuthClient.exchangeCode("auth-code")).thenReturn(googleUserInfo);
        when(userRepository.findByEmail("new@example.com")).thenReturn(Optional.empty());

        User savedUser = new User();
        savedUser.setId(UUID.randomUUID());
        savedUser.setEmail("new@example.com");
        savedUser.setDisplayName("New User");
        savedUser.setGoogleId("google-id-123");
        savedUser.setProvider(AuthProvider.GOOGLE);
        savedUser.setStatus(AccountStatus.ACTIVE);
        when(userRepository.save(any(User.class))).thenReturn(savedUser);
        when(tokenService.generateToken(savedUser)).thenReturn("jwt-token");

        AuthResult result = googleAuthService.handleCallback("auth-code");

        assertThat(result).isNotNull();
        assertThat(result.token()).isEqualTo("jwt-token");
        assertThat(result.email()).isEqualTo("new@example.com");

        ArgumentCaptor<User> userCaptor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(userCaptor.capture());
        User captured = userCaptor.getValue();
        assertThat(captured.getProvider()).isEqualTo(AuthProvider.GOOGLE);
        assertThat(captured.getStatus()).isEqualTo(AccountStatus.ACTIVE);
        assertThat(captured.getGoogleId()).isEqualTo("google-id-123");
        assertThat(captured.getEmail()).isEqualTo("new@example.com");
    }

    // Test 2 (Req 4.3): existing LOCAL user with matching email gets provider updated to BOTH
    @Test
    void handleCallback_existingLocalUser_linksGoogleAndUpdatesProviderToBoth() {
        GoogleUserInfo googleUserInfo = new GoogleUserInfo("google-id-456", "existing@example.com", "Existing User");
        when(googleOAuthClient.exchangeCode("auth-code")).thenReturn(googleUserInfo);

        User existingUser = new User();
        existingUser.setId(UUID.randomUUID());
        existingUser.setEmail("existing@example.com");
        existingUser.setPasswordHash("hashed-password");
        existingUser.setProvider(AuthProvider.LOCAL);
        existingUser.setStatus(AccountStatus.ACTIVE);
        when(userRepository.findByEmail("existing@example.com")).thenReturn(Optional.of(existingUser));

        User updatedUser = new User();
        updatedUser.setId(existingUser.getId());
        updatedUser.setEmail("existing@example.com");
        updatedUser.setPasswordHash("hashed-password");
        updatedUser.setProvider(AuthProvider.BOTH);
        updatedUser.setGoogleId("google-id-456");
        updatedUser.setStatus(AccountStatus.ACTIVE);
        when(userRepository.save(existingUser)).thenReturn(updatedUser);
        when(tokenService.generateToken(updatedUser)).thenReturn("jwt-token-linked");

        AuthResult result = googleAuthService.handleCallback("auth-code");

        assertThat(result).isNotNull();
        assertThat(result.token()).isEqualTo("jwt-token-linked");

        // Verify the existing user was updated with BOTH provider and googleId
        assertThat(existingUser.getProvider()).isEqualTo(AuthProvider.BOTH);
        assertThat(existingUser.getGoogleId()).isEqualTo("google-id-456");
        verify(userRepository).save(existingUser);
    }

    // Test 3 (Req 4.4): Google error (exception thrown) causes GoogleAuthException with descriptive message
    @Test
    void handleCallback_googleThrowsException_throwsGoogleAuthExceptionWithDescriptiveMessage() {
        when(googleOAuthClient.exchangeCode("bad-code"))
                .thenThrow(new RuntimeException("OAuth server error"));

        assertThatThrownBy(() -> googleAuthService.handleCallback("bad-code"))
                .isInstanceOf(GoogleAuthException.class)
                .hasMessageContaining("Google authentication failed");

        verify(userRepository, never()).findByEmail(any());
        verify(userRepository, never()).save(any());
    }

    // Test 4: null returned from exchangeCode throws GoogleAuthException
    @Test
    void handleCallback_nullGoogleUserInfo_throwsGoogleAuthException() {
        when(googleOAuthClient.exchangeCode("auth-code")).thenReturn(null);

        assertThatThrownBy(() -> googleAuthService.handleCallback("auth-code"))
                .isInstanceOf(GoogleAuthException.class)
                .hasMessageContaining("Google authentication failed");

        verify(userRepository, never()).findByEmail(any());
        verify(userRepository, never()).save(any());
    }
}
