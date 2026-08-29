package com.example.auth;

import com.example.auth.domain.*;
import com.example.auth.repository.*;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.test.context.ActiveProfiles;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

@DataJpaTest
@ActiveProfiles("test")
class DomainModelTest {

    @Autowired UserRepository userRepository;
    @Autowired SessionRepository sessionRepository;
    @Autowired VerificationTokenRepository verificationTokenRepository;
    @Autowired PasswordResetTokenRepository passwordResetTokenRepository;

    @Test
    void userCanBePersistedAndRetrievedByEmail() {
        User user = new User();
        user.setEmail("test@example.com");
        user.setPasswordHash("$2a$12$hashed");
        user.setProvider(AuthProvider.LOCAL);
        user.setStatus(AccountStatus.UNVERIFIED);
        user.setDisplayName("Test User");
        userRepository.save(user);

        Optional<User> found = userRepository.findByEmail("test@example.com");
        assertThat(found).isPresent();
        assertThat(found.get().getStatus()).isEqualTo(AccountStatus.UNVERIFIED);
        assertThat(found.get().getProvider()).isEqualTo(AuthProvider.LOCAL);
        assertThat(found.get().getCreatedAt()).isNotNull();
        assertThat(found.get().getUpdatedAt()).isNotNull();
    }

    @Test
    void sessionCanBePersistedAndRetrievedByTokenId() {
        String tokenId = UUID.randomUUID().toString();
        Session session = new Session();
        session.setUserId(UUID.randomUUID());
        session.setTokenId(tokenId);
        session.setExpiresAt(Instant.now().plusSeconds(86400));
        session.setActive(true);
        sessionRepository.save(session);

        Optional<Session> found = sessionRepository.findByTokenId(tokenId);
        assertThat(found).isPresent();
        assertThat(found.get().isActive()).isTrue();
    }

    @Test
    void verificationTokenCanBePersistedAndRetrievedByToken() {
        String tokenValue = UUID.randomUUID().toString();
        VerificationToken vt = new VerificationToken();
        vt.setUserId(UUID.randomUUID());
        vt.setToken(tokenValue);
        vt.setExpiresAt(Instant.now().plusSeconds(86400));
        vt.setUsed(false);
        verificationTokenRepository.save(vt);

        Optional<VerificationToken> found = verificationTokenRepository.findByToken(tokenValue);
        assertThat(found).isPresent();
        assertThat(found.get().isUsed()).isFalse();
    }

    @Test
    void passwordResetTokenCanBePersistedAndRetrievedByToken() {
        String tokenValue = UUID.randomUUID().toString();
        PasswordResetToken prt = new PasswordResetToken();
        prt.setUserId(UUID.randomUUID());
        prt.setToken(tokenValue);
        prt.setExpiresAt(Instant.now().plusSeconds(3600));
        prt.setUsed(false);
        passwordResetTokenRepository.save(prt);

        Optional<PasswordResetToken> found = passwordResetTokenRepository.findByToken(tokenValue);
        assertThat(found).isPresent();
        assertThat(found.get().isUsed()).isFalse();
    }

    @Test
    void invalidateAllVerificationTokensByUserId() {
        UUID userId = UUID.randomUUID();
        for (int i = 0; i < 3; i++) {
            VerificationToken vt = new VerificationToken();
            vt.setUserId(userId);
            vt.setToken(UUID.randomUUID().toString());
            vt.setExpiresAt(Instant.now().plusSeconds(86400));
            vt.setUsed(false);
            verificationTokenRepository.save(vt);
        }

        verificationTokenRepository.invalidateAllByUserId(userId);

        assertThat(verificationTokenRepository.findByUserIdAndUsedFalse(userId)).isEmpty();
    }

    @Test
    void deactivateAllSessionsByUserId() {
        UUID userId = UUID.randomUUID();
        for (int i = 0; i < 2; i++) {
            Session s = new Session();
            s.setUserId(userId);
            s.setTokenId(UUID.randomUUID().toString());
            s.setExpiresAt(Instant.now().plusSeconds(86400));
            s.setActive(true);
            sessionRepository.save(s);
        }

        sessionRepository.deactivateAllByUserId(userId);

        assertThat(sessionRepository.findByUserIdAndActiveTrue(userId)).isEmpty();
    }

    @Test
    void authProviderEnumHasExpectedValues() {
        assertThat(AuthProvider.values()).containsExactlyInAnyOrder(
                AuthProvider.LOCAL, AuthProvider.GOOGLE, AuthProvider.BOTH);
    }

    @Test
    void accountStatusEnumHasExpectedValues() {
        assertThat(AccountStatus.values()).containsExactlyInAnyOrder(
                AccountStatus.UNVERIFIED, AccountStatus.ACTIVE, AccountStatus.BLOCKED);
    }
}
