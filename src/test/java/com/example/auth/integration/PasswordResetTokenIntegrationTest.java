package com.example.auth.integration;

import com.example.auth.domain.PasswordResetToken;
import com.example.auth.dto.TokenClaims;
import com.example.auth.repository.PasswordResetTokenRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Integration test: persists a PasswordResetToken and retrieves it
 * using the tokenId from a TokenClaims DTO.
 */
@SpringBootTest
@ActiveProfiles("test")
@Transactional
class PasswordResetTokenIntegrationTest {

    @Autowired
    private PasswordResetTokenRepository repository;

    @Test
    void saveAndRetrievePasswordResetToken_usingTokenClaimsId() {
        // --- Arrange ---
        UUID userId = UUID.randomUUID();
        String rawToken = UUID.randomUUID().toString(); // the raw token string stored in DB

        PasswordResetToken token = new PasswordResetToken();
        token.setUserId(userId);
        token.setToken(rawToken);
        token.setExpiresAt(Instant.now().plus(1, ChronoUnit.HOURS));
        token.setUsed(false);

        // --- Act: save ---
        PasswordResetToken saved = repository.save(token);
        assertNotNull(saved.getId(), "El ID generado no debe ser nulo");

        // Simulate what TokenService would produce: tokenId = the DB UUID as string
        TokenClaims claims = new TokenClaims(userId, "user@example.com", saved.getId().toString());

        // --- Act: retrieve using tokenId from TokenClaims ---
        UUID tokenId = UUID.fromString(claims.tokenId());
        Optional<PasswordResetToken> found = repository.findById(tokenId);

        // --- Assert ---
        assertTrue(found.isPresent(), "El token debe existir en la base de datos");

        PasswordResetToken retrieved = found.get();
        assertEquals(saved.getId(),    retrieved.getId(),      "IDs deben coincidir");
        assertEquals(userId,           retrieved.getUserId(),  "userId debe coincidir");
        assertEquals(rawToken,         retrieved.getToken(),   "token raw debe coincidir");
        assertFalse(retrieved.isUsed(),                        "used debe ser false");
        assertNotNull(retrieved.getExpiresAt(),                "expiresAt no debe ser nulo");
    }
}
