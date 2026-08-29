package com.example.auth.repository;

import com.example.auth.domain.PasswordResetToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface PasswordResetTokenRepository extends JpaRepository<PasswordResetToken, UUID> {

    Optional<PasswordResetToken> findByToken(String token);

    List<PasswordResetToken> findByUserIdAndUsedFalse(UUID userId);

    @Modifying
    @Query("UPDATE PasswordResetToken prt SET prt.used = true WHERE prt.userId = :userId AND prt.used = false")
    void invalidateAllByUserId(UUID userId);
}
