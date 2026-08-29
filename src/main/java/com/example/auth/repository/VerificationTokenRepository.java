package com.example.auth.repository;

import com.example.auth.domain.VerificationToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface VerificationTokenRepository extends JpaRepository<VerificationToken, UUID> {

    Optional<VerificationToken> findByToken(String token);

    List<VerificationToken> findByUserIdAndUsedFalse(UUID userId);

    @Modifying
    @Query("UPDATE VerificationToken vt SET vt.used = true WHERE vt.userId = :userId AND vt.used = false")
    void invalidateAllByUserId(UUID userId);
}
