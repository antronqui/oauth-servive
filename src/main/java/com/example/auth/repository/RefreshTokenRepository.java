package com.example.auth.repository;

import com.example.auth.domain.RefreshToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

import java.util.Optional;
import java.util.UUID;

public interface RefreshTokenRepository extends JpaRepository<RefreshToken, UUID> {

    Optional<RefreshToken> findByTokenHash(String tokenHash);

    // Invalida todos los refresh tokens activos de un usuario (logout-all, reset de contraseña)
    @Modifying
    @Query("UPDATE RefreshToken r SET r.active = false WHERE r.userId = :userId AND r.active = true")
    void deactivateAllByUserId(UUID userId);
}
