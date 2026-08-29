package com.example.auth.repository;

import com.example.auth.domain.Session;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface SessionRepository extends JpaRepository<Session, UUID> {

    Optional<Session> findByTokenId(String tokenId);

    List<Session> findByUserIdAndActiveTrue(UUID userId);

    @Modifying
    @Query("UPDATE Session s SET s.active = false WHERE s.userId = :userId AND s.active = true")
    void deactivateAllByUserId(UUID userId);
}
