package com.example.auth.dto;

import com.example.auth.domain.Role;

import java.util.UUID;

public record TokenClaims(UUID userId, String email, String tokenId, Role role) {}
