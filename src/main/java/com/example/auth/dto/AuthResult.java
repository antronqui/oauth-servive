package com.example.auth.dto;

import java.util.UUID;

public record AuthResult(
        String accessToken,
        String refreshToken,
        long expiresIn,   // segundos hasta que expira el access token
        UUID userId,
        String email
) {}
