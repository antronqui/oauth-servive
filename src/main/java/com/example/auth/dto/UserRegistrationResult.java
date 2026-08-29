package com.example.auth.dto;

import java.util.UUID;

public record UserRegistrationResult(UUID userId, String email, boolean emailSent) {
}
