package com.example.auth.service;

import com.example.auth.dto.UserRegistrationResult;

public interface UserRegistrationService {
    UserRegistrationResult register(String email, String rawPassword);
    void resendVerificationEmail(String email);
}
