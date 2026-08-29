package com.example.auth.service;

public interface EmailVerificationService {
    void verifyEmail(String token);
}
