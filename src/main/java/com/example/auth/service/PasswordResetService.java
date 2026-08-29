package com.example.auth.service;

public interface PasswordResetService {
    void requestReset(String email);
    void confirmReset(String resetToken, String newPassword);
}
