package com.example.auth.validation;

public interface PasswordValidator {
    /**
     * Validates the given password against the rules:
     * - Minimum 8 characters
     * - At least one uppercase letter
     * - At least one lowercase letter
     * - At least one digit
     *
     * @throws com.example.auth.exception.PasswordValidationException if any rule is violated
     */
    void validate(String password);
}
