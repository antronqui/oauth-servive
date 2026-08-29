package com.example.auth.validation;

public interface EmailValidator {
    /**
     * Validates the given email address against RFC 5322 format rules.
     *
     * @throws com.example.auth.exception.InvalidEmailException if the format is invalid
     */
    void validate(String email);
}
