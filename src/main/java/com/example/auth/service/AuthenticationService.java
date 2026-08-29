package com.example.auth.service;

import com.example.auth.dto.AuthResult;

public interface AuthenticationService {

    /**
     * Authenticates a user with email and raw password.
     * Returns an AuthResult with a JWT token on success.
     * Throws AuthenticationException with a generic message on failure (does not reveal which field is wrong).
     * Throws AccountNotVerifiedException if the account is UNVERIFIED.
     * Throws AccountBlockedException if the account is BLOCKED.
     */
    AuthResult login(String email, String rawPassword);
}
