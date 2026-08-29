package com.example.auth.service;

public interface LogoutService {
    /**
     * Invalidates the given JWT token (adds to blacklist) and deactivates the associated session.
     * Throws InvalidTokenException if the token is invalid or already expired.
     */
    void logout(String token);
}
