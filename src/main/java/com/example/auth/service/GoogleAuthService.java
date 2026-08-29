package com.example.auth.service;

import com.example.auth.dto.AuthResult;

public interface GoogleAuthService {
    AuthResult handleCallback(String authorizationCode);
}
