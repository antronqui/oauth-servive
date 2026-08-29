package com.example.auth.service;

import com.example.auth.dto.GoogleUserInfo;
import org.springframework.stereotype.Service;

/**
 * Stub implementation of GoogleOAuthClient.
 * Real implementation requires Google API credentials which are out of scope.
 */
@Service
public class GoogleOAuthClientImpl implements GoogleOAuthClient {

    @Override
    public GoogleUserInfo exchangeCode(String authorizationCode) {
        throw new UnsupportedOperationException(
                "GoogleOAuthClientImpl is a stub. Real Google API credentials are required.");
    }
}
