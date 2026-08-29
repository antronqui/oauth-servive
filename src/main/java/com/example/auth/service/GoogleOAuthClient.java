package com.example.auth.service;

import com.example.auth.dto.GoogleUserInfo;

public interface GoogleOAuthClient {
    GoogleUserInfo exchangeCode(String authorizationCode);
}
