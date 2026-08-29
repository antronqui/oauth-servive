package com.example.auth.service;

import com.example.auth.domain.AccountStatus;
import com.example.auth.domain.AuthProvider;
import com.example.auth.domain.User;
import com.example.auth.dto.AuthResult;
import com.example.auth.dto.GoogleUserInfo;
import com.example.auth.exception.GoogleAuthException;
import com.example.auth.repository.UserRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

@Service
public class GoogleAuthServiceImpl implements GoogleAuthService {

    private final GoogleOAuthClient googleOAuthClient;
    private final UserRepository userRepository;
    private final TokenService tokenService;

    public GoogleAuthServiceImpl(GoogleOAuthClient googleOAuthClient,
                                 UserRepository userRepository,
                                 TokenService tokenService) {
        this.googleOAuthClient = googleOAuthClient;
        this.userRepository = userRepository;
        this.tokenService = tokenService;
    }

    @Override
    @Transactional
    public AuthResult handleCallback(String authorizationCode) {
        GoogleUserInfo googleUserInfo;
        try {
            googleUserInfo = googleOAuthClient.exchangeCode(authorizationCode);
        } catch (Exception e) {
            throw new GoogleAuthException("Google authentication failed: unable to exchange authorization code", e);
        }

        if (googleUserInfo == null) {
            throw new GoogleAuthException("Google authentication failed: no user information returned");
        }

        Optional<User> existingUser = userRepository.findByEmail(googleUserInfo.email());

        User user;
        if (existingUser.isPresent()) {
            user = existingUser.get();
            if (user.getProvider() == AuthProvider.LOCAL) {
                // Link Google to existing LOCAL account
                user.setProvider(AuthProvider.BOTH);
                user.setGoogleId(googleUserInfo.googleId());
                user = userRepository.save(user);
            }
            // GOOGLE or BOTH: just retrieve, no changes needed
        } else {
            // Create new account
            user = new User();
            user.setEmail(googleUserInfo.email());
            user.setDisplayName(googleUserInfo.displayName());
            user.setGoogleId(googleUserInfo.googleId());
            user.setProvider(AuthProvider.GOOGLE);
            user.setStatus(AccountStatus.ACTIVE);
            user = userRepository.save(user);
        }

        return tokenService.generateTokenPair(user);
    }
}
