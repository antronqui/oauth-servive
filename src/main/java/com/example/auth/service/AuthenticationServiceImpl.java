package com.example.auth.service;

import com.example.auth.domain.AccountStatus;
import com.example.auth.domain.User;
import com.example.auth.dto.AuthResult;
import com.example.auth.exception.AccountBlockedException;
import com.example.auth.exception.AccountNotVerifiedException;
import com.example.auth.exception.AuthenticationException;
import com.example.auth.exception.RateLimitExceededException;
import com.example.auth.repository.UserRepository;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.Optional;

@Service
public class AuthenticationServiceImpl implements AuthenticationService {

    private static final String GENERIC_ERROR = "Invalid email or password";

    private final UserRepository userRepository;
    private final TokenService tokenService;
    private final RateLimiter rateLimiter;
    private final BCryptPasswordEncoder passwordEncoder;

    public AuthenticationServiceImpl(UserRepository userRepository,
                                     TokenService tokenService,
                                     RateLimiter rateLimiter) {
        this.userRepository = userRepository;
        this.tokenService = tokenService;
        this.rateLimiter = rateLimiter;
        this.passwordEncoder = new BCryptPasswordEncoder();
    }

    @Override
    public AuthResult login(String email, String rawPassword) {
        // Verifica el rate limit antes de procesar las credenciales
        Optional<Duration> blockTime = rateLimiter.getRemainingBlockTime(email);
        if (blockTime.isPresent()) {
            throw new RateLimitExceededException(blockTime.get());
        }

        Optional<User> userOpt = userRepository.findByEmail(email);

        if (userOpt.isEmpty()) {
            rateLimiter.recordFailedAttempt(email);
            throw new AuthenticationException(GENERIC_ERROR);
        }

        User user = userOpt.get();

        if (user.getStatus() == AccountStatus.UNVERIFIED) {
            throw new AccountNotVerifiedException("Email verification required before login");
        }

        if (user.getStatus() == AccountStatus.BLOCKED) {
            throw new AccountBlockedException("Account is blocked");
        }

        if (user.getPasswordHash() == null || !passwordEncoder.matches(rawPassword, user.getPasswordHash())) {
            rateLimiter.recordFailedAttempt(email);
            throw new AuthenticationException(GENERIC_ERROR);
        }

        rateLimiter.resetAttempts(email);
        return tokenService.generateTokenPair(user);
    }
}
