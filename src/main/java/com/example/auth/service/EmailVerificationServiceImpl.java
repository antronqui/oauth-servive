package com.example.auth.service;

import com.example.auth.domain.AccountStatus;
import com.example.auth.domain.User;
import com.example.auth.domain.VerificationToken;
import com.example.auth.exception.InvalidTokenException;
import com.example.auth.exception.TokenExpiredException;
import com.example.auth.repository.UserRepository;
import com.example.auth.repository.VerificationTokenRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

@Service
public class EmailVerificationServiceImpl implements EmailVerificationService {

    private final VerificationTokenRepository verificationTokenRepository;
    private final UserRepository userRepository;

    public EmailVerificationServiceImpl(VerificationTokenRepository verificationTokenRepository,
                                        UserRepository userRepository) {
        this.verificationTokenRepository = verificationTokenRepository;
        this.userRepository = userRepository;
    }

    @Override
    @Transactional
    public void verifyEmail(String token) {
        VerificationToken verificationToken = verificationTokenRepository.findByToken(token)
                .orElseThrow(() -> new InvalidTokenException("Verification token not found"));

        if (verificationToken.getExpiresAt().isBefore(Instant.now())) {
            throw new TokenExpiredException("Verification token has expired. Please request a new one.");
        }

        if (verificationToken.isUsed()) {
            throw new InvalidTokenException("Verification token has already been used");
        }

        User user = userRepository.findById(verificationToken.getUserId())
                .orElseThrow(() -> new InvalidTokenException("User associated with token not found"));

        if (user.getStatus() == AccountStatus.ACTIVE) {
            throw new InvalidTokenException("Account is already verified");
        }

        user.setStatus(AccountStatus.ACTIVE);
        userRepository.save(user);

        verificationToken.setUsed(true);
        verificationTokenRepository.save(verificationToken);
    }
}
