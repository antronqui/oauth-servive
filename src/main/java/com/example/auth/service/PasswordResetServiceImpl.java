package com.example.auth.service;

import com.example.auth.domain.PasswordResetToken;
import com.example.auth.exception.InvalidTokenException;
import com.example.auth.exception.TokenExpiredException;
import com.example.auth.repository.PasswordResetTokenRepository;
import com.example.auth.repository.SessionRepository;
import com.example.auth.repository.UserRepository;
import com.example.auth.validation.PasswordValidator;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.UUID;

@Service
public class PasswordResetServiceImpl implements PasswordResetService {

    private final UserRepository userRepository;
    private final PasswordResetTokenRepository passwordResetTokenRepository;
    private final EmailService emailService;
    private final PasswordValidator passwordValidator;
    private final PasswordEncoder passwordEncoder;
    private final SessionRepository sessionRepository;

    public PasswordResetServiceImpl(UserRepository userRepository,
                                    PasswordResetTokenRepository passwordResetTokenRepository,
                                    EmailService emailService,
                                    PasswordValidator passwordValidator,
                                    PasswordEncoder passwordEncoder,
                                    SessionRepository sessionRepository) {
        this.userRepository = userRepository;
        this.passwordResetTokenRepository = passwordResetTokenRepository;
        this.emailService = emailService;
        this.passwordValidator = passwordValidator;
        this.passwordEncoder = passwordEncoder;
        this.sessionRepository = sessionRepository;
    }

    @Override
    @Transactional
    public void requestReset(String email) {
        // Anti-enumeration: silently return if email not found (Req 6.2)
        userRepository.findByEmail(email).ifPresent(user -> {
            // Invalidate all previous reset tokens for this user (Req 6.5)
            passwordResetTokenRepository.invalidateAllByUserId(user.getId());

            // Generate new reset token with 1-hour expiration (Req 6.1)
            PasswordResetToken resetToken = new PasswordResetToken();
            resetToken.setUserId(user.getId());
            resetToken.setToken(UUID.randomUUID().toString());
            resetToken.setExpiresAt(Instant.now().plusSeconds(3600));
            resetToken.setUsed(false);
            passwordResetTokenRepository.save(resetToken);

            // Send reset email
            emailService.sendPasswordResetEmail(email, resetToken.getToken());
        });
    }

    @Override
    @Transactional
    public void confirmReset(String resetToken, String newPassword) {
        // 1. Look up token; throw if not found
        PasswordResetToken token = passwordResetTokenRepository.findByToken(resetToken)
                .orElseThrow(() -> new InvalidTokenException("Reset token not found"));

        // 2. Check expiration (Req 6.4)
        if (token.getExpiresAt().isBefore(Instant.now())) {
            throw new TokenExpiredException("Reset token has expired");
        }

        // 3. Check if already used
        if (token.isUsed()) {
            throw new InvalidTokenException("Reset token has already been used");
        }

        // 4. Validate new password
        passwordValidator.validate(newPassword);

        // 5. Look up user
        var user = userRepository.findById(token.getUserId())
                .orElseThrow(() -> new InvalidTokenException("User not found for reset token"));

        // 6. Hash and update password (Req 6.3)
        user.setPasswordHash(passwordEncoder.encode(newPassword));

        // 7. Save user
        userRepository.save(user);

        // 8. Mark token as used
        token.setUsed(true);
        passwordResetTokenRepository.save(token);

        // 9. Invalidate all active sessions (Req 6.3)
        sessionRepository.deactivateAllByUserId(user.getId());
    }
}
