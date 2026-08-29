package com.example.auth.service;

import com.example.auth.domain.AccountStatus;
import com.example.auth.domain.AuthProvider;
import com.example.auth.domain.User;
import com.example.auth.domain.VerificationToken;
import com.example.auth.dto.UserRegistrationResult;
import com.example.auth.exception.DuplicateEmailException;
import com.example.auth.repository.UserRepository;
import com.example.auth.repository.VerificationTokenRepository;
import com.example.auth.validation.EmailValidator;
import com.example.auth.validation.PasswordValidator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

@Service
public class UserRegistrationServiceImpl implements UserRegistrationService {

    private static final Logger log = LoggerFactory.getLogger(UserRegistrationServiceImpl.class);

    private final UserRepository userRepository;
    private final VerificationTokenRepository verificationTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final EmailValidator emailValidator;
    private final PasswordValidator passwordValidator;
    private final EmailService emailService;

    public UserRegistrationServiceImpl(UserRepository userRepository,
                                       VerificationTokenRepository verificationTokenRepository,
                                       PasswordEncoder passwordEncoder,
                                       EmailValidator emailValidator,
                                       PasswordValidator passwordValidator,
                                       EmailService emailService) {
        this.userRepository = userRepository;
        this.verificationTokenRepository = verificationTokenRepository;
        this.passwordEncoder = passwordEncoder;
        this.emailValidator = emailValidator;
        this.passwordValidator = passwordValidator;
        this.emailService = emailService;
    }

    @Override
    @Transactional
    public UserRegistrationResult register(String email, String rawPassword) {
        emailValidator.validate(email);
        passwordValidator.validate(rawPassword);

        if (userRepository.existsByEmail(email)) {
            throw new DuplicateEmailException(email);
        }

        User user = new User();
        user.setEmail(email);
        user.setPasswordHash(passwordEncoder.encode(rawPassword));
        user.setProvider(AuthProvider.LOCAL);
        user.setStatus(AccountStatus.UNVERIFIED);
        user = userRepository.save(user);

        VerificationToken verificationToken = new VerificationToken();
        verificationToken.setUserId(user.getId());
        verificationToken.setToken(UUID.randomUUID().toString());
        verificationToken.setExpiresAt(Instant.now().plus(24, ChronoUnit.HOURS));
        verificationToken.setUsed(false);
        verificationTokenRepository.save(verificationToken);

        boolean emailSent = true;
        try {
            emailService.sendVerificationEmail(email, verificationToken.getToken());
        } catch (Exception e) {
            log.warn("Failed to send verification email to {}: {}", email, e.getMessage());
            emailSent = false;
        }

        return new UserRegistrationResult(user.getId(), user.getEmail(), emailSent);
    }

    @Override
    @Transactional
    public void resendVerificationEmail(String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new IllegalArgumentException("No account found for email: " + email));

        verificationTokenRepository.invalidateAllByUserId(user.getId());

        VerificationToken verificationToken = new VerificationToken();
        verificationToken.setUserId(user.getId());
        verificationToken.setToken(UUID.randomUUID().toString());
        verificationToken.setExpiresAt(Instant.now().plus(24, ChronoUnit.HOURS));
        verificationToken.setUsed(false);
        verificationTokenRepository.save(verificationToken);

        emailService.sendVerificationEmail(email, verificationToken.getToken());
    }
}
