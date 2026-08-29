package com.example.auth.controller;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.example.auth.dto.AuthResult;
import com.example.auth.dto.UserRegistrationResult;
import com.example.auth.service.AuthenticationService;
import com.example.auth.service.EmailVerificationService;
import com.example.auth.service.LogoutService;
import com.example.auth.service.PasswordResetService;
import com.example.auth.service.TokenService;
import com.example.auth.service.UserRegistrationService;

@RestController
@RequestMapping("/auth")
public class AuthController {

    private final UserRegistrationService registrationService;
    private final AuthenticationService authenticationService;
    private final LogoutService logoutService;
    private final EmailVerificationService emailVerificationService;
    private final PasswordResetService passwordResetService;
    private final TokenService tokenService;

    public AuthController(UserRegistrationService registrationService,
                          AuthenticationService authenticationService,
                          LogoutService logoutService,
                          EmailVerificationService emailVerificationService,
                          PasswordResetService passwordResetService,
                          TokenService tokenService) {
        this.registrationService = registrationService;
        this.authenticationService = authenticationService;
        this.logoutService = logoutService;
        this.emailVerificationService = emailVerificationService;
        this.passwordResetService = passwordResetService;
        this.tokenService = tokenService;
    }

    // POST /auth/register
    @PostMapping("/register")
    public ResponseEntity<UserRegistrationResult> register(@RequestBody RegisterRequest req) {
        UserRegistrationResult result = registrationService.register(req.email(), req.password());
        return ResponseEntity.status(HttpStatus.CREATED).body(result);
    }

    // POST /auth/login
    @PostMapping("/login")
    public ResponseEntity<AuthResult> login(@RequestBody LoginRequest req) {
        AuthResult result = authenticationService.login(req.email(), req.password());
        return ResponseEntity.ok(result);
    }

    // POST /auth/logout
    @PostMapping("/logout")
    public ResponseEntity<Void> logout(@RequestHeader("Authorization") String authHeader) {
        String token = authHeader.replace("Bearer ", "");
        logoutService.logout(token);
        return ResponseEntity.noContent().build();
    }

    // GET /auth/verify-email?token=...
    @GetMapping("/verify-email")
    public ResponseEntity<Void> verifyEmail(@RequestParam String token) {
        emailVerificationService.verifyEmail(token);
        return ResponseEntity.noContent().build();
    }

    // POST /auth/resend-verification
    @PostMapping("/resend-verification")
    public ResponseEntity<Void> resendVerification(@RequestBody EmailRequest req) {
        registrationService.resendVerificationEmail(req.email());
        return ResponseEntity.noContent().build();
    }

    // POST /auth/password-reset/request
    @PostMapping("/password-reset/request")
    public ResponseEntity<Void> requestPasswordReset(@RequestBody EmailRequest req) {
        passwordResetService.requestReset(req.email());
        return ResponseEntity.noContent().build();
    }

    // POST /auth/password-reset/confirm
    @PostMapping("/password-reset/confirm")
    public ResponseEntity<Void> confirmPasswordReset(@RequestBody PasswordResetRequest req) {
        passwordResetService.confirmReset(req.token(), req.newPassword());
        return ResponseEntity.noContent().build();
    }

    // --- Request records ---
    record RegisterRequest(String email, String password) {}
    record LoginRequest(String email, String password) {}
    record EmailRequest(String email) {}
    record PasswordResetRequest(String token, String newPassword) {}
    record RefreshRequest(String refreshToken) {}

    // POST /auth/refresh — rota el refresh token y devuelve nuevos access + refresh tokens
    @PostMapping("/refresh")
    public ResponseEntity<AuthResult> refresh(@RequestBody RefreshRequest req) {
        AuthResult result = tokenService.rotateRefreshToken(req.refreshToken());
        return ResponseEntity.ok(result);
    }

    // GET /auth/me — ruta protegida para verificar que el token es válido
    @GetMapping("/me")
    public ResponseEntity<String> me(@AuthenticationPrincipal Object principal) {
        return ResponseEntity.ok("{\"authenticated\": true, \"userId\": \"" + principal + "\"}");
    }
}
