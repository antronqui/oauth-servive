package com.example.auth.service;

import com.example.auth.domain.Session;
import com.example.auth.dto.TokenClaims;
import com.example.auth.repository.RefreshTokenRepository;
import com.example.auth.repository.SessionRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

@Service
public class LogoutServiceImpl implements LogoutService {

    private final TokenService tokenService;
    private final SessionRepository sessionRepository;
    private final RefreshTokenRepository refreshTokenRepository;

    public LogoutServiceImpl(TokenService tokenService,
                             SessionRepository sessionRepository,
                             RefreshTokenRepository refreshTokenRepository) {
        this.tokenService = tokenService;
        this.sessionRepository = sessionRepository;
        this.refreshTokenRepository = refreshTokenRepository;
    }

    @Override
    @Transactional
    public void logout(String token) {
        // Valida el access token y extrae los claims (lanza InvalidTokenException si inválido/expirado)
        TokenClaims claims = tokenService.validateToken(token);

        // Agrega el access token a la blacklist de Redis
        tokenService.invalidateToken(token);

        // Desactiva la sesión asociada y todos los refresh tokens del usuario
        Optional<Session> session = sessionRepository.findByTokenId(claims.tokenId());
        session.ifPresent(s -> {
            s.setActive(false);
            sessionRepository.save(s);
        });

        // Invalida todos los refresh tokens activos del usuario
        refreshTokenRepository.deactivateAllByUserId(claims.userId());
    }
}
