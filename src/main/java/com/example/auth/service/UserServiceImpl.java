package com.example.auth.service;

import com.example.auth.domain.Role;
import com.example.auth.domain.User;
import com.example.auth.dto.UserProfileResponse;
import com.example.auth.exception.DuplicateEmailException;
import com.example.auth.repository.RefreshTokenRepository;
import com.example.auth.repository.SessionRepository;
import com.example.auth.repository.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;
import java.util.UUID;

@Service
public class UserServiceImpl implements UserService {

    private final UserRepository userRepository;
    private final SessionRepository sessionRepository;
    private final RefreshTokenRepository refreshTokenRepository;

    public UserServiceImpl(UserRepository userRepository,
                           SessionRepository sessionRepository,
                           RefreshTokenRepository refreshTokenRepository) {
        this.userRepository = userRepository;
        this.sessionRepository = sessionRepository;
        this.refreshTokenRepository = refreshTokenRepository;
    }

    @Override
    public UserProfileResponse getMe(UUID requesterId) {
        User user = findUserOrThrow(requesterId);
        return UserProfileResponse.from(user);
    }

    @Override
    public List<UserProfileResponse> getAllUsers() {
        return userRepository.findAll().stream()
                .map(UserProfileResponse::from)
                .toList();
    }

    @Override
    public UserProfileResponse getUserById(UUID requesterId, UUID targetId) {
        checkAccess(requesterId, targetId);
        User user = findUserOrThrow(targetId);
        return UserProfileResponse.from(user);
    }

    @Override
    @Transactional
    public UserProfileResponse updateUser(UUID requesterId, UUID targetId, String displayName, String email) {
        checkAccess(requesterId, targetId);
        User user = findUserOrThrow(targetId);

        if (displayName != null && !displayName.isBlank()) {
            user.setDisplayName(displayName.trim());
        }

        if (email != null && !email.isBlank()) {
            String newEmail = email.trim().toLowerCase();
            if (!newEmail.equals(user.getEmail())) {
                if (userRepository.existsByEmail(newEmail)) {
                    throw new DuplicateEmailException("Email already in use");
                }
                user.setEmail(newEmail);
            }
        }

        return UserProfileResponse.from(userRepository.save(user));
    }

    @Override
    @Transactional
    public void deleteUser(UUID requesterId, UUID targetId) {
        checkAccess(requesterId, targetId);
        User user = findUserOrThrow(targetId);

        // Invalida todas las sesiones y refresh tokens del usuario antes de eliminar
        sessionRepository.deactivateAllByUserId(targetId);
        refreshTokenRepository.deactivateAllByUserId(targetId);

        userRepository.delete(user);
    }

    // --- helpers ---

    private User findUserOrThrow(UUID userId) {
        return userRepository.findById(userId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found"));
    }

    /**
     * Un USER solo puede operar sobre su propio perfil.
     * Un ADMIN puede operar sobre cualquier usuario.
     */
    private void checkAccess(UUID requesterId, UUID targetId) {
        if (requesterId.equals(targetId)) return;

        User requester = findUserOrThrow(requesterId);
        if (requester.getRole() != Role.ADMIN) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Access denied");
        }
    }
}
