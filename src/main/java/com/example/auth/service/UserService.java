package com.example.auth.service;

import com.example.auth.dto.UserProfileResponse;

import java.util.List;
import java.util.UUID;

public interface UserService {

    /** Perfil del usuario autenticado. */
    UserProfileResponse getMe(UUID requesterId);

    /** Lista todos los usuarios. Solo accesible para ADMIN. */
    List<UserProfileResponse> getAllUsers();

    /** Perfil de un usuario por ID. ADMIN puede ver cualquiera; USER solo el suyo. */
    UserProfileResponse getUserById(UUID requesterId, UUID targetId);

    /** Actualiza displayName y/o email. ADMIN puede editar cualquiera; USER solo el suyo. */
    UserProfileResponse updateUser(UUID requesterId, UUID targetId, String displayName, String email);

    /** Elimina una cuenta. ADMIN puede eliminar cualquiera; USER solo la suya. */
    void deleteUser(UUID requesterId, UUID targetId);
}
