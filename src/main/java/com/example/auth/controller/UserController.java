package com.example.auth.controller;

import com.example.auth.dto.UserProfileResponse;
import com.example.auth.service.UserService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/users")
public class UserController {

    private final UserService userService;

    public UserController(UserService userService) {
        this.userService = userService;
    }

    // GET /users/me — perfil del usuario autenticado
    @GetMapping("/me")
    public ResponseEntity<UserProfileResponse> getMe(@AuthenticationPrincipal UUID requesterId) {
        return ResponseEntity.ok(userService.getMe(requesterId));
    }

    // GET /users — lista todos (solo ADMIN, protegido en SecurityConfig)
    @GetMapping
    public ResponseEntity<List<UserProfileResponse>> getAllUsers() {
        return ResponseEntity.ok(userService.getAllUsers());
    }

    // GET /users/{id} — perfil por ID (ADMIN o el propio usuario)
    @GetMapping("/{id}")
    public ResponseEntity<UserProfileResponse> getUserById(
            @AuthenticationPrincipal UUID requesterId,
            @PathVariable UUID id) {
        return ResponseEntity.ok(userService.getUserById(requesterId, id));
    }

    // PUT /users/{id} — actualizar displayName y/o email
    @PutMapping("/{id}")
    public ResponseEntity<UserProfileResponse> updateUser(
            @AuthenticationPrincipal UUID requesterId,
            @PathVariable UUID id,
            @RequestBody UpdateUserRequest req) {
        return ResponseEntity.ok(userService.updateUser(requesterId, id, req.displayName(), req.email()));
    }

    // DELETE /users/{id} — eliminar cuenta
    @DeleteMapping("/{id}")
    public ResponseEntity<Void> deleteUser(
            @AuthenticationPrincipal UUID requesterId,
            @PathVariable UUID id) {
        userService.deleteUser(requesterId, id);
        return ResponseEntity.noContent().build();
    }

    record UpdateUserRequest(String displayName, String email) {}
}
