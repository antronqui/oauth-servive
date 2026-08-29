package com.example.auth.exception;

public class InvalidEmailException extends RuntimeException {

    public InvalidEmailException(String email) {
        super("Invalid email format: '" + email + "' does not conform to RFC 5322");
    }
}
