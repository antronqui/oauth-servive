package com.example.auth.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

@Service
public class EmailServiceImpl implements EmailService {

    private static final Logger log = LoggerFactory.getLogger(EmailServiceImpl.class);

    private final JavaMailSender mailSender;

    public EmailServiceImpl(JavaMailSender mailSender) {
        this.mailSender = mailSender;
    }

    @Override
    public void sendVerificationEmail(String to, String verificationToken) {
        SimpleMailMessage msg = new SimpleMailMessage();
        msg.setTo(to);
        msg.setFrom("no-reply@auth.local");
        msg.setSubject("Verifica tu cuenta");
        msg.setText("Usa este token para verificar tu cuenta:\n\n" + verificationToken +
                    "\n\nO accede a: http://localhost:8080/auth/verify-email?token=" + verificationToken);
        mailSender.send(msg);
        log.info("Verification email sent to {}", to);
    }

    @Override
    public void sendPasswordResetEmail(String to, String resetToken) {
        SimpleMailMessage msg = new SimpleMailMessage();
        msg.setTo(to);
        msg.setFrom("no-reply@auth.local");
        msg.setSubject("Resetea tu contraseña");
        msg.setText("Usa este token para resetear tu contraseña:\n\n" + resetToken +
                    "\n\nEste enlace expira en 1 hora.");
        mailSender.send(msg);
        log.info("Password reset email sent to {}", to);
    }
}
