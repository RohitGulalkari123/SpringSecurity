package com.lps.authservice.config;


import com.lps.authservice.entity.Role;
import com.lps.authservice.entity.User;
import com.lps.authservice.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * ✅ Auto-seeds test users on startup so you can test immediately.
 *
 * Pre-seeded accounts:
 *  admin / Admin@123  → ROLE_ADMIN
 *  john  / User@123   → ROLE_USER
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class DataSeeder implements CommandLineRunner {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    public void run(String... args) {
        if (userRepository.count() == 0) {
            User admin = User.builder()
                .username("admin")
                .email("admin@poc.com")
                .password(passwordEncoder.encode("Admin@123"))
                .role(Role.ADMIN)
                .enabled(true)
                .build();

            User user = User.builder()
                .username("john")
                .email("john@poc.com")
                .password(passwordEncoder.encode("User@123"))
                .role(Role.USER)
                .enabled(true)
                .build();

            userRepository.save(admin);
            userRepository.save(user);
            log.info("✅ Seeded: admin/Admin@123 (ADMIN), john/User@123 (USER)");
        }
    }
}
