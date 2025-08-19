package com.example.ar_jwt_security.config;

import com.example.ar_jwt_security.entity.Role;
import com.example.ar_jwt_security.entity.User;
import com.example.ar_jwt_security.repository.RoleRepository;
import com.example.ar_jwt_security.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
public class DataInitializer implements CommandLineRunner {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    public void run(String... args) throws Exception {
        // ✅ Roles without "ROLE_" prefix (only ADMIN, USER)
        if (roleRepository.findByName("ADMIN").isEmpty()) {
            roleRepository.save(new Role(null, "ADMIN"));
        }
        if (roleRepository.findByName("USER").isEmpty()) {
            roleRepository.save(new Role(null, "USER"));
        }

        // ✅ Create admin
        if (userRepository.findByUsername("admin").isEmpty()) {
            User admin = new User();
            admin.setUsername("admin");
            admin.setPassword(passwordEncoder.encode("admin123"));
            admin.getRoles().add(roleRepository.findByName("ADMIN").get());
            userRepository.save(admin);
        }

        // ✅ Create normal user
        if (userRepository.findByUsername("user").isEmpty()) {
            User user = new User();
            user.setUsername("user");
            user.setPassword(passwordEncoder.encode("user123"));
            user.getRoles().add(roleRepository.findByName("USER").get());
            userRepository.save(user);
        }
    }
}
