package org.sanju.firstjwtauth.controller;

import org.sanju.firstjwtauth.dto.LoginRequest;
import org.sanju.firstjwtauth.dto.RegisterRequest;
import org.sanju.firstjwtauth.entity.Role;
import org.sanju.firstjwtauth.entity.User;
import org.sanju.firstjwtauth.repository.UserRepository;
import org.sanju.firstjwtauth.security.jwt.JwtUtil;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Locale;

@RestController
@RequestMapping("/auth")
public class AuthController {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtUtil jwtUtil;

    public AuthController(final UserRepository userRepository, final PasswordEncoder passwordEncoder, final AuthenticationManager authenticationManager, final JwtUtil jwtUtil) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.authenticationManager = authenticationManager;
        this.jwtUtil = jwtUtil;
    }

    // signup

    @PostMapping("/signup")
    public String register(@RequestBody RegisterRequest request) {

        if(userRepository.findByUsername(request.getUsername()).isPresent()) {
            return "Username already exits";
        }

        Role role;
        try {
            role = Role.valueOf(request.getRole().toUpperCase(Locale.ROOT));
        } catch (Exception ex) {
            return "Invalid role";
        }

        User user = new User(
                request.getUsername(),
                passwordEncoder.encode(request.getPassword()),
                role
        );

        userRepository.save(user);

        return "User registered successfully";

    }

    // login

    @PostMapping("/login")
    public String login(@RequestBody LoginRequest request) {

        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getUsername(),
                        request.getPassword()
                )
        );

        String role = authentication.getAuthorities()
                .iterator()
                .next()
                .getAuthority();

        return jwtUtil.generateToken(authentication.getName(), role);
    }

}
