#pragma once

#include <string>
#include <cstddef>

struct RegisterRequest {
    std::string login;
    std::string password;
};

struct RegisterResponse {
    std::string message;
};

struct LoginRequest {
    std::string login;
    std::string password;
    std::string token;
};

struct LoginResponse {
    int userId;
    std::string token;
    std::string message;
};