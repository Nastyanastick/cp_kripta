#pragma once

#include <string>

struct RegisterRequest {
    std::string login;
    std::string password;
};

struct RegisterResponse {
    std::string message;
};