#pragma once
#include <drogon/HttpClient.h>
#include <functional>
#include "../../Contracts/AuthenticationContract.h"

class UserAuthentication {
private:
    drogon::HttpClientPtr client;   // http-клиент, через него мы будет отправлять запросы серверу

public:
    UserAuthentication(const drogon::HttpClientPtr& client);
    void registerUser(const RegisterRequest& data, const std::function<void(drogon::HttpStatusCode, const RegisterResponse&)>& callback);
    void loginUser(const LoginRequest& data, const std::function<void(drogon::HttpStatusCode, const LoginResponse&)>& callback);
};