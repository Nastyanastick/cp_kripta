#pragma once

#include <drogon/drogon.h>
#include <string>
#include <vector>
#include <functional>

class UserAuthentication {
private:
    static std::vector<char> generateSalt();
    static std::vector<char> hashPassword(const std::string& password, const std::vector<char>& salt);

    static std::vector<char> generateToken();
    static std::vector<char> hashToken(const std::vector<char>& token);
public:
    static void registerUser(const drogon::HttpRequestPtr& request, std::function<void(const drogon::HttpResponsePtr&)>&& callback);    // запрос от клиента и функция, через которую отправим овтет клиенту
    static void loginUser(const drogon::HttpRequestPtr& request, std::function<void(const drogon::HttpResponsePtr&)>&& callback);
    static void validateToken(const std::string& token, const std::function<void(drogon::HttpStatusCode, int)>& callback);
};