#pragma once

#include <drogon/drogon.h>
#include <string>
#include <vector>
#include <functional>

class UserAuthentication {
private:
    statis std::vector<char> generateSalt();
    statis std::vector<char> hashPassword(const std::string& password, const std::vector<char>& salt);
public:
    static void registerUser(const drogon::HttpRequestPtr& request, std::function<void(const drogon::HttpResponsePtr&)>&& callback);    // запрос от клиента и функция, через которую отправим овтет клиенту
};