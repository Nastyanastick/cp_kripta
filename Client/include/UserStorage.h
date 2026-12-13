#pragma once
#include <sqlite3.h>
#include <string>
#include <vector>
#include <cstdint>
#include <optional>

struct UserData {
    int userId;
    std::string login;
    std::string token;
    std::vector<uint8_t> macguffinKey;
    std::vector<uint8_t> rc5Key;
};

class UserStorage {
private:
    sqlite3* db = nullptr;  // указатель на соединение с локальной бд

public:
    UserStorage();
    ~UserStorage();

    UserStorage(const UserStorage&) = delete;
    UserStorage& operator=(const UserStorage&) = delete;
    
    void saveUser(const UserData& user);
    std::optional<UserData> getUser(const std::string& login);  // либо пользователь найден и возвращается структура UserData, либо не найден и вернется std::nullopt
    void updateToken(int userId, const std::string& token);
    void deleteToken(int userId);
};