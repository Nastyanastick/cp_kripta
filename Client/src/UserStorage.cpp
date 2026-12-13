#include "../include/UserStorage.h"
#include <stdexcept>

UserStorage::UserStorage()
{
    if (sqlite3_open("client.db", &db) != SQLITE_OK) {
        sqlite3_close(db);
        throw std::runtime_error("Database opening failed");
    }
    const char* sql = R"(create table if not exists users (
        user_id integer primary key,
        login text not null unique,
        token text,
        macguffin_key blob not null,
        rc5_key blob not null
    ))";
    if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr) != SQLITE_OK) {
        sqlite3_close(db);
        throw std::runtime_error("Table creation failed");
    }
}

UserStorage::~UserStorage() {
    sqlite3_close(db);
}

void UserStorage::saveUser(const UserData& user) {
    const char* sql = "insert into users (user_id, login, token, macguffin_key, rc5_key) values (?, ?, ?, ?, ?)";
    sqlite3_stmt* stmt = nullptr;   // указатель на конкретный sql запрос
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        throw std::runtime_error("SQL preparation failed");
    }
    if (sqlite3_bind_int(stmt, 1, user.userId) != SQLITE_OK ||
        sqlite3_bind_text(stmt, 2, user.login.c_str(), -1, SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_bind_text(stmt, 3, user.token.c_str(), -1, SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_bind_blob(stmt, 4, user.macguffinKey.data(), user.macguffinKey.size(), SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_bind_blob(stmt, 5, user.rc5Key.data(), user.rc5Key.size(), SQLITE_STATIC) != SQLITE_OK) {
            sqlite3_finalize(stmt);
            throw std::runtime_error("Parameter binding failed");
    }
    if (sqlite3_step(stmt) != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        throw std::runtime_error("User saving failed");
    }
    sqlite3_finalize(stmt);
}

std::optional<UserData> UserStorage::getUser(const std::string& login)
{
    const char* sql = "select user_id, login, token, macguffin_key, rc5_key from users where login = ?";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        throw std::runtime_error("SQL preparation failed");
    }
    if (sqlite3_bind_text(stmt, 1, login.c_str(), -1, SQLITE_STATIC) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        throw std::runtime_error("Parameter binding failed");
    }
    int result = sqlite3_step(stmt);
    if (result == SQLITE_DONE) {
        sqlite3_finalize(stmt);
        return std::nullopt;
    }
    if (result != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        throw std::runtime_error("User reading failed");
    }
    UserData user{};
    user.userId = sqlite3_column_int(stmt, 0);
    user.login = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
    if (sqlite3_column_type(stmt, 2) != SQLITE_NULL) {
        user.token = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 2));
    }
    const auto* macguffinKey = static_cast<const uint8_t*>(sqlite3_column_blob(stmt, 3));
    int macguffinSize = sqlite3_column_bytes(stmt, 3);
    const auto* rc5Key = static_cast<const uint8_t*>(sqlite3_column_blob(stmt, 4));
    int rc5Size = sqlite3_column_bytes(stmt, 4);
    if (macguffinSize > 0) {
        user.macguffinKey.assign(macguffinKey, macguffinKey + macguffinSize);   // указатель на первый байт ключа и указатель на позицию после последнего байта. копируем наши данные в вектор userdata
    }
    if (rc5Size > 0) {
        user.rc5Key.assign(rc5Key, rc5Key + rc5Size);
    }
    sqlite3_finalize(stmt);
    return user;
}

void UserStorage::updateToken(int userId, const std::string& token)
{
    const char* sql = "update users set token = ? where user_id = ?";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        throw std::runtime_error("SQL preparation failed");
    }
    if (sqlite3_bind_text(stmt, 1, token.c_str(), -1, SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_bind_int(stmt, 2, userId) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        throw std::runtime_error("Parameter binding failed");
    }
    if (sqlite3_step(stmt) != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        throw std::runtime_error("Token updating failed");
    }
    if (sqlite3_changes(db) == 0) {
        sqlite3_finalize(stmt);
        throw std::runtime_error("User not found");
    }
    sqlite3_finalize(stmt);
}

void UserStorage::deleteToken(int userId)
{
    const char* sql = "update users set token = null where user_id = ?";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        throw std::runtime_error("SQL preparation failed");
    }
    if (sqlite3_bind_int(stmt, 1, userId) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        throw std::runtime_error("Parameter binding failed");
    }
    if (sqlite3_step(stmt) != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        throw std::runtime_error("Token deletion failed");
    }
    if (sqlite3_changes(db) == 0) {
        sqlite3_finalize(stmt);
        throw std::runtime_error("User not found");
    }
    sqlite3_finalize(stmt);
}