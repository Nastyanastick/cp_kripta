#include "../include/UserAuthentication.h"
#include <openssl/rand.h>
#include <openssl/evp.h>
#include "../include/Errors.h"
#include "../../Contracts/RegistrationContract.h"
#include <drogon/orm/DbClient.h>

std::vector<char> UserAuthentication::generateSalt() {
    std::vector<char> salt(16);
    if (RAND_bytes(reinterpret_cast<unsigned char*>(salt.data()), 16) != 1) throw ServerError::ERROR_SALT_GENERATION;
    return salt;
}

std::vector<char> UserAuthentication::hashPassword(const std::string& password, const std::vector<char>& salt) {
    std::vector<char> hash(32);
    if (PKCS5_PBKDF2_HMAC(password.data(), password.size(), reinterpret_cast<const unsigned char*>(salt.data()), salt.size(), 600000, EVP_sha256(), 32, reinterpret_cast<unsigned char*>(hash.data())) != 1) {
        throw ServerError::ERROR_PASSWORD_HASHING;
    }
    return hash;
}

void UserAuthentication::registerUser(const drogon::HttpRequestPtr& request, std::function<void(const drogon::HttpResponsePtr&)>&& callback) {
    auto sendResponse = [callback](drogon::HttpStatusCode status, const RegisterResponse& result) {
        Json::Value json;
        json["message"] = result.message;
        auto response = drogon::HttpResponse::newHttpJsonResponse(json);
        response->setStatusCode(status);
        callback(response);
    };
    auto json = request->getJsonObject();
    if (!json || !json->isObject() || !(*json)["login"].isString() || !(*json)["password"].isString()) {
        sendResponse(drogon::k400BadRequest, {"Invalid request"});
        return;
    }
    RegisterRequest data;
    data.login = (*json)["login"].asString();
    data.password = (*json)["password"].asString();
    if (data.login.empty() || data.password.empty() || data.login.find('\0') != std::string::npos) {
        sendResponse(drogon::k400BadRequest, {"Invalid login or password"});
        return;
    }
    try {
        std::vector<char> salt = generateSalt();
        std::vector<char> hash = hashPassword(data.password, salt);
        auto client = drogon::app().getDbClient();
        client->execSqlAsync(
            "insert into users (login, password_hash, salt) values ($1, $2, $3) on conflict (login) do nothing",
            [sendResponse](const drogon::orm::Result& result) {
                if (result.affectedRows() == 0) {
                    sendResponse(drogon::k409Conflict, {"Login already exists"});
                } else {
                    sendResponse(drogon::k201Created, {"Registration successful"});
                }
            },
            [sendResponse](const drogon::orm::DrogonDbException&) {
                sendResponse(drogon::k500InternalServerError, {"Database error"});
            },
            data.login, hash, salt
        );
    } catch (ServerError error) {
        sendResponse(drogon::k500InternalServerError, {"Registration failed"});
    }
}