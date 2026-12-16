#include "../include/UserAuthentication.h"
#include <openssl/rand.h>
#include <openssl/evp.h>
#include "../include/Errors.h"
#include "../../Contracts/AuthenticationContract.h"
#include <drogon/orm/DbClient.h>
#include <openssl/sha.h>
#include <openssl/crypto.h>
#include <drogon/utils/Utilities.h>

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

std::vector<char> UserAuthentication::generateToken() {
    std::vector<char> token(32);
    if (RAND_bytes(reinterpret_cast<unsigned char*>(token.data()), 32) != 1) throw ServerError::ERROR_TOKEN_GENERATION;
    return token;
}

std::vector<char> UserAuthentication::hashToken(const std::vector<char>& token) {
    std::vector<char> hash(32);
    if (SHA256(reinterpret_cast<const unsigned char*>(token.data()), token.size(), reinterpret_cast<unsigned char*>(hash.data())) == nullptr) {
        throw ServerError::ERROR_TOKEN_HASHING;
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
    if (data.login.empty() || data.password.empty() || data.login.find('\0') != std::string::npos || data.password.find('\0') != std::string::npos) {
        sendResponse(drogon::k400BadRequest, {"Invalid login or password"});
        return;
    }
    try {
        std::vector<char> salt = generateSalt();
        std::vector<char> hash = hashPassword(data.password, salt);
        auto client = drogon::app().getDbClient();  // получаем объект подключения к базе данных, соединения нашего сервера и бд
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
    } catch (ServerError) {
        sendResponse(drogon::k500InternalServerError, {"Registration failed"});
    } catch (...) {
        sendResponse(drogon::k500InternalServerError, {"Internal server error"});
    }
    
}

void UserAuthentication::loginUser(const drogon::HttpRequestPtr& request, std::function<void(const drogon::HttpResponsePtr&)>&& callback) {
    auto sendResponse = [callback](drogon::HttpStatusCode status, const LoginResponse& result) {
        Json::Value json;
        json["userId"] = result.userId;
        json["token"] = result.token;
        json["message"] = result.message;
        auto response = drogon::HttpResponse::newHttpJsonResponse(json);
        response->setStatusCode(status);
        callback(response);
    };
    auto json = request->getJsonObject();
    if (!json || !json->isObject() || !(*json)["login"].isString() || !(*json)["password"].isString() || !(*json)["token"].isString()) {
        sendResponse(drogon::k400BadRequest, {0, "", "Invalid request"});
        return;
    }
    LoginRequest data;
    data.login = (*json)["login"].asString();
    data.password = (*json)["password"].asString();
    data.token = (*json)["token"].asString();
    if (data.login.empty() || data.password.empty() || data.login.find('\0') != std::string::npos || data.password.find('\0') != std::string::npos) {
        sendResponse(drogon::k400BadRequest, {0, "", "Invalid login or password"});
        return;
    }
    try {
        auto client = drogon::app().getDbClient();
        client->execSqlAsync(
            "select user_id, password_hash, salt from users where login = $1",
            [sendResponse, data, client](const drogon::orm::Result& result) {
                if (result.empty()) {
                    sendResponse(drogon::k401Unauthorized, {0, "", "Invalid login or password"});
                    return;
                }
                try {
                    int userId = result[0]["user_id"].as<int>();
                    std::vector<char> password_hash = result[0]["password_hash"].as<std::vector<char>>();
                    std::vector<char> salt = result[0]["salt"].as<std::vector<char>>();
                    std::vector<char> password_check = hashPassword(data.password, salt);
                    if (password_check.size() != password_hash.size() || CRYPTO_memcmp(password_check.data(), password_hash.data(), password_hash.size()) != 0) {
                        sendResponse(drogon::k401Unauthorized, {0, "", "Invalid login or password"});
                        return;
                    }
                    validateToken(data.token, [sendResponse, data, client, userId](drogon::HttpStatusCode status, int tokenUserId){
                        if (status == drogon::k200OK && tokenUserId == userId) {
                            sendResponse(drogon::k200OK, {userId, data.token, "Authorization successful"});
                            return;
                        }
                        if (status == drogon::k500InternalServerError) {
                            sendResponse(drogon::k500InternalServerError, {0, "", "Token validation failed"});
                            return;
                        }
                        try {
                            std::vector<char> token = generateToken();
                            std::vector<char> token_hash = hashToken(token);
                            std::string token_str = drogon::utils::binaryStringToHex(reinterpret_cast<unsigned char*>(token.data()), token.size(), true);
                            client->execSqlAsync(
                                "update users set token_hash = $1, token_expires_at = now() + interval '8 hours' where user_id = $2",
                                [sendResponse, userId, token_str](const drogon::orm::Result& result) {
                                    try {
                                        if (result.affectedRows() == 0) {
                                            sendResponse(drogon::k500InternalServerError, {0, "", "Database error"});
                                        } else {
                                            sendResponse(drogon::k200OK, {userId, token_str, "Authorization successful"});
                                        }
                                    } catch (...) {
                                        sendResponse(drogon::k500InternalServerError, {0, "", "Internal server error"});
                                    }
                                },
                                [sendResponse](const drogon::orm::DrogonDbException&) {
                                    sendResponse(drogon::k500InternalServerError, {0, "", "Database error"});
                                },
                                token_hash, userId
                            );
                        } catch (ServerError) {
                            sendResponse(drogon::k500InternalServerError, {0, "", "Authorization failed"});
                        }catch (...) {
                            sendResponse(drogon::k500InternalServerError, {0, "", "Internal server error"});
                        }
                    });
                } catch (ServerError) {
                    sendResponse(drogon::k500InternalServerError, {0, "", "Authorization failed"});
                } catch (...) {
                    sendResponse(drogon::k500InternalServerError, {0, "", "Internal server error"});
                }
            },
            [sendResponse](const drogon::orm::DrogonDbException&) {
                sendResponse(drogon::k500InternalServerError, {0, "", "Database error"});
            },
            data.login
        );
    } catch (ServerError) {
        sendResponse(drogon::k500InternalServerError, {0, "", "Authorization failed"});
    } catch (...) {
        sendResponse(drogon::k500InternalServerError, {0, "", "Internal server error"});
    }
}

void UserAuthentication::validateToken(const std::string& token_str, const std::function<void(drogon::HttpStatusCode, int)>& callback) {
    if (token_str.size() != 64 || token_str.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) {
        callback(drogon::k401Unauthorized, 0);
        return;
    }
    try {
        std::vector<char> token = drogon::utils::hexToBinaryVector(token_str.data(), token_str.size());
        std::vector<char> token_hash = hashToken(token);
        auto client = drogon::app().getDbClient();
        client->execSqlAsync(
            "select user_id from users where token_hash = $1 and token_expires_at > now()",
            [callback](const drogon::orm::Result& result) {
                if (result.empty()) {
                    callback(drogon::k401Unauthorized, 0);
                    return;
                }
                int userId;
                try {
                    userId = result[0]["user_id"].as<int>();
                } catch (...) {
                    callback(drogon::k500InternalServerError, 0);
                    return;
                }
                callback(drogon::k200OK, userId);
            },
            [callback](const drogon::orm::DrogonDbException&) {
                callback(drogon::k500InternalServerError, 0);
            },
            token_hash
        );
    } catch (...) {
        callback(drogon::k500InternalServerError, 0);
    }
}