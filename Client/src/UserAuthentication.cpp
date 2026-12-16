#include "../include/UserAuthentication.h"

UserAuthentication::UserAuthentication(const drogon::HttpClientPtr& client)
    : client(client)
{
}

void UserAuthentication::registerUser(const RegisterRequest& data, const std::function<void(drogon::HttpStatusCode, const RegisterResponse&)>& callback) {
    Json::Value json;
    json["login"] = data.login;
    json["password"] = data.password;
    auto request = drogon::HttpRequest::newHttpJsonRequest(json);
    request->setMethod(drogon::Post);
    request->setPath("/register");  // указываем маршрут на сервере
    client->sendRequest(request, [callback](drogon::ReqResult result, const drogon::HttpResponsePtr& response){    // RegRequest - результат сетевого взаимодействия (даже если сервер вернул ошибку, то у нас будет OK)
        RegisterResponse data;
        if (result != drogon::ReqResult::Ok || !response) {
            data.message = "Server connection failed";
            callback(drogon::k503ServiceUnavailable, data);
            return;
        }
        auto json = response->getJsonObject();
        if (!json || !(*json)["message"].isString()) {
            data.message = "Invalid server response";
            callback(drogon::k502BadGateway, data);
            return;
        }
        data.message = (*json)["message"].asString();
        callback(response->statusCode(), data);
    }, 10.0);
}

void UserAuthentication::loginUser(const LoginRequest& data, const std::function<void(drogon::HttpStatusCode, const LoginResponse&)>& callback)
{
    Json::Value json;
    json["login"] = data.login;
    json["password"] = data.password;
    json["token"] = data.token;
    auto request = drogon::HttpRequest::newHttpJsonRequest(json);
    request->setMethod(drogon::Post);
    request->setPath("/login");
    client->sendRequest(request, [callback](drogon::ReqResult result, const drogon::HttpResponsePtr& response) {
        LoginResponse data{};
        if (result != drogon::ReqResult::Ok || !response) {
            data.message = "Server connection failed";
            callback(drogon::k503ServiceUnavailable, data);
            return;
        }
        auto json = response->getJsonObject();
        if (!json || !(*json)["message"].isString()) {
            data.message = "Invalid server response";
            callback(drogon::k502BadGateway, data);
            return;
        }
        data.message = (*json)["message"].asString();
        if (response->statusCode() == drogon::k200OK) {
            if (!(*json)["userId"].isInt() || !(*json)["token"].isString()) {
                data.message = "Invalid server response";
                callback(drogon::k502BadGateway, data);
                return;
            }
            data.userId = (*json)["userId"].asInt();
            data.token = (*json)["token"].asString();
        }
        callback(response->statusCode(), data);
    }, 10.0);
}