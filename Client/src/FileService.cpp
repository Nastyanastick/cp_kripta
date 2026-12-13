#include "../include/FileService.h"

FileService::FileService(const drogon::HttpClientPtr& client)
    : client(client)
{
}

void FileService::getFiles(const GetFilesRequest& data, const std::function<void(drogon::HttpStatusCode, const GetFilesResponse&)>& callback)
{
    Json::Value json;
    json["token"] = data.token;
    auto request = drogon::HttpRequest::newHttpJsonRequest(json);
    request->setMethod(drogon::Post);
    request->setPath("/files/list");
    client->sendRequest(request, [callback](drogon::ReqResult result, const drogon::HttpResponsePtr& response) {
        GetFilesResponse data{};
        if (result != drogon::ReqResult::Ok || !response) {
            callback(drogon::k503ServiceUnavailable, data);
            return;
        }
        if (response->statusCode() != drogon::k200OK) {
            callback(response->statusCode(), data);
            return;
        }
        auto json = response->getJsonObject();
        if (!json || !json->isObject() || !(*json)["files"].isArray()) {
            callback(drogon::k502BadGateway, data);
            return;
        }
        for (const auto& file : (*json)["files"]) {
            if (!file.isObject() || !file["path"].isString() || !file["size"].isInt64()) {
                data.files.clear();
                callback(drogon::k502BadGateway, data);
                return;
            }
            FileInfo info;
            info.path = file["path"].asString();
            info.size = file["size"].asInt64();
            data.files.push_back(info);
        }
        callback(response->statusCode(), data);
    }, 10.0);
}