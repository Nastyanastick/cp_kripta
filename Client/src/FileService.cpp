#include "../include/FileService.h"
#include <curl/curl.h>
#include <fstream>
#include <filesystem>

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

void FileService::uploadFile(const UploadFileRequest& request, const std::string& encryptedFilePath, const std::function<void(drogon::HttpStatusCode, const UploadFileResponse&)>& callback)
{
    CURL* curl = curl_easy_init();
    if (!curl) {
        callback(drogon::k503ServiceUnavailable, UploadFileResponse{"Failed to initialize curl"});
        return;
    }
    std::ifstream file(encryptedFilePath, std::ios::binary);
    if (!file) {
        curl_easy_cleanup(curl);
        callback(drogon::k400BadRequest, UploadFileResponse{"Failed to open file"});
        return;
    }
    std::error_code ec;
    uint64_t fileSize = std::filesystem::file_size(encryptedFilePath, ec);
    if (ec) {
        curl_easy_cleanup(curl);
        callback(drogon::k400BadRequest, UploadFileResponse{"failed to get file size"});
        return;
    }
    struct curl_slist* headers = nullptr;
    headers = curl_slist_append(headers, ("token: " + request.token).c_str());
    headers = curl_slist_append(headers, ("name: " + request.name).c_str());
    headers = curl_slist_append(headers, ("path: " + request.path).c_str());
    headers = curl_slist_append(headers, ("algorithm: " + request.algorithm).c_str());
    headers = curl_slist_append(headers, ("cipherMode: " + request.cipherMode).c_str());
    headers = curl_slist_append(headers, ("paddingMode: " + request.paddingMode).c_str());
    if (request.wordSize.has_value()) {
        headers = curl_slist_append(headers, ("wordSize: " + std::to_string(request.wordSize.value())).c_str());
    }
    if (request.rounds.has_value()) {
        headers = curl_slist_append(headers, ("rounds: " + std::to_string(request.rounds.value())).c_str());
    }
    std::string ivHex;
    const std::string hex = "0123456789abcdef";
    for (unsigned char byte : request.iv) {
        ivHex += hex[byte >> 4];
        ivHex += hex[byte & 0x0F];
    }
    headers = curl_slist_append(headers, ("iv: " + ivHex).c_str());

    curl_easy_setopt(curl, CURLOPT_URL, "http://127.0.0.1:8080/files/upload");    //адрес сервера
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(fileSize));
    curl_easy_setopt(curl, CURLOPT_READDATA, &file);
    curl_easy_setopt(curl, CURLOPT_READFUNCTION, +[](char* buffer, size_t size, size_t count, void* userdata)->size_t{  // преобразуем с помощью унарного + в указатель на фукнцию. каким образом считываем данные
        auto* inputFile = static_cast<std::ifstream*>(userdata);
        inputFile->read(buffer, size * count);
        if (inputFile->bad() || (inputFile->fail() && !inputFile->eof())) return CURL_READFUNC_ABORT;
        return inputFile->gcount(); // количество прочитанных байт
    });
    std::string responseBody;
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &responseBody);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, +[](char* buffer, size_t size, size_t count, void* userdata) -> size_t {
        auto* response = static_cast<std::string*>(userdata);
        response->append(buffer, size * count);
        return size * count;
    });
    CURLcode result = curl_easy_perform(curl);
    if (result != CURLE_OK) {
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
        callback(drogon::k503ServiceUnavailable, UploadFileResponse{curl_easy_strerror(result)});
        return;
    }
    long statusCode = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &statusCode);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    Json::Value json;
    Json::Reader reader;
    if (!reader.parse(responseBody, json) || !json.isObject() || !json["message"].isString()) {
        callback(drogon::k502BadGateway, UploadFileResponse{"Invalid server response"});
        return;
    }
    UploadFileResponse response;
    response.message = json["message"].asString();
    callback(static_cast<drogon::HttpStatusCode>(statusCode), response);
}

void FileService::downloadFile(const DownloadFileRequest& request, const std::function<void(drogon::HttpStatusCode, const DownloadFileResponse&)>& callback)
{
    Json::Value json;
    json["token"] = request.token;
    json["path"] = request.path;
    json["offset"] = Json::Int64(request.offset);
    if (request.fileId.has_value()) {
        json["fileId"] = request.fileId.value();
    }
    auto httpRequest = drogon::HttpRequest::newHttpJsonRequest(json);
    httpRequest->setMethod(drogon::Post);
    httpRequest->setPath("/files/download");
    client->sendRequest(httpRequest, [callback](drogon::ReqResult result, const drogon::HttpResponsePtr& response) {
        if (result != drogon::ReqResult::Ok || !response) {
            callback(drogon::k503ServiceUnavailable, {});
            return;
        }
        auto status = response->statusCode();
        if (status != drogon::k200OK) {
            callback(status, {});
            return;
        }
        DownloadFileResponse data{};
        try {
            data.fileId = std::stoi(response->getHeader("fileId"));
            data.size = std::stoll(response->getHeader("size"));
            data.algorithm = response->getHeader("algorithm");
            data.cipherMode = response->getHeader("cipherMode");
            data.paddingMode = response->getHeader("paddingMode");
            std::string wordSize = response->getHeader("wordSize");
            std::string rounds = response->getHeader("rounds");
            std::string iv = response->getHeader("iv");
            if (!wordSize.empty()) {
                data.wordSize = std::stoi(wordSize);
            }
            if (!rounds.empty()) {
                data.rounds = std::stoi(rounds);
            }
            if (iv.size() % 2 != 0 || iv.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) {
                callback(drogon::k502BadGateway, {});
                return;
            }
            if (!iv.empty()) {
                data.iv = drogon::utils::hexToBinaryVector(iv.data(), iv.size());
            }
            auto body = response->body();
            data.encryptedData.assign(body.begin(), body.end());
        } catch (...) {
            callback(drogon::k502BadGateway, {});
            return;
        }
        callback(status, data);
    }, 10.0);
}

void FileService::deleteFile(const DeleteFileRequest& request, const std::function<void(drogon::HttpStatusCode, const DeleteFileResponse&)>& callback)
{
    Json::Value json;
    json["token"] = request.token;
    json["path"] = request.path;
    auto httpRequest = drogon::HttpRequest::newHttpJsonRequest(json);
    httpRequest->setMethod(drogon::Post);
    httpRequest->setPath("/files/delete");
    client->sendRequest(httpRequest, [callback](drogon::ReqResult result, const drogon::HttpResponsePtr& response) {
        if (result != drogon::ReqResult::Ok || !response) {
            callback(drogon::k503ServiceUnavailable, DeleteFileResponse{"Server unavailable"});
            return;
        }
        auto json = response->getJsonObject();
        if (!json || !json->isObject() || !(*json)["message"].isString()) {
            callback(drogon::k502BadGateway, DeleteFileResponse{"Invalid server response"});
            return;
        }
        DeleteFileResponse data;
        data.message = (*json)["message"].asString();
        callback(response->statusCode(), data);
    }, 10.0);
}