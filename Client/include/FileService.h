#pragma once
#include <drogon/HttpClient.h>
#include <functional>
#include "../../Contracts/FileContract.h"

class FileService {
private:
    drogon::HttpClientPtr client;

public:
    FileService(const drogon::HttpClientPtr& client);
    void getFiles(const GetFilesRequest& data, const std::function<void(drogon::HttpStatusCode, const GetFilesResponse&)>& callback);
};