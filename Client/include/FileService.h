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
    void uploadFile(const UploadFileRequest& request, const std::string& encryptedFilePath, const std::function<void(drogon::HttpStatusCode, const UploadFileResponse&)>& callback);
    void downloadFile(const DownloadFileRequest& request, const std::function<void(drogon::HttpStatusCode, const DownloadFileResponse&)>& callback);
    void deleteFile(const DeleteFileRequest& request, const std::function<void(drogon::HttpStatusCode, const DeleteFileResponse&)>& callback);
};