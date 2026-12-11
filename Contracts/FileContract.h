#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include <string_view>
#include <optional>

struct GetFilesRequest {
    std::string token;
};

struct FileInfo {
    std::string path;
    int64_t size;
};

struct GetFilesResponse {
    std::vector<FileInfo> files;
};

struct UploadFileRequest {
    std::string token;
    std::string name;
    std::string path;
    std::string algorithm;
    std::optional<int> wordSize;
    std::optional<int> rounds;
    std::string cipherMode;
    std::string paddingMode;
    std::vector<char> iv;
    std::string_view encryptedData;
};

struct UploadFileResponse {
    std::string message;
};

struct DownloadFileRequest {
    std::string token;
    std::string path;
    int64_t offset;
    std::optional<int> fileId;
};

struct DownloadFileResponse {
    int fileId;
    int64_t size;
    std::string algorithm;
    std::optional<int> wordSize;
    std::optional<int> rounds;
    std::string cipherMode;
    std::string paddingMode;
    std::vector<char> iv;
    std::vector<char> encryptedData;
};

struct DeleteFileRequest {
    std::string token;
    std::string path;
};

struct DeleteFileResponse {
    std::string message;
};