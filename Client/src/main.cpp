#include <iostream>
#include <exception>
#include "../include/UserStorage.h"
#include <openssl/rand.h>
#include <vector>
#include <cstdint>
#include <stdexcept>
#include "CryptoContext.h"
#include "UserAuthentication.h"
#include "FileService.h"
#include <curl/curl.h>
#include <limits>
#include <future>
#include <utility>
#include "Algorithms/MacGuffin/MacGuffin.h"
#include "Algorithms/RC5/RC5.h"
#include <memory>
#include "Errors.h"
#include <fstream>
#include <filesystem>
#include <trantor/net/EventLoopThread.h>

std::vector<uint8_t> generateRandomBytes(size_t size)
{
    std::vector<uint8_t> result(size);
    if (RAND_bytes(result.data(), static_cast<int>(size)) != 1) {
        throw std::runtime_error("Failed to generate random bytes");
    }
    return result;
}

type generateIV(size_t blockSize, CipherMode cipherMode)
{
    if (cipherMode == CipherMode::ECB) return {};
    type iv = generateRandomBytes(blockSize);
    if (cipherMode == CipherMode::RANDOM_DELTA) iv.back() |= 1;
    return iv;
}

int main()
{
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
        std::cerr << "Failed to initialize libcurl\n";
        return 1;
    }
    try {
        UserStorage storage;
        trantor::EventLoopThread loopThread;
        loopThread.run();
        auto client = drogon::HttpClient::newHttpClient("http://127.0.0.1:8080", loopThread.getLoop());
        UserAuthentication authentication(client);
        FileService fileService(client);
        while (true) {
            std::cout << "\n1. Register\n";
            std::cout << "2. Login\n";
            std::cout << "0. Exit\n";
            std::cout << "Select action: ";
            int choice;
            if (!(std::cin >> choice)) {
                if (std::cin.eof()) break;
                std::cin.clear();
                std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
                std::cout << "Invalid input\n";
                continue;
            }
            if (choice == 0) break;
            else if (choice == 1) {
                RegisterRequest request;
                std::cout << "Enter login: ";
                std::cin >> request.login;
                std::cout << "Enter password: ";
                std::cin >> request.password;
                std::promise<void> promise;
                auto future = promise.get_future();
                authentication.registerUser(request, [&promise](drogon::HttpStatusCode status, const RegisterResponse& response) {
                    std::cout << response.message << "\n";
                    promise.set_value();
                });
                future.get();
            }
            else if (choice == 2) {
                LoginRequest request;
                std::cout << "Enter login: ";
                std::cin >> request.login;
                std::cout << "Enter password: ";
                std::cin >> request.password;
                auto saveUser = storage.getUser(request.login);
                if (saveUser.has_value()) request.token = saveUser->token;
                std::promise<std::pair<drogon::HttpStatusCode, LoginResponse>> promise;
                auto future = promise.get_future();
                authentication.loginUser(request, [&promise](drogon::HttpStatusCode status, const LoginResponse& response) {
                    promise.set_value({status, response});
                });
                auto [status, response] = future.get();
                std::cout << response.message << "\n";
                if (status != drogon::k200OK) continue;
                // ключи, токен
                UserData user;
                if (saveUser.has_value()) {
                    user = saveUser.value();
                    if (user.userId != response.userId) {
                        std::cout << "User ID mismatch\n";
                        continue;
                    }
                    if (user.token != response.token) {
                        user.token = response.token;
                        storage.updateToken(user.userId, user.token);
                    }
                }
                else {
                    size_t rc5KeySize;
                    while (true) {
                        std::cout << "Enter RC5 key size in bytes (1-255): ";
                        if (std::cin >> rc5KeySize && rc5KeySize >= 1 && rc5KeySize <= 255) break;
                        if (std::cin.eof()) throw std::runtime_error("Input closed");
                        std::cin.clear();
                        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
                        std::cout << "Invalid key size. Try again.\n";
                    }
                    user.userId = response.userId;
                    user.login = request.login;
                    user.token = response.token;
                    user.macguffinKey = generateRandomBytes(16);
                    user.rc5Key = generateRandomBytes(rc5KeySize);
                    storage.saveUser(user);
                }
                // после авторизации
                while (true) {
                    std::cout << "\n1. Get files\n";
                    std::cout << "2. Upload file\n";
                    std::cout << "3. Download file\n";
                    std::cout << "4. Delete file\n";
                    std::cout << "0. Logout\n";
                    std::cout << "Select action: ";
                    int action;
                    if (!(std::cin >> action)) {
                        if (std::cin.eof()) break;
                        std::cin.clear();
                        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
                        std::cout << "Invalid input\n";
                        continue;
                    }
                    if (action == 0) break;
                    else if (action == 1) {
                        GetFilesRequest request;
                        request.token = user.token;
                        std::promise<std::pair<drogon::HttpStatusCode, GetFilesResponse>> promise;
                        auto future = promise.get_future();
                        fileService.getFiles(request, [&promise](drogon::HttpStatusCode status, const GetFilesResponse& response) {
                            promise.set_value({status, response});
                        });
                        auto [status, response] = future.get();
                        if (status == drogon::k401Unauthorized) {
                            std::cout << "Please log in again.\n";
                            continue;
                        }
                        if (status != drogon::k200OK) {
                            std::cout << "Failed to get files\n";
                            continue;
                        }
                        if (response.files.empty()) {
                            std::cout << "No files found\n";
                            continue;
                        }
                        for (const auto& file : response.files) {
                            std::cout << file.path << " | " << file.size << " bytes\n";
                        }
                    }
                    else if (action == 2) {
                        std::string inputPath;
                        std::cout << "Enter file path: ";
                        std::getline(std::cin >> std::ws, inputPath);
                        if (!std::filesystem::is_regular_file(inputPath)) {
                            std::cout << "File not found\n";
                            continue;
                        }
                        std::cout << "1. MacGuffin\n";
                        std::cout << "2. RC5\n";
                        std::cout << "Select algorithm: ";
                        int algorithm;
                        if (!(std::cin >> algorithm) || (algorithm != 1 && algorithm != 2)) {
                            std::cin.clear();
                            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
                            std::cout << "Invalid algorithm\n";
                            continue;
                        }
                        size_t wordSize = 0;
                        size_t rounds = 0;
                        if (algorithm == 2) {
                            std::cout << "Enter word size (16, 32, 64): ";
                            if (!(std::cin >> wordSize) || (wordSize != 16 && wordSize != 32 && wordSize != 64)) {
                                std::cin.clear();
                                std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
                                std::cout << "Invalid word size\n";
                                continue;
                            }
                            std::cout << "Enter number of rounds (0-255): ";
                            if (!(std::cin >> rounds) || rounds > 255) {
                                std::cin.clear();
                                std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
                                std::cout << "Invalid number of rounds\n";
                                continue;
                            }
                        }
                        std::cout << "1. ECB\n";
                        std::cout << "2. CBC\n";
                        std::cout << "3. PCBC\n";
                        std::cout << "4. CFB\n";
                        std::cout << "5. OFB\n";
                        std::cout << "6. CTR\n";
                        std::cout << "7. RANDOM_DELTA\n";
                        std::cout << "Select cipher mode: ";
                        int mode;
                        if (!(std::cin >> mode) || mode < 1 || mode > 7) {
                            std::cin.clear();
                            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
                            std::cout << "Invalid cipher mode\n";
                            continue;
                        }
                        CipherMode cipherModes[] = {
                            CipherMode::ECB,
                            CipherMode::CBC,
                            CipherMode::PCBC,
                            CipherMode::CFB,
                            CipherMode::OFB,
                            CipherMode::CTR,
                            CipherMode::RANDOM_DELTA
                        };
                        CipherMode cipherMode = cipherModes[mode - 1];

                        std::cout << "1. ANSI X9.23\n";
                        std::cout << "2. PKCS7\n";
                        std::cout << "3. ISO10126\n";
                        std::cout << "Select padding mode: ";
                        int padding;
                        if (!(std::cin >> padding) || padding < 1 || padding > 3) {
                            std::cin.clear();
                            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
                            std::cout << "Invalid padding mode\n";
                            continue;
                        }
                        PaddingMode paddingModes[] = {
                            PaddingMode::ANSI_X923,
                            PaddingMode::PKCS7,
                            PaddingMode::ISO10126
                        };
                        PaddingMode paddingMode = paddingModes[padding - 1];

                        std::unique_ptr<ISymmetricCipher> cipher;
                        type key;
                        if (algorithm == 1) {
                            cipher = std::make_unique<MacGuffin>();
                            key = user.macguffinKey;
                        }
                        else {
                            cipher = std::make_unique<RC5>(wordSize, rounds);
                            key = user.rc5Key;
                        }
                        type iv = generateIV(cipher->getBlockSize(), cipherMode);
                        type randomBytes = generateRandomBytes(16);
                        std::string tempName;
                        const std::string hex = "0123456789abcdef";
                        for (uint8_t byte : randomBytes) {
                            tempName += hex[byte >> 4];
                            tempName += hex[byte & 0x0F];
                        }
                        std::filesystem::path tempPath = std::filesystem::temp_directory_path() / (tempName + ".bin");
                        try {
                            CryptoContext context(*cipher, key, cipherMode, paddingMode, iv, {});
                            context.encrypt(inputPath, tempPath.string());
                        }
                        catch (Error error) {
                            std::filesystem::remove(tempPath);
                            if (error == Error::COUNTER_OVERFLOW) {
                                std::cout << "File is too large for the selected cipher mode\n";
                            }
                            else std::cout << "Encryption failed\n";
                            continue;
                        }
                        UploadFileRequest request;
                        request.token = user.token;
                        request.name = std::filesystem::path(inputPath).filename().string();
                        request.path = std::filesystem::absolute(inputPath).lexically_normal().generic_string();
                        if (request.path.front() != '/') {
                            request.path = "/" + request.path;
                        }
                        if (algorithm == 1) {
                            request.algorithm = "MacGuffin";
                        }
                        else {
                            request.algorithm = "RC5";
                            request.wordSize = static_cast<int>(wordSize);
                            request.rounds = static_cast<int>(rounds);
                        }
                        const std::string cipherModeNames[] = {
                            "ECB", "CBC", "PCBC", "CFB", "OFB", "CTR", "RANDOM_DELTA"
                        };
                        const std::string paddingModeNames[] = {
                            "ANSI_X923", "PKCS7", "ISO10126"
                        };
                        request.cipherMode = cipherModeNames[mode - 1];
                        request.paddingMode = paddingModeNames[padding - 1];
                        request.iv.assign(iv.begin(), iv.end());
                        std::cout << "Uploading file...\n";
                        fileService.uploadFile(request, tempPath.string(), [](drogon::HttpStatusCode status, const UploadFileResponse& response) {
                            if (status == drogon::k401Unauthorized) {
                                std::cout << "Please log in again.\n";
                                return;
                            }
                            std::cout << response.message << "\n";
                        });
                        std::filesystem::remove(tempPath);
                    }
                    else if (action == 3) {
                        std::string path;
                        std::cout << "Enter file path on server: ";
                        std::getline(std::cin >> std::ws, path);
                        if (path.empty() || path.front() != '/') {
                            std::cout << "Invalid file path\n";
                            continue;
                        }
                        std::string outputPath;
                        std::cout << "Enter path to save decrypted file: ";
                        std::getline(std::cin >> std::ws, outputPath);
                        if (outputPath.empty() || std::filesystem::exists(outputPath)) {
                            std::cout << "Invalid output path or file already exists\n";
                            continue;
                        }
                        DownloadFileRequest request;
                        request.token = user.token;
                        request.path = path;
                        request.offset = 0;
                        std::promise<std::pair<drogon::HttpStatusCode, DownloadFileResponse>> promise;
                        auto future = promise.get_future();
                        fileService.downloadFile(request, [&promise](drogon::HttpStatusCode status, const DownloadFileResponse& response) {
                            promise.set_value({status, response});
                        });
                        auto [status, response] = future.get();
                        if (status == drogon::k401Unauthorized) {
                            std::cout << "Please log in again.\n";
                            continue;
                        }
                        if (status != drogon::k200OK) {
                            std::cout << "Failed to download file\n";
                            continue;
                        }
                        type randomBytes = generateRandomBytes(16);
                        std::string tempName;
                        const std::string hex = "0123456789abcdef";
                        for (uint8_t byte : randomBytes) {
                            tempName += hex[byte >> 4];
                            tempName += hex[byte & 0x0F];
                        }
                        std::filesystem::path tempPath = std::filesystem::temp_directory_path() / (tempName + ".bin");
                        std::ofstream file(tempPath, std::ios::binary);
                        if (!file) {
                            std::cout << "Failed to create temporary file\n";
                            continue;
                        }
                        request.fileId = response.fileId;
                        int64_t totalSize = response.size;
                        bool success = true;
                        DownloadFileResponse chunk = response;
                        std::cout << "Downloading file...\n";
                        while (request.offset < totalSize) {
                            if (chunk.encryptedData.empty() || chunk.encryptedData.size() > static_cast<uint64_t>(totalSize - request.offset)) {
                                success = false;
                                break;
                            }
                            file.write(chunk.encryptedData.data(), chunk.encryptedData.size());
                            if (!file) {
                                success = false;
                                break;
                            }
                            request.offset += chunk.encryptedData.size();
                            if (request.offset == totalSize) break;
                            std::promise<std::pair<drogon::HttpStatusCode, DownloadFileResponse>> chunkPromise;
                            auto chunkFuture = chunkPromise.get_future();
                            fileService.downloadFile(request, [&chunkPromise](drogon::HttpStatusCode status, const DownloadFileResponse& response) {
                                chunkPromise.set_value({status, response});
                            });
                            auto [chunkStatus, chunkResponse] = chunkFuture.get();
                            if (chunkStatus == drogon::k401Unauthorized) {
                                std::cout << "Please log in again.\n";
                                success = false;
                                break;
                            }
                            if (chunkStatus != drogon::k200OK || chunkResponse.fileId != response.fileId || chunkResponse.size != totalSize) {
                                success = false;
                                break;
                            }
                            chunk = std::move(chunkResponse);
                        }
                        file.close();
                        if (!success || !file || request.offset != totalSize) {
                            std::filesystem::remove(tempPath);
                            std::cout << "Failed to download file\n";
                            continue;
                        }
                        try {
                            std::unique_ptr<ISymmetricCipher> cipher;
                            type key;
                            if (response.algorithm == "MacGuffin") {
                                cipher = std::make_unique<MacGuffin>();
                                key = user.macguffinKey;
                            }
                            else if (response.algorithm == "RC5") {
                                if (!response.wordSize.has_value() || !response.rounds.has_value()) {
                                    throw Error::ERROR_BLOCK_SIZE;
                                }
                                cipher = std::make_unique<RC5>(response.wordSize.value(), response.rounds.value());
                                key = user.rc5Key;
                            }
                            else {
                                throw Error::ERROR_BLOCK_SIZE;
                            }
                            CipherMode cipherMode;
                            if (response.cipherMode == "ECB") cipherMode = CipherMode::ECB;
                            else if (response.cipherMode == "CBC") cipherMode = CipherMode::CBC;
                            else if (response.cipherMode == "PCBC") cipherMode = CipherMode::PCBC;
                            else if (response.cipherMode == "CFB") cipherMode = CipherMode::CFB;
                            else if (response.cipherMode == "OFB") cipherMode = CipherMode::OFB;
                            else if (response.cipherMode == "CTR") cipherMode = CipherMode::CTR;
                            else if (response.cipherMode == "RANDOM_DELTA") cipherMode = CipherMode::RANDOM_DELTA;
                            else throw Error::ERROR_BLOCK_SIZE;
                            PaddingMode paddingMode;
                            if (response.paddingMode == "ANSI_X923") paddingMode = PaddingMode::ANSI_X923;
                            else if (response.paddingMode == "PKCS7") paddingMode = PaddingMode::PKCS7;
                            else if (response.paddingMode == "ISO10126") paddingMode = PaddingMode::ISO10126;
                            else throw Error::ERROR_BLOCK_SIZE;
                            type iv(response.iv.begin(), response.iv.end());
                            CryptoContext context(*cipher, key, cipherMode, paddingMode, iv, {});
                            context.decrypt(tempPath.string(), outputPath);
                            std::cout << "File downloaded and decrypted successfully\n";
                        }
                        catch (...) {
                            std::filesystem::remove(tempPath);
                            std::filesystem::remove(outputPath);
                            std::cout << "Decryption failed\n";
                            continue;
                        }
                        std::filesystem::remove(tempPath);
                    }
                    else if (action == 4) {
                        DeleteFileRequest request;
                        request.token = user.token;
                        std::cout << "Enter file path on server: ";
                        std::getline(std::cin >> std::ws, request.path);
                        if (request.path.empty() || request.path.front() != '/') {
                            std::cout << "Invalid file path\n";
                            continue;
                        }
                        std::promise<void> promise;
                        auto future = promise.get_future();
                        fileService.deleteFile(request, [&promise](drogon::HttpStatusCode status, const DeleteFileResponse& response) {
                            if (status == drogon::k401Unauthorized) {
                                std::cout << "Please log in again.\n";
                            } else {
                                std::cout << response.message << "\n";
                            }
                            promise.set_value();
                        });
                        future.get();
                    }
                    else {
                        std::cout << "Invalid action\n";
                    }
                }
            }
            else {
                std::cout << "Invalid action\n";
            }
        }
    }
    catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        curl_global_cleanup();
        return 1;
    }
    curl_global_cleanup();
    return 0;
}