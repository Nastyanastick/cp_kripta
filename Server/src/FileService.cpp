#include "../include/FileService.h"
#include "../../Contracts/FileContract.h"
#include "../include/UserAuthentication.h"
#include <drogon/orm/DbClient.h>
#include <drogon/utils/Utilities.h>
#include <algorithm>


void FileService::getFiles(const drogon::HttpRequestPtr& request, std::function<void(const drogon::HttpResponsePtr&)>&& callback) {
    auto sendResponse = [callback](drogon::HttpStatusCode status, const GetFilesResponse& result) {
        Json::Value json;
        json["files"] = Json::Value(Json::arrayValue);
        for (const FileInfo& file : result.files) {
            Json::Value item;
            item["path"] = file.path;
            item["size"] = static_cast<Json::Int64>(file.size);
            json["files"].append(item);
        }
        auto response = drogon::HttpResponse::newHttpJsonResponse(json);
        response->setStatusCode(status);
        callback(response);
    };
    auto json = request->getJsonObject();
    if (!json || !json->isObject() || !(*json)["token"].isString()) {
        sendResponse(drogon::k400BadRequest, {});
        return;
    }
    GetFilesRequest data;
    data.token = (*json)["token"].asString();
    UserAuthentication::validateToken(data.token, [sendResponse](drogon::HttpStatusCode status, int userId) {
        if (status != drogon::k200OK) {
            sendResponse(status, {});
            return;
        }
        try {
            auto client = drogon::app().getDbClient();
            client->execSqlAsync(
                "select path, size from files where user_id = $1 and upload_completed = true",
                [sendResponse](const drogon::orm::Result& result) {
                    GetFilesResponse data;
                    try {
                        for (const auto& row : result) {
                            FileInfo file;
                            file.path = row["path"].as<std::string>();
                            file.size = row["size"].as<int64_t>();
                            data.files.push_back(file);
                        }
                    } catch (...) {
                        sendResponse(drogon::k500InternalServerError, {});
                        return;
                    }
                    sendResponse(drogon::k200OK, data);
                },
                [sendResponse](const drogon::orm::DrogonDbException&) {
                    sendResponse(drogon::k500InternalServerError, {});
                },
                userId
            );
        } catch (...) {
            sendResponse(drogon::k500InternalServerError, {});
        }
    });
}


static void saveFileChunks(const drogon::HttpRequestPtr& request, const std::shared_ptr<drogon::orm::Transaction>& transaction, int fileId, size_t offset, const std::function<void(drogon::HttpStatusCode, const UploadFileResponse&)>& sendResponse) {
    try {
        std::string_view encryptedData = request->body();
        const size_t chunkSize = 256 * 1024;

        if (offset == encryptedData.size()) {
            transaction->execSqlAsync(
                "update files set upload_completed = true where file_id = $1",
                [sendResponse, transaction](const drogon::orm::Result& result) {
                    try {
                        if (result.affectedRows() != 1) {   // сколько строк затронута sql запросом
                            transaction->rollback();
                            sendResponse(drogon::k500InternalServerError, {"Database error"});
                            return;
                        }

                        transaction->setCommitCallback(
                            [sendResponse](bool success) {
                                if (success) {
                                    sendResponse(drogon::k201Created, {"File uploaded successfully"});
                                } else {
                                    sendResponse(drogon::k500InternalServerError, {"Commit failed"});
                                }
                            }
                        );
                    } catch (...) {
                        transaction->rollback();
                        sendResponse(drogon::k500InternalServerError, {"Internal server error"});
                    }
                },
                [sendResponse, transaction](const drogon::orm::DrogonDbException&) {
                    transaction->rollback();
                    sendResponse(drogon::k500InternalServerError, {"Database error"});
                },
                fileId
            );
            return;
        }

        size_t currentSize = std::min(chunkSize, encryptedData.size() - offset);
        std::string_view part = encryptedData.substr(offset, currentSize);
        std::vector<char> chunk(part.begin(), part.end());

        transaction->execSqlAsync(
            "insert into file_chunks (file_id, chunk_offset, encrypted_data) values ($1, $2, $3)",
            [sendResponse, request, transaction, fileId, offset, currentSize](const drogon::orm::Result&) {
                saveFileChunks(request, transaction, fileId, offset + currentSize, sendResponse);
            },
            [sendResponse, transaction](const drogon::orm::DrogonDbException&) {
                transaction->rollback();
                sendResponse(drogon::k500InternalServerError, {"Database error"});
            },
            fileId, static_cast<int64_t>(offset), chunk
        );
    } catch (...) {
        transaction->rollback();
        sendResponse(drogon::k500InternalServerError, {"Internal server error"});
    }
}

void FileService::uploadFile(const drogon::HttpRequestPtr& request, std::function<void(const drogon::HttpResponsePtr&)>&& callback) {
    auto sendResponse = [callback](drogon::HttpStatusCode status, const UploadFileResponse& result) {
        Json::Value json;
        json["message"] = result.message;
        auto response = drogon::HttpResponse::newHttpJsonResponse(json);
        response->setStatusCode(status);
        callback(response);
    };

    UploadFileRequest data;
    data.token = request->getHeader("token");   // возвращает ссылку на строку std::string&
    data.name = request->getHeader("name");
    data.path = request->getHeader("path");
    data.algorithm = request->getHeader("algorithm");
    data.cipherMode = request->getHeader("cipherMode");
    data.paddingMode = request->getHeader("paddingMode");
    data.encryptedData = request->body();
    std::string wordSize = request->getHeader("wordSize");
    std::string rounds = request->getHeader("rounds");
    std::string iv = request->getHeader("iv");

    if (data.name.empty() || data.path.empty() || data.algorithm.empty() || data.cipherMode.empty() || data.paddingMode.empty()) {
        sendResponse(drogon::k400BadRequest, {"Invalid request"});
        return;
    }
    if (data.algorithm != "MacGuffin" && data.algorithm != "RC5") {
        sendResponse(drogon::k400BadRequest, {"Invalid algorithm"});
        return;
    }
    if (data.algorithm == "RC5") {
        if (wordSize != "16" && wordSize != "32" && wordSize != "64") {
            sendResponse(drogon::k400BadRequest, {"Invalid word size"});
            return;
        }

        if (rounds.empty() || rounds.find_first_not_of("0123456789") != std::string::npos) {
            sendResponse(drogon::k400BadRequest, {"Invalid rounds"});
            return;
        }

        try {
            data.wordSize = std::stoi(wordSize);
            data.rounds = std::stoi(rounds);
        } catch (...) {
            sendResponse(drogon::k400BadRequest, {"Invalid RC5 parameters"});
            return;
        }

        if (data.rounds.value() > 255) {
            sendResponse(drogon::k400BadRequest, {"Invalid rounds"});
            return;
        }
    } else {
        if (!wordSize.empty() || !rounds.empty()) {
            sendResponse(drogon::k400BadRequest, {"Unexpected MacGuffin parameters"});
            return;
        }
    }

    if (data.cipherMode != "ECB" && data.cipherMode != "CBC" && data.cipherMode != "PCBC" && data.cipherMode != "CFB" && data.cipherMode != "OFB" && data.cipherMode != "CTR" && data.cipherMode != "RANDOM_DELTA") {
        sendResponse(drogon::k400BadRequest, {"Invalid cipher mode"});
        return;
    }
    if (data.paddingMode != "ANSI_X923" && data.paddingMode != "PKCS7" && data.paddingMode != "ISO10126") {
        sendResponse(drogon::k400BadRequest, {"Invalid padding mode"});
        return;
    }
    if (iv.size() % 2 != 0 || iv.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) {
        sendResponse(drogon::k400BadRequest, {"Invalid IV"});
        return;
    }
    if (!iv.empty()) {
        data.iv = drogon::utils::hexToBinaryVector(iv.data(), iv.size());
    }
    if (data.name.find('\0') != std::string::npos || data.path.find('\0') != std::string::npos || data.path.front() != '/') {
        sendResponse(drogon::k400BadRequest, {"Invalid file name or path"});
        return;
    }

    if ((data.cipherMode == "ECB" && !iv.empty()) || (data.cipherMode != "ECB" && iv.empty())) {
        sendResponse(drogon::k400BadRequest, {"Invalid IV"});
        return;
    }
    size_t blockSize = 8;
    if (data.algorithm == "RC5") {
        blockSize = 2 * data.wordSize.value() / 8;
    }
    if (data.cipherMode != "ECB" && data.iv.size() != blockSize) {
        sendResponse(drogon::k400BadRequest, {"Invalid IV size"});
        return;
    }

    UserAuthentication::validateToken(data.token, [sendResponse, data, request](drogon::HttpStatusCode status, int userId) {
        if (status != drogon::k200OK) {
            sendResponse(status, {"Authorization failed"});
            return;
        }
        try {
            auto client = drogon::app().getDbClient();
            client->newTransactionAsync(
                [sendResponse, data, request, userId](const std::shared_ptr<drogon::orm::Transaction>& transaction) {
                    try {
                        if (!transaction) {
                            sendResponse(drogon::k500InternalServerError, {"Database error"});
                            return;
                        }
                        transaction->execSqlAsync(
                            "insert into files (user_id, name, path, size, algorithm, word_size, rounds, cipher_mode, padding_mode, iv) values ($1, $2, $3, $4, $5, $6, $7, $8, $9, coalesce($10::bytea, ''::bytea)) on conflict (user_id, path) do nothing returning file_id",
                            [sendResponse, request, transaction](const drogon::orm::Result& result) {
                                try {
                                    if (result.empty()) {
                                        transaction->rollback();
                                        sendResponse(drogon::k409Conflict, {"File already exists"});
                                        return;
                                    }
                                    int fileId = result[0]["file_id"].as<int>();
                                    saveFileChunks(request, transaction, fileId, 0, sendResponse);

                                } catch (...) {
                                    transaction->rollback();
                                    sendResponse(drogon::k500InternalServerError, {"Internal server error"});
                                }
                            },
                            [sendResponse, transaction](const drogon::orm::DrogonDbException&) {
                                transaction->rollback();
                                sendResponse(drogon::k500InternalServerError, {"Database error"});
                            },
                            userId, data.name, data.path, static_cast<int64_t>(data.encryptedData.size()), data.algorithm, data.wordSize, data.rounds, data.cipherMode, data.paddingMode, data.iv
                        );
                    } catch (...) {
                        if (transaction) transaction->rollback();
                        sendResponse(drogon::k500InternalServerError, {"Internal server error"});
                    }
                }
            );
        } catch (...) {
            sendResponse(drogon::k500InternalServerError, {"Internal server error"});
        }
    });

}

void FileService::downloadFile(const drogon::HttpRequestPtr& request, std::function<void(const drogon::HttpResponsePtr&)>&& callback) {
    auto sendResponse = [callback](drogon::HttpStatusCode status, const DownloadFileResponse& result) {
        auto response = drogon::HttpResponse::newHttpResponse();
        response->setStatusCode(status);
        if (status == drogon::k200OK) {
            response->addHeader("fileId", std::to_string(result.fileId));
            response->addHeader("size", std::to_string(result.size));
            response->addHeader("algorithm", result.algorithm);
            response->addHeader("cipherMode", result.cipherMode);
            response->addHeader("paddingMode", result.paddingMode);
            if (result.wordSize.has_value()) {
                response->addHeader("wordSize", std::to_string(result.wordSize.value()));
            }
            if (result.rounds.has_value()) {
                response->addHeader("rounds", std::to_string(result.rounds.value()));
            }
            std::string iv;
            if (!result.iv.empty()) {
                iv = drogon::utils::binaryStringToHex(reinterpret_cast<const unsigned char*>(result.iv.data()), result.iv.size(), true);
            }
            response->addHeader("iv", iv);
            response->setContentTypeCode(drogon::CT_APPLICATION_OCTET_STREAM);
            response->setBody(std::string(result.encryptedData.begin(), result.encryptedData.end()));
        }
        callback(response);
    };

    auto json = request->getJsonObject();
    if (!json || !json->isObject() || !(*json)["token"].isString() || !(*json)["path"].isString() || !(*json)["offset"].isInt64()) {
        sendResponse(drogon::k400BadRequest, {});
        return;
    }
    DownloadFileRequest data;
    data.token = (*json)["token"].asString();
    data.path = (*json)["path"].asString();
    data.offset = (*json)["offset"].asInt64();
    if (!(*json)["fileId"].isNull()) {
        if (!(*json)["fileId"].isInt() || (*json)["fileId"].asInt() <= 0) {
            sendResponse(drogon::k400BadRequest, {});
            return;
        }
        data.fileId = (*json)["fileId"].asInt();
    }
    if (data.offset > 0 && !data.fileId.has_value()) {
        sendResponse(drogon::k400BadRequest, {});
        return;
    }

    if (data.path.empty() || data.path.front() != '/' || data.path.find('\0') != std::string::npos || data.offset < 0) {
        sendResponse(drogon::k400BadRequest, {});
        return;
    }
    UserAuthentication::validateToken(data.token, [sendResponse, data](drogon::HttpStatusCode status, int userId) {
        if (status != drogon::k200OK) {
            sendResponse(status, {});
            return;
        }
        try {
            auto client = drogon::app().getDbClient();
            client->execSqlAsync(
                "select f.file_id, f.size, f.algorithm, f.word_size, f.rounds, f.cipher_mode, f.padding_mode, f.iv, coalesce(c.encrypted_data, ''::bytea) as encrypted_data from files f left join file_chunks c on f.file_id = c.file_id and c.chunk_offset = $3 where f.user_id = $1 and f.path = $2 and f.upload_completed = true and (c.chunk_offset is not null or (f.size = 0 and $3 = 0)) and ($4::integer is null or f.file_id = $4)",
                [sendResponse](const drogon::orm::Result& result) {
                    if (result.empty()) {
                        sendResponse(drogon::k404NotFound, {});
                        return;
                    }
                    DownloadFileResponse data;
                    try {
                        const auto row = result[0];
                        data.fileId = row["file_id"].as<int>();
                        data.size = row["size"].as<int64_t>();
                        data.algorithm = row["algorithm"].as<std::string>();
                        if (!row["word_size"].isNull()) {
                            data.wordSize = row["word_size"].as<int>();
                        }
                        if (!row["rounds"].isNull()) {
                            data.rounds = row["rounds"].as<int>();
                        }
                        data.cipherMode = row["cipher_mode"].as<std::string>();
                        data.paddingMode = row["padding_mode"].as<std::string>();
                        data.iv = row["iv"].as<std::vector<char>>();
                        data.encryptedData = row["encrypted_data"].as<std::vector<char>>();
                    } catch (...) {
                        sendResponse(drogon::k500InternalServerError, {});
                        return;
                    }
                    sendResponse(drogon::k200OK, data);
                },
                [sendResponse](const drogon::orm::DrogonDbException&) {
                    sendResponse(drogon::k500InternalServerError, {});
                },
                userId, data.path, data.offset, data.fileId
            );
        } catch (...) {
            sendResponse(drogon::k500InternalServerError, {});
        }
    });
}


void FileService::deleteFile(const drogon::HttpRequestPtr& request, std::function<void(const drogon::HttpResponsePtr&)>&& callback) {
    auto sendResponse = [callback](drogon::HttpStatusCode status, const DeleteFileResponse& result) {
        Json::Value json;
        json["message"] = result.message;
        auto response = drogon::HttpResponse::newHttpJsonResponse(json);
        response->setStatusCode(status);
        callback(response);
    };

    auto json = request->getJsonObject();
    if (!json || !json->isObject() || !(*json)["token"].isString() || !(*json)["path"].isString()) {
        sendResponse(drogon::k400BadRequest, {"Invalid request"});
        return;
    }
    DeleteFileRequest data;
    data.token = (*json)["token"].asString();
    data.path = (*json)["path"].asString();
    if (data.path.empty() || data.path.front() != '/' || data.path.find('\0') != std::string::npos) {
        sendResponse(drogon::k400BadRequest, {"Invalid file path"});
        return;
    }

    UserAuthentication::validateToken(data.token, [sendResponse, data](drogon::HttpStatusCode status, int userId) {
        if (status != drogon::k200OK) {
            sendResponse(status, {"Authorization failed"});
            return;
        }
        try {
            auto client = drogon::app().getDbClient();
            client->execSqlAsync(
                "delete from files where user_id = $1 and path = $2 and upload_completed = true",
                [sendResponse](const drogon::orm::Result& result) {
                    if (result.affectedRows() == 0) {
                        sendResponse(drogon::k404NotFound, {"File not found"});
                        return;
                    }
                    sendResponse(drogon::k200OK, {"File deleted successfully"});
                },
                [sendResponse](const drogon::orm::DrogonDbException&) {
                    sendResponse(drogon::k500InternalServerError, {"Database error"});
                },
                userId, data.path
            );
        } catch (...) {
            sendResponse(drogon::k500InternalServerError, {"Internal server error"});
        }
    });
}