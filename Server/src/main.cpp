#include <drogon/drogon.h>
#include <iostream>
#include <cstdlib>
#include "../include/UserAuthentication.h"
#include "../include/FileService.h"

int main() {
    const char* password = std::getenv("DB_PASSWORD");

    if (!password || !*password) {
        std::cerr << "Database password is not set\n";
        return 1;
    }

    auto& app = drogon::app();

    drogon::orm::PostgresConfig db{};
    db.host = "127.0.0.1";
    db.port = 5432;
    db.databaseName = "crypto_storage";
    db.username = "postgres";
    db.password = password;
    db.connectionNumber = 4;
    db.name = "default";
    db.isFast = false;
    db.timeout = -1;

    app.addDbClient(db);

    app.registerHandler("/register", &UserAuthentication::registerUser, {drogon::Post});
    app.registerHandler("/login", &UserAuthentication::loginUser, {drogon::Post});
    app.registerHandler("/files/list", &FileService::getFiles, {drogon::Post});
    app.registerHandler("/files/upload", &FileService::uploadFile, {drogon::Post});
    app.registerHandler("/files/download", &FileService::downloadFile, {drogon::Post});
    app.registerHandler("/files/delete", &FileService::deleteFile, {drogon::Post});

    app.setClientMaxBodySize(20ULL * 1024 * 1024 * 1024);
    app.setClientMaxMemoryBodySize(64 * 1024);

    app.addListener("127.0.0.1", 8080);
    app.run();

    return 0;
}