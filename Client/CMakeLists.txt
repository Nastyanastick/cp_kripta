find_package(Drogon CONFIG REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(SQLite3 REQUIRED)
find_package(CURL REQUIRED)

file(GLOB_RECURSE clientSources CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp"
)

add_executable(Client ${clientSources})

target_include_directories(Client PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
)

target_link_libraries(Client PRIVATE
    Core
    Drogon::Drogon
    OpenSSL::Crypto
    SQLite3_lib
    CURL::libcurl
)