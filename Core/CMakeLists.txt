file(GLOB_RECURSE coreSources CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp"
)

add_library(Core STATIC ${coreSources})

target_include_directories(Core PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
)