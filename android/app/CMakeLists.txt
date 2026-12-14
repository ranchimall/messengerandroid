cmake_minimum_required(VERSION 3.22.1)

project(peercloud)

# Prebuilt nodejs-mobile shared library. Copy the release zip's:
#   include/ -> app/libnode/include/
#   bin/     -> app/libnode/bin/
add_library(libnode SHARED IMPORTED)
set_target_properties(
    libnode
    PROPERTIES IMPORTED_LOCATION
    ${CMAKE_SOURCE_DIR}/libnode/bin/${ANDROID_ABI}/libnode.so
)

add_library(native-lib SHARED src/main/cpp/native-lib.cpp)

include_directories(libnode/include/node)

find_library(log-lib log)

target_link_libraries(native-lib libnode ${log-lib})
