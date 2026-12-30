# SPDX-FileCopyrightText: 2026 Baris Altuncay
# SPDX-License-Identifier: MIT
cmake_minimum_required(VERSION 3.21)

project(sigupdate VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
# So the DLL needs no Visual C++ runtime.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

option(SIGUPDATE_TESTS "Build the tests" ON)
option(SIGUPDATE_SANITIZE "Build with AddressSanitizer and UBSan" OFF)

if(SIGUPDATE_SANITIZE)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined)
    add_link_options(-fsanitize=address,undefined)
endif()

add_library(monocypher STATIC
    third_party/monocypher/monocypher.c
    third_party/monocypher/monocypher-ed25519.c)
target_include_directories(monocypher SYSTEM PUBLIC third_party/monocypher)

if(MSVC)
    add_compile_options(/W4 /permissive- /utf-8)
else()
    add_compile_options(-Wall -Wextra)
endif()

# What doesn't need Windows.
add_library(sigupdate_core STATIC src/feed.cpp src/client.cpp)
target_include_directories(sigupdate_core PUBLIC include src)
target_compile_definitions(sigupdate_core PRIVATE SIGUPDATE_STATIC)
target_link_libraries(sigupdate_core PUBLIC monocypher)

if(WIN32)
    add_library(sigupdate SHARED src/sigupdate.cpp src/platform_win.cpp)
    target_include_directories(sigupdate PUBLIC include)
    target_compile_definitions(sigupdate PRIVATE SIGUPDATE_BUILD UNICODE _UNICODE)
    target_link_libraries(sigupdate PRIVATE sigupdate_core winhttp shell32 ole32)

    add_executable(example examples/example.c)
    target_link_libraries(example PRIVATE sigupdate)
endif()

add_executable(sigupdate-tool tools/sigupdate-tool.cpp)
target_link_libraries(sigupdate-tool PRIVATE sigupdate_core)
if(WIN32)
    target_link_libraries(sigupdate-tool PRIVATE bcrypt advapi32)
    target_compile_definitions(sigupdate-tool PRIVATE NOMINMAX)
endif()

if(SIGUPDATE_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

include(GNUInstallDirs)
if(WIN32)
    install(TARGETS sigupdate)
    install(FILES include/sigupdate.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
endif()
install(TARGETS sigupdate-tool)
install(FILES LICENSE DESTINATION .)
install(FILES third_party/monocypher/LICENCE.md DESTINATION . RENAME LICENSE-monocypher.md)
