# Cherry - Advanced Binary Analysis & Reverse-Engineering Framework
# Professional CMake build (C++23, Qt6 GUI, Rust FFI, GLSL graph rendering).
cmake_minimum_required(VERSION 3.20)
project(cherry
    VERSION 1.0.0
    DESCRIPTION "Advanced binary analysis & reverse-engineering framework"
    LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

option(CHERRY_BUILD_GUI     "Build the Qt6 Wireshark-like GUI"      ON)
option(CHERRY_BUILD_RUST    "Build the Rust FFI acceleration crate" ON)
option(CHERRY_BUILD_SQLITE  "Build the SQLite signature database"   ON)
option(CHERRY_BUILD_TESTS   "Build unit tests"                      ON)

# ---- Core engine (pure C++23, no external deps) ----
file(GLOB_RECURSE CHERRY_CORE_SRC CONFIGURE_DEPENDS
    src/*.cpp
    src/bin/*.cpp
    src/disasm/*.cpp
    src/cfg/*.cpp
    src/analysis/*.cpp
    src/report/*.cpp
    src/emu/*.cpp
    src/sym/*.cpp
    src/taint/*.cpp)

# Exclude db if sqlite disabled
if(NOT CHERRY_BUILD_SQLITE)
    list(FILTER CHERRY_CORE_SRC EXCLUDE REGEX "src/db/.*")
endif()

add_library(cherry_core STATIC ${CHERRY_CORE_SRC})
target_include_directories(cherry_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(cherry_core PRIVATE -Wall -Wextra)

# ---- SQLite signature database ----
if(CHERRY_BUILD_SQLITE)
    find_package(SQLite3)
    if(SQLite3_FOUND)
        target_sources(cherry_core PRIVATE src/db/signatures.cpp)
        target_link_libraries(cherry_core PUBLIC SQLite::SQLite3)
        target_compile_definitions(cherry_core PUBLIC CHERRY_HAS_SQLITE=1)
    else()
        message(WARNING "SQLite3 not found - signature DB disabled")
    endif()
endif()

# ---- Rust FFI acceleration crate ----
if(CHERRY_BUILD_RUST)
    find_program(CARGO_EXECUTABLE cargo)
    if(CARGO_EXECUTABLE)
        add_custom_command(
            OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/libcherry_native.a
            COMMAND ${CARGO_EXECUTABLE} build --release
                    --manifest-path ${CMAKE_CURRENT_SOURCE_DIR}/native-rs/Cargo.toml
                    --target-dir ${CMAKE_CURRENT_BINARY_DIR}/cargo
            COMMENT "Building Rust FFI crate (cherry-native)")
        add_custom_target(cherry_native_rust
            DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/libcherry_native.a)
        add_dependencies(cherry_core cherry_native_rust)
        target_link_libraries(cherry_core PUBLIC
            ${CMAKE_CURRENT_BINARY_DIR}/cargo/release/libcherry_native.a
            dl pthread m)
        target_compile_definitions(cherry_core PUBLIC CHERRY_HAS_RUST=1)
    else()
        message(WARNING "cargo not found - Rust FFI disabled")
    endif()
endif()

# ---- CLI front-end ----
add_executable(cherry src/main.cpp)
target_link_libraries(cherry PRIVATE cherry_core)

# ---- Qt6 GUI (Wireshark-like) ----
if(CHERRY_BUILD_GUI)
    find_package(Qt6 COMPONENTS Widgets OpenGL OpenGLWidgets QUIET)
    if(Qt6_FOUND)
        add_subdirectory(gui)
    else()
        message(WARNING "Qt6 not found - GUI disabled")
    endif()
endif()

# ---- Tests ----
if(CHERRY_BUILD_TESTS)
    enable_testing()
    add_executable(cherry_selftest tests/test_decoder.cpp)
    target_link_libraries(cherry_selftest PRIVATE cherry_core)
    add_test(NAME decoder COMMAND cherry_selftest)
endif()

install(TARGETS cherry RUNTIME DESTINATION bin)
