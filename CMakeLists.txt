cmake_minimum_required(VERSION 4.0)
project(lfwall VERSION 0.1.0 LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(LFWALL_BUILD_TESTS "Construire les tests" ON)
option(LFWALL_BUILD_BPF "Compiler le programme XDP (clang -target bpf)" ON)

# --- Dépendances vendored -----------------------------------------------------

add_library(pegtl INTERFACE)
target_include_directories(pegtl SYSTEM INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/vendor/pegtl/include)

add_library(argparse INTERFACE)
target_include_directories(argparse SYSTEM INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/vendor/argparse/include)

# Luau : seuls le compilateur, la VM et CodeGen sont nécessaires (4.1).
set(LUAU_BUILD_CLI OFF CACHE BOOL "" FORCE)
set(LUAU_BUILD_TESTS OFF CACHE BOOL "" FORCE)
add_subdirectory(vendor/luau EXCLUDE_FROM_ALL SYSTEM)

find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBBPF IMPORTED_TARGET libbpf)
pkg_check_modules(SECCOMP IMPORTED_TARGET libseccomp)
pkg_check_modules(CAP IMPORTED_TARGET libcap)
# spdlog : logging du démon uniquement (jamais du worker seccomp'd).
find_package(spdlog CONFIG QUIET)

# --- Bibliothèque cœur --------------------------------------------------------

add_library(lfwall_core STATIC
    src/common/diagnostic.cpp
    src/common/files.cpp
    src/common/json.cpp
    src/common/net.cpp
    src/common/sha256.cpp
    src/ir/ir.cpp
    src/parser/parser.cpp
    src/sema/resolver.cpp
    src/luau/inspect.cpp
    src/compiler/maps.cpp
    src/daemon/state.cpp
    src/daemon/bpf_verify.cpp
    src/daemon/loader.cpp
    src/daemon/service.cpp
    src/daemon/control.cpp
    src/daemon/worker_proto.cpp
    src/daemon/worker.cpp
    src/daemon/spawner.cpp
    src/daemon/slowpath.cpp
    src/daemon/seccomp.cpp
    src/daemon/privileges.cpp
    src/daemon/logging.cpp
    src/daemon/sysctl_audit.cpp
    src/frontend.cpp
)
target_include_directories(lfwall_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(lfwall_core
    PUBLIC pegtl
    PRIVATE Luau.Compiler Luau.VM Luau.CodeGen Luau.Ast)
if(LIBBPF_FOUND)
    target_link_libraries(lfwall_core PRIVATE PkgConfig::LIBBPF)
    target_compile_definitions(lfwall_core PRIVATE LFWALL_HAVE_LIBBPF=1)
endif()
if(SECCOMP_FOUND)
    target_link_libraries(lfwall_core PRIVATE PkgConfig::SECCOMP)
    target_compile_definitions(lfwall_core PRIVATE LFWALL_HAVE_SECCOMP=1)
endif()
if(CAP_FOUND)
    target_link_libraries(lfwall_core PRIVATE PkgConfig::CAP)
    target_compile_definitions(lfwall_core PRIVATE LFWALL_HAVE_CAP=1)
endif()

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(lfwall_core PRIVATE -Wall -Wextra -Wpedantic -Wno-missing-field-initializers)
endif()

# --- CLI ----------------------------------------------------------------------

add_executable(lfwall src/cli/main.cpp)
target_link_libraries(lfwall PRIVATE lfwall_core argparse)
target_compile_definitions(lfwall PRIVATE LFWALL_VERSION="${PROJECT_VERSION}")
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(lfwall PRIVATE -Wall -Wextra -Wpedantic -Wno-missing-field-initializers)
endif()
install(TARGETS lfwall DESTINATION bin)

# --- Démon privilégié (D20) ---------------------------------------------------

add_executable(lfwalld src/daemon/lfwalld.cpp src/daemon/logging_spdlog.cpp)
target_link_libraries(lfwalld PRIVATE lfwall_core argparse)
if(spdlog_FOUND)
    target_link_libraries(lfwalld PRIVATE spdlog::spdlog)
    target_compile_definitions(lfwalld PRIVATE LFWALL_HAVE_SPDLOG=1)
endif()
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(lfwalld PRIVATE -Wall -Wextra -Wpedantic -Wno-missing-field-initializers)
endif()
install(TARGETS lfwalld DESTINATION sbin)

# --- Worker d'inspection Luau (8.1) -------------------------------------------

add_executable(lfwall-inspect src/daemon/inspect_worker.cpp)
target_link_libraries(lfwall-inspect PRIVATE lfwall_core)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(lfwall-inspect PRIVATE -Wall -Wextra -Wpedantic -Wno-missing-field-initializers)
endif()
install(TARGETS lfwall-inspect DESTINATION libexec/lfwall)

# --- Programme XDP ------------------------------------------------------------

if(LFWALL_BUILD_BPF)
    find_program(CLANG_BPF clang)
    if(CLANG_BPF)
        set(BPF_OBJ ${CMAKE_CURRENT_BINARY_DIR}/lfwall.bpf.o)
        add_custom_command(
            OUTPUT ${BPF_OBJ}
            # -mcpu=v3 : atomiques (compare-and-swap GCRA), noyau ≥ 5.12.
            COMMAND ${CLANG_BPF} -O2 -g -target bpf -mcpu=v3 -Wall
                    -I${CMAKE_CURRENT_SOURCE_DIR}/src
                    -c ${CMAKE_CURRENT_SOURCE_DIR}/src/xdp/lfwall.bpf.c -o ${BPF_OBJ}
            DEPENDS src/xdp/lfwall.bpf.c src/xdp/abi.h
            COMMENT "Compilation du programme XDP")
        add_custom_target(lfwall_bpf ALL DEPENDS ${BPF_OBJ})
        install(FILES ${BPF_OBJ} DESTINATION lib/lfwall)
    endif()
endif()

# --- Tests --------------------------------------------------------------------

if(LFWALL_BUILD_TESTS)
    enable_testing()
    add_executable(lfwall_tests tests/main.cpp)
    target_link_libraries(lfwall_tests PRIVATE lfwall_core)
    target_compile_definitions(lfwall_tests PRIVATE
        LFWALL_TEST_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests"
        LFWALL_INSPECT_BIN="$<TARGET_FILE:lfwall-inspect>"
        LFWALLD_BIN="$<TARGET_FILE:lfwalld>")
    add_dependencies(lfwall_tests lfwall-inspect lfwalld)
    add_test(NAME lfwall_tests COMMAND lfwall_tests)
endif()

# Tests fonctionnels (pytest + scapy, netns/veth, XDP réel) : exigent root.
# Sans root, ctest les rapporte « skipped ».
#   sudo ctest --test-dir build -L functional --output-on-failure
if(LFWALL_BUILD_TESTS)
    find_package(Python3 COMPONENTS Interpreter)
    if(Python3_FOUND)
        execute_process(COMMAND ${Python3_EXECUTABLE} -c "import pytest"
                        RESULT_VARIABLE LFWALL_NO_PYTEST OUTPUT_QUIET ERROR_QUIET)
        if(LFWALL_NO_PYTEST EQUAL 0)
            add_test(NAME lfwall_functional
                     COMMAND ${Python3_EXECUTABLE} -m pytest -q -rs -p no:cacheprovider
                             ${CMAKE_CURRENT_SOURCE_DIR}/tests/functional)
            set_tests_properties(lfwall_functional PROPERTIES
                LABELS functional
                TIMEOUT 600
                SKIP_REGULAR_EXPRESSION "\n[0-9]+ skipped in"
                ENVIRONMENT "LFWALL_BIN=$<TARGET_FILE:lfwall>;LFWALL_BPF_OBJECT=${CMAKE_CURRENT_BINARY_DIR}/lfwall.bpf.o")
        else()
            message(STATUS "pytest absent : tests fonctionnels désactivés (pip install -r tests/functional/requirements.txt)")
        endif()
    endif()
endif()
