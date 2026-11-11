cmake_minimum_required(VERSION 4.0)
project(lfwall VERSION 0.1.0 LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# --- Type de build par défaut : Release (audit M5, PART 6 item 1) ------------
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING
        "Type de build, Release par défaut" FORCE)
endif()

option(LFWALL_HARDENED
       "Imposer FORTIFY_SOURCE=3 et _GLIBCXX_ASSERTIONS quel que soit le type de build"
       OFF)

option(LFWALL_BUILD_TESTS "Construire les tests" ON)
option(LFWALL_BUILD_BPF "Compiler le programme XDP (clang -target bpf)" ON)

# --- Dépendances vendored -----------------------------------------------------

add_library(pegtl INTERFACE)
target_include_directories(pegtl SYSTEM INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/vendor/pegtl/include)

add_library(argparse INTERFACE)
target_include_directories(argparse SYSTEM INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/vendor/argparse/include)

# --- Options de durcissement (audit M5, PART 6 item 1 + PART 7 checksec) ------
# Cible INTERFACE liée à nos cibles uniquement : les dépendances vendored
# restent « SYSTEM INTERFACE », exemptées.
add_library(lfwall_hardening_options INTERFACE)

# Détection compiler-pondérée des protections spécifiques à l'architecture.
include(CheckCXXCompilerFlag)
check_cxx_compiler_flag("-fcf-protection=full" LFWALL_CXX_HAVE_CET)
check_cxx_compiler_flag("-mbranch-protection=standard" LFWALL_CXX_HAVE_BTI)
# Marque IBT à l'édition de liens : sans elle, ld retire la note GNU
# « IBT » du moment qu'un objet lié n'est pas compilé CET (code vendored).
include(CheckLinkerFlag)
check_linker_flag(CXX "-Wl,-z,ibt" LFWALL_HAVE_Z_IBT)

target_compile_options(lfwall_hardening_options INTERFACE
    -fstack-protector-strong
    -fstack-clash-protection
    # CET/IBT (x86_64), respectivement PAC/BTI (aarch64), selon support.
    "$<$<BOOL:${LFWALL_CXX_HAVE_CET}>:-fcf-protection=full>"
    "$<$<BOOL:${LFWALL_CXX_HAVE_BTI}>:-mbranch-protection=standard>"
    # FORTIFY n'a de sens qu'avec l'optimisation ; _GLIBCXX_ASSERTIONS
    # pour Debug/RelWithDebInfo, ou forcé par LFWALL_HARDENED.
    "$<$<OR:$<CONFIG:Release,RelWithDebInfo,MinSizeRel>,$<BOOL:${LFWALL_HARDENED}>>:-D_FORTIFY_SOURCE=3>"
    "$<$<OR:$<CONFIG:Debug,RelWithDebInfo>,$<BOOL:${LFWALL_HARDENED}>>:-D_GLIBCXX_ASSERTIONS>")

# PIE explicite + Full RELRO (-z now -z relro) + marque IBT à l'édition.
set_property(TARGET lfwall_hardening_options PROPERTY
             INTERFACE_POSITION_INDEPENDENT_CODE ON)
target_link_options(lfwall_hardening_options INTERFACE
    "LINKER:-z,now"
    "LINKER:-z,relro")
if(LFWALL_CXX_HAVE_CET AND LFWALL_HAVE_Z_IBT)
    target_link_options(lfwall_hardening_options INTERFACE "LINKER:-z,ibt")
endif()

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
    PRIVATE lfwall_hardening_options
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
target_link_libraries(lfwall PRIVATE lfwall_core argparse lfwall_hardening_options)
target_compile_definitions(lfwall PRIVATE LFWALL_VERSION="${PROJECT_VERSION}")
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(lfwall PRIVATE -Wall -Wextra -Wpedantic -Wno-missing-field-initializers)
endif()
install(TARGETS lfwall DESTINATION bin)

# --- Démon privilégié (D20) ---------------------------------------------------

add_executable(lfwalld src/daemon/lfwalld.cpp src/daemon/logging_spdlog.cpp)
target_link_libraries(lfwalld PRIVATE lfwall_core argparse lfwall_hardening_options)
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
target_link_libraries(lfwall-inspect PRIVATE lfwall_core lfwall_hardening_options)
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
        # --- Porte checksec (audit M5, PART 6 item 1 / PART 7) -------------
        # Vérifie PIE / Full RELRO / NX / canary / FORTIFY / CET sur les
        # binaires construits ; skip propre (SKIP_RETURN_CODE 77) si un
        # binaire est absent (ex. build sans daemon).
        add_test(NAME test_checksec
                 COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/checksec.py
                         $<TARGET_FILE:lfwall>
                         $<TARGET_FILE:lfwalld>
                         $<TARGET_FILE:lfwall-inspect>)
        set_tests_properties(test_checksec PROPERTIES SKIP_RETURN_CODE 77)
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
