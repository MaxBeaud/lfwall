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

# --- Portes de durcissement (audit PART 7) -----------------------------------
# ASan + UBSan : -fno-sanitize-recover=all transforme tout rapport en échec
# (aucune erreur d'UB ne peut être « récupérée » silencieusement).
option(LFWALL_SANITIZE "Construire avec ASan + UBSan (-fno-sanitize-recover=all)" OFF)
# Bibliothèque standard durcie : _GLIBCXX_ASSERTIONS (libstdc++) ou
# _LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_EXTENSIVE (libc++), selon la
# bibliothèque réellement utilisée (détection ci-dessous).
option(LFWALL_HARDENED_STDLIB "Durcir la bibliothèque standard (assertions/contrôles de bornes)" OFF)
# -Wunsafe-buffer-usage (clang) : avertissement dédié, non fatal par défaut ;
# la porte CI le passe en erreur (LFWALL_UNSAFE_BUFFER_USAGE_ERROR).
option(LFWALL_WARN_UNSAFE_BUFFER_USAGE "Activer -Wunsafe-buffer-usage sur nos cibles (clang)" OFF)
option(LFWALL_UNSAFE_BUFFER_USAGE_ERROR "Traiter -Wunsafe-buffer-usage comme une erreur" OFF)

option(LFWALL_BUILD_TESTS "Construire les tests" ON)
option(LFWALL_BUILD_BPF "Compiler le programme XDP (clang -target bpf)" ON)

# LTO et sanitizers ne se combinent pas utilement (et l'instrumentation est
# perdue par certaines passes) : on désactive l'IPO avant toute création de
# cible quand LFWALL_SANITIZE est demandé.
if(LFWALL_SANITIZE AND CMAKE_INTERPROCEDURAL_OPTIMIZATION)
    message(STATUS "LFWALL_SANITIZE : IPO/LTO désactivé (incompatible avec les sanitizers)")
    set(CMAKE_INTERPROCEDURAL_OPTIMIZATION OFF)
endif()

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

# --- Sanitizers (audit PART 7 : ASan/UBSan + -fno-sanitize-recover) ----------
# Cible INTERFACE séparée du durcissement : le worker d'inspection
# (lfwall-inspect) est le SEUL binaire qui ne peut pas être instrumenté. Il
# tourne sous un filtre seccomp (S9) qui tue execve et refuse pipe() — les
# deux syscalls dont le runtime ASan a besoin pour son symboliseur. On
# instrumente donc tout le reste (CLI, démon, tests, cœur) et on laisse le
# worker non instrumenté : son bac à sable reste intact, et son code est
# couvert par les tests unitaires non instrumentés + la suite fonctionnelle.
add_library(lfwall_sanitize_options INTERFACE)
if(LFWALL_SANITIZE)
    target_compile_options(lfwall_sanitize_options INTERFACE
        -fsanitize=address,undefined
        -fno-sanitize-recover=all
        -fno-omit-frame-pointer
        -g)
    target_link_options(lfwall_sanitize_options INTERFACE
        -fsanitize=address,undefined)
endif()

# --- Bibliothèque standard durcie (audit PART 7) -----------------------------
# Détection de la bibliothèque réellement liée : libc++ expose _LIBCPP_VERSION,
# libstdc++ non. Le mode « extensive » de libc++ couvre les mêmes contrôles de
# bornes que _GLIBCXX_ASSERTIONS, avec les mêmes conséquences (abandon).
if(LFWALL_HARDENED_STDLIB)
    include(CheckCXXSourceCompiles)
    check_cxx_source_compiles("
        #include <version>
        #if !defined(_LIBCPP_VERSION)
        #error bibliotheque standard non libc++
        #endif
        int main() { return 0; }" LFWALL_USES_LIBCXX)
    if(LFWALL_USES_LIBCXX)
        message(STATUS "LFWALL_HARDENED_STDLIB : libc++ → _LIBCPP_HARDENING_MODE_EXTENSIVE")
        target_compile_options(lfwall_hardening_options INTERFACE
            -D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_EXTENSIVE)
    else()
        message(STATUS "LFWALL_HARDENED_STDLIB : libstdc++ → _GLIBCXX_ASSERTIONS")
        target_compile_options(lfwall_hardening_options INTERFACE -D_GLIBCXX_ASSERTIONS)
    endif()
endif()

# --- Avertissements de nos cibles (audit PART 7 : -Wunsafe-buffer-usage) -----
# Cible INTERFACE dédiée : les dépendances vendored (SYSTEM) ne sont pas
# concernées, et l'avertissement n'est jamais désactivé globalement.
add_library(lfwall_warnings INTERFACE)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(lfwall_warnings INTERFACE
        -Wall -Wextra -Wpedantic -Wno-missing-field-initializers)
endif()
if(LFWALL_WARN_UNSAFE_BUFFER_USAGE)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        target_compile_options(lfwall_warnings INTERFACE -Wunsafe-buffer-usage)
        if(LFWALL_UNSAFE_BUFFER_USAGE_ERROR)
            target_compile_options(lfwall_warnings INTERFACE -Werror=unsafe-buffer-usage)
        endif()
    else()
        message(WARNING "LFWALL_WARN_UNSAFE_BUFFER_USAGE : -Wunsafe-buffer-usage n'existe que sous clang "
                        "(compilateur ${CMAKE_CXX_COMPILER_ID}) — option ignorée")
    endif()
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

set(LFWALL_CORE_SOURCES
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
    src/daemon/dns_resolver.cpp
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

# Câblage commun (includes, dépendances, avertissements) partagé par la
# variante instrumentée et la variante « plain » du worker.
function(lfwall_configure_core target)
    target_include_directories(${target} PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_link_libraries(${target}
        PUBLIC pegtl
        PRIVATE Luau.Compiler Luau.VM Luau.CodeGen Luau.Ast)
    if(LIBBPF_FOUND)
        target_link_libraries(${target} PRIVATE PkgConfig::LIBBPF)
        target_compile_definitions(${target} PRIVATE LFWALL_HAVE_LIBBPF=1)
    endif()
    if(SECCOMP_FOUND)
        target_link_libraries(${target} PRIVATE PkgConfig::SECCOMP)
        target_compile_definitions(${target} PRIVATE LFWALL_HAVE_SECCOMP=1)
    endif()
    if(CAP_FOUND)
        target_link_libraries(${target} PRIVATE PkgConfig::CAP)
        target_compile_definitions(${target} PRIVATE LFWALL_HAVE_CAP=1)
    endif()
    target_link_libraries(${target} PRIVATE lfwall_warnings)
endfunction()

add_library(lfwall_core STATIC ${LFWALL_CORE_SOURCES})
lfwall_configure_core(lfwall_core)
target_link_libraries(lfwall_core PRIVATE lfwall_hardening_options lfwall_sanitize_options)

# Variante non instrumentée pour le worker seccomp'd (voir la section
# Sanitizers) : mêmes sources, mêmes dépendances, sans ASan/UBSan.
add_library(lfwall_core_plain STATIC ${LFWALL_CORE_SOURCES})
lfwall_configure_core(lfwall_core_plain)
target_link_libraries(lfwall_core_plain PRIVATE lfwall_hardening_options)

# --- CLI ----------------------------------------------------------------------

add_executable(lfwall src/cli/main.cpp)
target_link_libraries(lfwall PRIVATE lfwall_core argparse lfwall_hardening_options lfwall_sanitize_options lfwall_warnings)
target_compile_definitions(lfwall PRIVATE LFWALL_VERSION="${PROJECT_VERSION}")
install(TARGETS lfwall DESTINATION bin)

# --- Démon privilégié (D20) ---------------------------------------------------

add_executable(lfwalld src/daemon/lfwalld.cpp src/daemon/logging_spdlog.cpp)
target_link_libraries(lfwalld PRIVATE lfwall_core argparse lfwall_hardening_options lfwall_sanitize_options lfwall_warnings)
if(spdlog_FOUND)
    target_link_libraries(lfwalld PRIVATE spdlog::spdlog)
    target_compile_definitions(lfwalld PRIVATE LFWALL_HAVE_SPDLOG=1)
endif()
install(TARGETS lfwalld DESTINATION sbin)

# --- Worker d'inspection Luau (8.1) -------------------------------------------

add_executable(lfwall-inspect src/daemon/inspect_worker.cpp)
# Non instrumenté (voir la section Sanitizers) : le worker seccomp'd ne peut
# pas héberger le runtime ASan (pipe/execve tués par le filtre S9).
target_link_libraries(lfwall-inspect PRIVATE lfwall_core_plain lfwall_hardening_options lfwall_warnings)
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
                    src/xdp/bpf_maps.h src/xdp/bpf_parse.h src/xdp/bpf_ct.h
                    src/xdp/bpf_nat.h src/xdp/bpf_route.h src/xdp/bpf_reject.h
            COMMENT "Compilation du programme XDP")
        add_custom_target(lfwall_bpf ALL DEPENDS ${BPF_OBJ})
        install(FILES ${BPF_OBJ} DESTINATION lib/lfwall)
    endif()
endif()

# --- Tests --------------------------------------------------------------------

if(LFWALL_BUILD_TESTS)
    enable_testing()
    add_executable(lfwall_tests tests/main.cpp)
    target_link_libraries(lfwall_tests PRIVATE lfwall_core lfwall_hardening_options lfwall_sanitize_options lfwall_warnings)
    target_compile_definitions(lfwall_tests PRIVATE
        LFWALL_TEST_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests"
        LFWALL_INSPECT_BIN="$<TARGET_FILE:lfwall-inspect>"
        LFWALLD_BIN="$<TARGET_FILE:lfwalld>")
    # Vérification à la compilation que le durcissement de la bibliothèque
    # standard est bien effectif (tests/main.cpp : #error sinon).
    if(LFWALL_HARDENED_STDLIB)
        target_compile_definitions(lfwall_tests PRIVATE LFWALL_HARDENED_STDLIB=1)
    endif()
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
        # Non pertinente sous sanitizers : FORTIFY exige l'optimisation, et un
        # build instrumenté n'est pas un build de durcissement (la porte est
        # portée par les presets release/hardened).
        if(NOT LFWALL_SANITIZE)
            add_test(NAME test_checksec
                     COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/checksec.py
                             $<TARGET_FILE:lfwall>
                             $<TARGET_FILE:lfwalld>
                             $<TARGET_FILE:lfwall-inspect>)
            set_tests_properties(test_checksec PROPERTIES SKIP_RETURN_CODE 77)
        endif()

        # --- Porte budget d'instructions BPF (audit PART 7) ----------------
        # Compte les instructions de chaque programme BPF (llvm-objdump -d) et
        # échoue au-delà de 90 % du budget vérificateur (1 M) ou en cas de
        # régression par rapport à la base enregistrée dans le script.
        if(LFWALL_BUILD_BPF AND CLANG_BPF)
            add_test(NAME test_bpf_insn_budget
                     COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/bpf_insn_budget.py
                             ${BPF_OBJ})
            set_tests_properties(test_bpf_insn_budget PROPERTIES
                SKIP_RETURN_CODE 77
                LABELS "bpf")
        endif()

        # --- Porte sanitizers (audit PART 7) -------------------------------
        # Exécute la suite unitaire d'un build ASan/UBSan (build-sanitize*).
        # Skip propre (77) si aucun build instrumenté n'est présent ; échec si
        # le binaire trouvé n'est pas instrumenté (porte non contournable).
        # Le binaire du build courant n'est candidat que s'il est instrumenté.
        set(LFWALL_SANITIZER_CANDIDATES
            ${CMAKE_CURRENT_SOURCE_DIR}/build/sanitize/lfwall_tests
            ${CMAKE_CURRENT_SOURCE_DIR}/build/sanitize-hardened/lfwall_tests
            ${CMAKE_CURRENT_SOURCE_DIR}/build-sanitize/lfwall_tests
            ${CMAKE_CURRENT_SOURCE_DIR}/build-sanitize-hardened/lfwall_tests)
        if(LFWALL_SANITIZE)
            list(INSERT LFWALL_SANITIZER_CANDIDATES 0 $<TARGET_FILE:lfwall_tests>)
        endif()
        add_test(NAME test_sanitizer_unit
                 COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/sanitizer_gate.py
                         ${LFWALL_SANITIZER_CANDIDATES})
        set_tests_properties(test_sanitizer_unit PROPERTIES
            SKIP_RETURN_CODE 77
            LABELS "sanitizer"
            TIMEOUT 900)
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
