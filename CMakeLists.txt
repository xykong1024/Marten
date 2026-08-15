cmake_minimum_required(VERSION 3.21)

project(zkfedb
    VERSION 0.1.0
    DESCRIPTION "ZK-FEDB protocols over an unknown-order RSA group"
    LANGUAGES C CXX
)

find_package(OpenSSL REQUIRED)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(ZKFEDB_BUILD_APPS "Build command-line applications" OFF)
option(ZKFEDB_BUILD_TESTS "Build tests" OFF)
option(ZKFEDB_BUILD_BENCHMARKS "Build benchmarks" OFF)
option(ZKFEDB_ENABLE_IPO "Enable IPO/LTO in optimized builds" ON)
option(ZKFEDB_ENABLE_AVX512_MB
       "Use Intel crypto_mb for batched 2048-bit modular exponentiation" OFF)
set(ZKFEDB_CPU_ARCH "" CACHE STRING
    "Optional GCC/Clang x86 CPU target, for example sapphirerapids")

# Keep one protocol implementation and select CPU instructions at build time.
# The named target is preferable to -march=native for reproducible server runs.
if(ZKFEDB_CPU_ARCH)
    if(NOT ZKFEDB_CPU_ARCH MATCHES "^[A-Za-z0-9_.+-]+$")
        message(FATAL_ERROR "Invalid ZKFEDB_CPU_ARCH: ${ZKFEDB_CPU_ARCH}")
    endif()
    include(CheckCXXCompilerFlag)
    set(_ZKFEDB_MARCH_FLAG "-march=${ZKFEDB_CPU_ARCH}")
    set(_ZKFEDB_MTUNE_FLAG "-mtune=${ZKFEDB_CPU_ARCH}")
    check_cxx_compiler_flag("${_ZKFEDB_MARCH_FLAG}"
                            ZKFEDB_COMPILER_SUPPORTS_MARCH)
    check_cxx_compiler_flag("${_ZKFEDB_MTUNE_FLAG}"
                            ZKFEDB_COMPILER_SUPPORTS_MTUNE)
    if(NOT ZKFEDB_COMPILER_SUPPORTS_MARCH OR
       NOT ZKFEDB_COMPILER_SUPPORTS_MTUNE)
        message(FATAL_ERROR
            "The compiler does not support ${_ZKFEDB_MARCH_FLAG} and "
            "${_ZKFEDB_MTUNE_FLAG}. Use a newer GCC/Clang compiler.")
    endif()
    add_compile_options(
        "$<$<COMPILE_LANGUAGE:CXX>:${_ZKFEDB_MARCH_FLAG}>"
        "$<$<COMPILE_LANGUAGE:CXX>:${_ZKFEDB_MTUNE_FLAG}>"
    )
    message(STATUS
        "ZK-FEDB CPU target: ${ZKFEDB_CPU_ARCH}")
    unset(_ZKFEDB_MARCH_FLAG)
    unset(_ZKFEDB_MTUNE_FLAG)
endif()

set(_ZKFEDB_DEFAULT_TEST_DATA_DIR
    "${CMAKE_CURRENT_SOURCE_DIR}/test-data")
set(MARTEN_TEST_DATA_DIR
    "${_ZKFEDB_DEFAULT_TEST_DATA_DIR}"
    CACHE PATH "Path to the complete Marten test-data directory"
)
unset(_ZKFEDB_DEFAULT_TEST_DATA_DIR)

if(ZKFEDB_ENABLE_AVX512_MB AND UNIX AND
   CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|amd64")
    set(MERGED_BLD ON CACHE BOOL "" FORCE)
    add_subdirectory(
        "${CMAKE_CURRENT_SOURCE_DIR}/third_party/intel-crypto-mb"
        "${CMAKE_BINARY_DIR}/intel-crypto-mb-build"
        EXCLUDE_FROM_ALL)
    set(ZKFEDB_HAVE_AVX512_MB TRUE)
endif()

file(GLOB_RECURSE ZKFEDB_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/source/*.cpp"
)

add_library(zkfedb STATIC ${ZKFEDB_SOURCES})
add_library(zkfedb::zkfedb ALIAS zkfedb)

target_include_directories(zkfedb
    PUBLIC
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
)

target_link_libraries(zkfedb PUBLIC OpenSSL::Crypto)
if(ZKFEDB_HAVE_AVX512_MB)
    target_include_directories(zkfedb PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/third_party/intel-crypto-mb/include")
    target_link_libraries(zkfedb PRIVATE crypto_mb_s)
    target_compile_definitions(zkfedb PRIVATE ZKFEDB_HAVE_AVX512_MB=1)
endif()
target_compile_features(zkfedb PUBLIC cxx_std_20)

if(ZKFEDB_ENABLE_IPO)
    include(CheckIPOSupported)
    check_ipo_supported(
        RESULT ZKFEDB_IPO_SUPPORTED
        OUTPUT ZKFEDB_IPO_ERROR
        LANGUAGES CXX)
    if(ZKFEDB_IPO_SUPPORTED)
        set_property(TARGET zkfedb PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELEASE ON)
        set_property(TARGET zkfedb PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELWITHDEBINFO ON)
        set_property(TARGET zkfedb PROPERTY INTERPROCEDURAL_OPTIMIZATION_MINSIZEREL ON)
    else()
        message(WARNING "IPO/LTO is unavailable: ${ZKFEDB_IPO_ERROR}")
    endif()
endif()

if(MSVC)
    target_compile_options(zkfedb PRIVATE /W4)
else()
    target_compile_options(zkfedb PRIVATE
        -Wall -Wextra -Wpedantic -Wconversion -Wshadow
    )
endif()

if(ZKFEDB_BUILD_APPS)
    add_executable(zd_main apps/zd_main.cpp)
    target_link_libraries(zd_main PRIVATE zkfedb::zkfedb)

    add_executable(marten_m_main apps/marten_m_main.cpp)
    target_link_libraries(marten_m_main PRIVATE zkfedb::zkfedb)

    add_executable(marten_g_main apps/marten_g_main.cpp)
    target_link_libraries(marten_g_main PRIVATE zkfedb::zkfedb)

    add_executable(hprime_prewarm apps/hprime_prewarm_main.cpp)
    target_link_libraries(hprime_prewarm PRIVATE zkfedb::zkfedb)

    add_executable(avx512_pow_selftest apps/avx512_pow_selftest_main.cpp)
    target_link_libraries(avx512_pow_selftest PRIVATE zkfedb::zkfedb)
endif()

if(ZKFEDB_BUILD_TESTS)
    enable_testing()
    find_package(GTest REQUIRED)

    file(GLOB TEST_SOURCES CONFIGURE_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/*.cpp"
    )

    foreach(test_source ${TEST_SOURCES})
        get_filename_component(test_name ${test_source} NAME_WE)
        add_executable(${test_name} ${test_source})
        target_link_libraries(${test_name} PRIVATE zkfedb::zkfedb GTest::gtest_main)
        target_compile_definitions(${test_name} PRIVATE
            ZKFEDB_TEST_DATA_DIR="${MARTEN_TEST_DATA_DIR}"
        )
        add_test(NAME ${test_name} COMMAND ${test_name})
        if(WIN32)
            # MSYS2 packages provide GTest as DLLs. CTest does not always
            # preserve the interactive shell's PATH, so add their directory
            # explicitly for each test process.
            set_tests_properties(${test_name} PROPERTIES
                ENVIRONMENT_MODIFICATION
                    "PATH=path_list_prepend:$<TARGET_FILE_DIR:GTest::gtest>"
            )
        endif()
    endforeach()
endif()
