cmake_minimum_required(VERSION 3.21)
project(marten_ablation LANGUAGES C CXX)

find_package(Threads REQUIRED)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")

# Only this standalone build includes the additional schemes and runners.
get_filename_component(MARTEN_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/.." ABSOLUTE)
set(ZKFEDB_BUILD_APPS ON)
set(ZKFEDB_BUILD_TESTS OFF)
add_subdirectory("${MARTEN_ROOT}" marten EXCLUDE_FROM_ALL)

# Keep B in the same library as A and C, with the same CPU flags and IPO.
# ablation_size.cpp includes the original counters to extend their private
# overload set without copying them or changing the main project.
set_source_files_properties("${MARTEN_ROOT}/source/communication_size.cpp"
    TARGET_DIRECTORY zkfedb PROPERTIES HEADER_FILE_ONLY TRUE)
target_sources(zkfedb PRIVATE
    source/ablation_size.cpp
    source/schemes/marten_m_legacy.cpp
    source/schemes/marten_g_legacy.cpp)
target_include_directories(zkfedb PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
    "${MARTEN_ROOT}/source/schemes")

# The parent project's CPU options are directory-scoped.
get_directory_property(marten_options DIRECTORY "${MARTEN_ROOT}" COMPILE_OPTIONS)
function(add_ablation_program name path)
    add_executable(${name} "${path}")
    target_include_directories(${name} PRIVATE
        "${MARTEN_ROOT}/apps"
        "${CMAKE_CURRENT_SOURCE_DIR}/include")
    target_compile_options(${name} PRIVATE ${marten_options})
    target_link_libraries(${name} PRIVATE zkfedb::zkfedb Threads::Threads)
endfunction()

add_custom_target(ablation_baseline ALL)
add_dependencies(ablation_baseline zd_main avx512_pow_selftest)
foreach(name IN ITEMS ablation_b_m_main ablation_b_g_main
                      ablation_c_m_main ablation_c_g_main ablation_prewarm)
    add_ablation_program(${name} "apps/${name}.cpp")
endforeach()

enable_testing()
add_ablation_program(ablation_correctness tests/ablation_correctness.cpp)
add_test(NAME ablation_correctness
    COMMAND ablation_correctness "${MARTEN_TEST_DATA_DIR}")
