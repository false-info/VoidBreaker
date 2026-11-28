cmake_minimum_required(VERSION 3.20)
project(VoidBreaker VERSION 2.0.0 LANGUAGES CXX)

if(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|amd64")
  message(FATAL_ERROR "VoidBreaker currently supports x86-64 only.")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(VB_BUILD_TESTS "Build tests" ON)
option(VB_BUILD_BENCHMARKS "Build scanner benchmark" ON)

add_library(vb_core
  src/core/file.cpp
  src/core/config.cpp
  src/scan/scalar.cpp
  src/scan/avx2.cpp
  src/scan/dispatch.cpp
  src/scan/benchmark.cpp
  src/source/tokenizer.cpp
  src/source/language.cpp
  src/source/analyzer.cpp
  src/binary/elf/parser.cpp
  src/binary/pe/parser.cpp
  src/analysis/rules.cpp
  src/analysis/engine.cpp
  src/report/terminal.cpp
  src/report/json.cpp
  src/cli/arguments.cpp
)
target_include_directories(vb_core PUBLIC include)
target_compile_options(vb_core PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
target_compile_definitions(vb_core PUBLIC VB_VERSION="${PROJECT_VERSION}")

# AVX2 is isolated. The rest of the binary remains baseline x86-64.
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  set_source_files_properties(src/scan/avx2.cpp PROPERTIES COMPILE_OPTIONS "-mavx2")
else()
  message(FATAL_ERROR "Use GCC or Clang for the AVX2 backend.")
endif()

add_executable(voidbreaker src/main.cpp)
target_link_libraries(voidbreaker PRIVATE vb_core)

if(VB_BUILD_TESTS)
  enable_testing()
  add_executable(vb_tests tests/test_main.cpp)
  target_link_libraries(vb_tests PRIVATE vb_core)
  add_test(NAME vb_tests COMMAND vb_tests)
endif()

if(VB_BUILD_BENCHMARKS)
  add_executable(vb_benchmark benchmarks/scanner_benchmark.cpp)
  target_link_libraries(vb_benchmark PRIVATE vb_core)
endif()

install(TARGETS voidbreaker RUNTIME DESTINATION bin)
