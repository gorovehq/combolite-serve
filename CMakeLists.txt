cmake_minimum_required(VERSION 3.16)
project(combolite_serve C)

set(CMAKE_C_STANDARD 11)          # <threads.h> / <stdatomic.h> are C11
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

add_compile_options(-Wall -Wextra -Wpedantic -Werror)

# ASan (-DCDBS_SANITIZE=address) or TSan (-DCDBS_SANITIZE=thread). TSan is the
# data-race gate for the threaded serving code (ADR-0010 gate 6).
set(CDBS_SANITIZE "" CACHE STRING "address | undefined | thread | <empty>")
if(CDBS_SANITIZE)
  add_compile_options(-fsanitize=${CDBS_SANITIZE} -fno-omit-frame-pointer -g -O1)
  add_link_options(-fsanitize=${CDBS_SANITIZE})
endif()

find_package(Threads REQUIRED)

add_library(cdbs_serve STATIC src/cdbs_pool.c)
target_include_directories(cdbs_serve PUBLIC include)
target_link_libraries(cdbs_serve PUBLIC Threads::Threads)

enable_testing()
add_executable(test_pool tests/test_pool.c)
target_link_libraries(test_pool PRIVATE cdbs_serve)
add_test(NAME test_pool COMMAND test_pool)
