cmake_minimum_required(VERSION 3.22)
project(veracrypt_filesystem_fuzzers LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# A sanitizer finding must fail CTest/libFuzzer, not merely print a warning.
add_compile_options(-fno-sanitize-recover=all)

add_library(filesystem_validation STATIC
    ../src/main/cpp/filesystem_validation.cpp
)
target_include_directories(filesystem_validation PUBLIC ../src/main/cpp)
target_compile_options(filesystem_validation PRIVATE
    -Wall -Wextra -Werror -fno-omit-frame-pointer
    -fsanitize=address,undefined,fuzzer-no-link
)

function(add_validation_fuzzer target source)
    add_executable(${target} ${source})
    target_link_libraries(${target} PRIVATE filesystem_validation)
    target_compile_options(${target} PRIVATE
        -Wall -Wextra -Werror -fno-omit-frame-pointer
        -fsanitize=address,undefined,fuzzer
    )
    target_link_options(${target} PRIVATE
        -fsanitize=address,undefined,fuzzer
    )
endfunction()

add_validation_fuzzer(bpb_fuzzer bpb_fuzzer.cpp)
add_validation_fuzzer(fat_fuzzer fat_fuzzer.cpp)
add_validation_fuzzer(directory_fuzzer directory_fuzzer.cpp)

add_executable(validation_regression_test validation_regression_test.cpp)
target_link_libraries(validation_regression_test PRIVATE filesystem_validation)
target_compile_options(validation_regression_test PRIVATE
    -Wall -Wextra -Werror -fno-omit-frame-pointer
    -fsanitize=address,undefined
)
target_link_options(validation_regression_test PRIVATE -fsanitize=address,undefined)
enable_testing()
add_test(NAME validation_regression_test COMMAND validation_regression_test)

# Exercise the production encrypted filesystem reader on a Linux host. This
# supplements, but does not replace, Android/JNI and device lifecycle tests.
find_package(JNI REQUIRED)
add_executable(engine_regression_test engine_regression_test.cpp
    ../src/main/cpp/secure_memory.cpp)
target_include_directories(engine_regression_test PRIVATE host-include ${JNI_INCLUDE_DIRS})
target_link_libraries(engine_regression_test PRIVATE filesystem_validation)
target_compile_definitions(engine_regression_test PRIVATE NDEBUG)
target_compile_options(engine_regression_test PRIVATE
    -Wall -Wextra -Werror -fno-omit-frame-pointer -fsanitize=address,undefined)
target_link_options(engine_regression_test PRIVATE -fsanitize=address,undefined)
add_test(NAME engine_regression_test COMMAND engine_regression_test
    ${CMAKE_CURRENT_SOURCE_DIR}/../src/androidTest/assets)
