# Host native checks

Requirements: Linux, Clang with libFuzzer/ASan/UBSan, CMake 3.22+, and a JDK
with JNI headers (the server uses JDK 17).

```sh
cmake -S core-native/fuzz -B build/fuzz -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build/fuzz --parallel
ctest --test-dir build/fuzz --output-on-failure
build/fuzz/bpb_fuzzer -runs=50000 -max_len=4096 -dict=core-native/fuzz/bpb.dict
build/fuzz/fat_fuzzer -runs=50000 -max_len=4096
build/fuzz/directory_fuzzer -runs=50000 -max_len=4096 -dict=core-native/fuzz/directory.dict
```

`validation_regression_test` checks isolated untrusted filesystem structures.
`engine_regression_test` compiles the actual production reader and exercises
crypto known-answer tests, encrypted FAT32/exFAT nested reads, Unicode names,
fragmentation, read failures and exFAT zero-filling after `ValidDataLength`.
It supplies the committed fixtures' public test keys directly, so it does not
test JNI calls, header opening, Android sessions, or official VeraCrypt interop.
The local Android log declaration is test-only; production builds use the NDK.

The zero-fill rule and directory initialized-length constraint come from
[exFAT section 7.6.5](https://learn.microsoft.com/en-us/windows/win32/fileio/exfat-specification#765-validdatalength-field).
The directory fuzzer exercises both raw inputs and checksum-repaired mutations
to reach validation beyond the checksum gate.

Both host regressions run on pushes and pull requests. Longer fuzz runs and
Android sanitizer compilation run nightly. If a local sandbox prevents LSan
from inspecting processes, run checks outside that sandbox or record a local
`ASAN_OPTIONS=detect_leaks=0` limitation explicitly; keep leak detection on where supported.
