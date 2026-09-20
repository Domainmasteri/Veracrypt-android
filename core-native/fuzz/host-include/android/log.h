#pragma once

// Host regression builds disable Android logging with NDEBUG. Only declarations
// are needed to compile the production translation unit; no logger is emulated.
enum { ANDROID_LOG_INFO = 4, ANDROID_LOG_ERROR = 6 };
extern "C" int __android_log_print(int priority, const char* tag, const char* format, ...);
