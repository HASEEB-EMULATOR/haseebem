#pragma once

#ifdef HASEEB_HOST_BUILD

#include <cstdarg>
#include <cstdint>
#include <cstdio>

struct ANativeWindow {
    int32_t width = 0;
    int32_t height = 0;
    int32_t format = 0;
};

struct ANativeWindow_Buffer {
    int32_t width = 0;
    int32_t height = 0;
    int32_t stride = 0;
    int32_t format = 0;
    void* bits = nullptr;
    uint32_t reserved[6]{};
};

#ifndef WINDOW_FORMAT_RGBA_8888
#define WINDOW_FORMAT_RGBA_8888 1
#endif

inline void ANativeWindow_release(ANativeWindow* /*window*/) {}

inline int32_t ANativeWindow_setBuffersGeometry(ANativeWindow* window,
                                              int32_t width,
                                              int32_t height,
                                              int32_t format) {
    if (window) {
        window->width = width;
        window->height = height;
        window->format = format;
    }
    return 0;
}

inline int32_t ANativeWindow_lock(ANativeWindow* /*window*/,
                                  ANativeWindow_Buffer* out_buffer,
                                  void* /*in_out_dirty_bounds*/) {
    // Headless host null framebuffer sink
    if (out_buffer) {
        *out_buffer = ANativeWindow_Buffer{};
    }
    return -1;
}

inline int32_t ANativeWindow_unlockAndPost(ANativeWindow* /*window*/) {
    return 0;
}

#ifndef ANDROID_LOG_VERBOSE
#define ANDROID_LOG_UNKNOWN 0
#define ANDROID_LOG_DEFAULT 1
#define ANDROID_LOG_VERBOSE 2
#define ANDROID_LOG_DEBUG 3
#define ANDROID_LOG_INFO 4
#define ANDROID_LOG_WARN 5
#define ANDROID_LOG_ERROR 6
#define ANDROID_LOG_FATAL 7
#endif

inline int __android_log_print(int prio, const char* tag, const char* fmt, ...) {
    const char* level = "I";
    switch (prio) {
        case ANDROID_LOG_VERBOSE: level = "V"; break;
        case ANDROID_LOG_DEBUG: level = "D"; break;
        case ANDROID_LOG_WARN: level = "W"; break;
        case ANDROID_LOG_ERROR: level = "E"; break;
        case ANDROID_LOG_FATAL: level = "F"; break;
        default: break;
    }
    std::fprintf(stderr, "[%s/%s] ", level, tag ? tag : "HaseebVM");
    va_list args;
    va_start(args, fmt);
    const int n = std::vfprintf(stderr, fmt, args);
    va_end(args);
    std::fputc('\n', stderr);
    return n;
}

#ifndef __BIONIC__
inline int android_get_device_api_level() {
    return 30;
}
#else
inline int haseeb_host_get_device_api_level() {
    return 30;
}
#ifdef android_get_device_api_level
#undef android_get_device_api_level
#endif
#define android_get_device_api_level haseeb_host_get_device_api_level
#endif

#endif // HASEEB_HOST_BUILD
