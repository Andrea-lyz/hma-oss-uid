#pragma once
#include "ext/zygisk.hpp"
#include <sys/stat.h>
#include <sys/types.h>
#include <vector>
#include <cstdint>
#include <linux/filter.h>

class HmaUidFilter {
public:
    enum class EngineMode { auto_mode, static_mode, notify_mode };
private:
    using Prctl = int (*)(int, unsigned long, unsigned long, unsigned long, unsigned long);
    inline static HmaUidFilter* current_ = nullptr;
    zygisk::Api* api_ = nullptr;
    Prctl original_ = nullptr;
    struct stat runtime_{};
    std::vector<uint32_t> hidden_;
    EngineMode mode_ = EngineMode::auto_mode;
    EngineMode effectiveMode_ = EngineMode::static_mode;
    int uid_ = -1;
    bool hooked_ = false;
    bool installed_ = false;
    bool specializationDone_ = false;
    int companion_ = -1;
    bool prepareCompanion() noexcept;
    bool isTosyaLoaded() noexcept;
    static int intercept(int, unsigned long, unsigned long, unsigned long, unsigned long);
public:
    void prepare(zygisk::Api*, int uid, const char* nice_name = nullptr) noexcept;
    bool finish() noexcept;
};
