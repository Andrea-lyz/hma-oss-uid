#pragma once
#include "ext/zygisk.hpp"

class HmaMediaFuseHook {
    bool active_ = false;
public:
    static bool isMediaProviderPackage(const char* package_name) noexcept;
    void prepare(zygisk::Api* api, const char* package_name) noexcept;
    void postSpecialize() noexcept;
    bool isActive() const noexcept { return active_; }
};
