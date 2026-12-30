#include "uid_filter.hpp"
#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <dirent.h>
#include <linux/audit.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/system_properties.h>
#include <unistd.h>
#include "tosya_detect.hpp"
#include "uid_policy_budget.hpp"
#include "uid_rule.hpp"
#include "uid_notification.hpp"
#include <android/log.h>

namespace {

bool parse_mode_line(const char* text, HmaUidFilter::EngineMode& out) noexcept {
    if (!strcmp(text, "auto")) { out = HmaUidFilter::EngineMode::auto_mode; return true; }
    if (!strcmp(text, "static")) { out = HmaUidFilter::EngineMode::static_mode; return true; }
    if (!strcmp(text, "notify")) { out = HmaUidFilter::EngineMode::notify_mode; return true; }
    return false;
}

bool parse_rule_file(FILE* file, uint32_t caller_uid, uint32_t expected_owner_uid,
                     bool enforce_owner_match, std::vector<uint32_t>& result,
                     HmaUidFilter::EngineMode& mode) {
    char magic[32]{};
    if (!fgets(magic, sizeof(magic), file)) return false;
    const bool is_v4 = !strcmp(magic, "HMA_UID_4\n");
    const bool is_v3 = !strcmp(magic, "HMA_UID_3\n");
    if (!is_v4 && !is_v3) return false;

    unsigned owner = 0;
    if (fscanf(file, "%u", &owner) != 1) return false;
    if (enforce_owner_match && owner != expected_owner_uid) return false;
    if (owner / 100000u != caller_uid / 100000u ||
        owner % 100000u < 10000u || owner % 100000u > 19999u) {
        return false;
    }

    if (is_v4) {
        char mode_buf[24]{};
        if (fscanf(file, "%23s", mode_buf) != 1 || !parse_mode_line(mode_buf, mode)) return false;
    } else {
        // Legacy HMA_UID_3 format stays on notification mode for test/upgrade compatibility.
        mode = HmaUidFilter::EngineMode::notify_mode;
    }

    unsigned value = 0;
    bool valid = true;
    while (fscanf(file, "%u", &value) == 1) {
        if (value == caller_uid || value == owner ||
            value / 100000u != caller_uid / 100000u ||
            value % 100000u < 10000u || value % 100000u > 19999u) {
            valid = false;
            break;
        }
        result.push_back(value);
    }
    if (ferror(file) || !feof(file)) valid = false;
    return valid && !result.empty();
}

bool extract_pkg_from_nice_name(const char* nice_name, char* out, size_t out_size) noexcept {
    if (!nice_name || !nice_name[0] || out_size < 4) return false;
    size_t len = 0;
    while (nice_name[len] && nice_name[len] != ':' && len + 1 < out_size) {
        const char c = nice_name[len];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_')) {
            return false;
        }
        out[len] = c;
        ++len;
    }
    out[len] = '\0';
    // Strip trailing "_zygote" suffix if present.
    if (len > 7 && strcmp(out + len - 7, "_zygote") == 0) {
        out[len - 7] = '\0';
        len -= 7;
    }
    return len > 0 && strchr(out, '.') != nullptr;
}

bool read_rules(int uid, const char* nice_name, std::vector<uint32_t>& result,
                HmaUidFilter::EngineMode& mode) {
    char boot[PROP_VALUE_MAX]{};
    if (__system_property_get("sys.boot_completed", boot) <= 0 || strcmp(boot, "1")) return false;
    char boot_id[48]{};
    FILE* boot_file = fopen("/proc/sys/kernel/random/boot_id", "re");
    if (!boot_file) return false;
    const bool have_boot = fscanf(boot_file, "%47s", boot_id) == 1;
    fclose(boot_file);
    if (!have_boot) return false;

    const uint32_t app_id = uint32_t(uid) % 100000u;
    const bool is_isolated = app_id >= 90000u && app_id <= 99999u;
    const uint32_t user_id = uint32_t(uid) / 100000u;

    DIR* directory = opendir("/data/misc");
    if (!directory) return false;
    char path[512]{};
    while (auto* entry = readdir(directory)) {
        if (strncmp(entry->d_name, "hide_my_applist_", 16)) continue;
        snprintf(path, sizeof(path), "/data/misc/%s/uid_scope/active", entry->d_name);
        FILE* active = fopen(path, "re");
        if (!active) continue;
        char generation[96]{};
        char policy_boot[48]{};
        const bool read = fscanf(active, "%47s %95s", policy_boot, generation) == 2 && !strcmp(policy_boot, boot_id);
        fclose(active);
        if (!read || generation[0] != 'g') continue;
        generation[strcspn(generation, "\r\n")] = 0;
        if (strspn(generation, "g0123456789_") != strlen(generation)) continue;

        if (!is_isolated) {
            snprintf(path, sizeof(path), "/data/misc/%s/uid_scope/%s/%d", entry->d_name, generation, uid);
            FILE* file = fopen(path, "re");
            if (!file) continue;
            const bool valid = parse_rule_file(file, uint32_t(uid), uint32_t(uid), true, result, mode);
            fclose(file);
            if (valid) { closedir(directory); return true; }
            result.clear();
            continue;
        }

        // Isolated process (99000..99999):
        // 1) Prefer exact mapping written by ZygoteHook in uid_scope/isolated/<uid>.
        snprintf(path, sizeof(path), "/data/misc/%s/uid_scope/isolated/%d", entry->d_name, uid);
        FILE* iso = fopen(path, "re");
        if (iso) {
            char iso_boot[48]{};
            char iso_gen[96]{};
            unsigned owner_uid = 0;
            const bool iso_ok = fscanf(iso, "%47s %95s %u", iso_boot, iso_gen, &owner_uid) == 3 &&
                !strcmp(iso_boot, boot_id) && !strcmp(iso_gen, generation) &&
                owner_uid / 100000u == user_id &&
                owner_uid % 100000u >= 10000u && owner_uid % 100000u <= 19999u;
            fclose(iso);
            if (iso_ok) {
                snprintf(path, sizeof(path), "/data/misc/%s/uid_scope/%s/%u", entry->d_name, generation, owner_uid);
                FILE* file = fopen(path, "re");
                if (file) {
                    const bool valid = parse_rule_file(file, uint32_t(uid), owner_uid, true, result, mode);
                    fclose(file);
                    if (valid) { closedir(directory); return true; }
                    result.clear();
                }
            }
        }

        // 2) Fallback: derive owner package name from nice_name and look up by_pkg/<user>/<pkg>.
        char pkg[256]{};
        if (extract_pkg_from_nice_name(nice_name, pkg, sizeof(pkg))) {
            snprintf(path, sizeof(path), "/data/misc/%s/uid_scope/%s/by_pkg/%u/%s",
                     entry->d_name, generation, user_id, pkg);
            FILE* file = fopen(path, "re");
            if (file) {
                const bool valid = parse_rule_file(file, uint32_t(uid), 0u, false, result, mode);
                fclose(file);
                if (valid) { closedir(directory); return true; }
                result.clear();
            }
        }
    }
    closedir(directory);
    return false;
}

} // namespace

bool HmaUidFilter::isTosyaLoaded() noexcept {
    const auto direct = hma_uid::probe_tosya_netlink();
    if (direct == hma_uid::TosyaProbe::present) return true;
    if (direct == hma_uid::TosyaProbe::absent) return false;
    // SELinux denied direct AF_NETLINK in zygote; ask the root companion.
    if (!api_) return false;
    int sock = api_->connectCompanion();
    if (sock < 0) return false;
    const bool present = hma_uid::notification::query_tosya_via_companion(sock);
    close(sock);
    return present;
}

bool HmaUidFilter::prepareCompanion() noexcept {
    if (companion_ >= 0) return true;
    companion_ = api_->connectCompanion();
    if (companion_ < 0) return false;
    if (hma_uid::notification::prepare(companion_, uint32_t(uid_), hidden_)) return true;
    close(companion_); companion_ = -1;
    return false;
}

void HmaUidFilter::prepare(zygisk::Api* api, int uid, const char* nice_name) noexcept {
    if (uid < 0) return;
    const uint32_t app_id = uint32_t(uid) % 100000u;
    const bool is_normal = app_id >= 10000u && app_id <= 19999u;
    const bool is_isolated = app_id >= 90000u && app_id <= 99999u;
    if (!is_normal && !is_isolated) return;
    if (api->getFlags() & zygisk::PROCESS_GRANTED_ROOT) return;
    try {
        if (!read_rules(uid, nice_name, hidden_, mode_)) return;
        api_ = api; uid_ = uid;
        if (mode_ == EngineMode::auto_mode) {
            if (isTosyaLoaded()) {
                __android_log_print(ANDROID_LOG_INFO, "HMA-UID",
                    "uid=%d mode=auto yielded to Tosya kernel module", uid_);
                hidden_.clear();
                return;
            }
            effectiveMode_ = EngineMode::static_mode;
        } else {
            effectiveMode_ = mode_;
        }
        Dl_info info{};
        void* symbol = dlsym(RTLD_DEFAULT, "_Z22set_app_seccomp_filterv");
        if (!symbol || !dladdr(symbol, &info) || !info.dli_fname || stat(info.dli_fname, &runtime_)) return;
        current_ = this;
        api_->pltHookRegister(runtime_.st_dev, runtime_.st_ino, "prctl",
            reinterpret_cast<void*>(intercept), reinterpret_cast<void**>(&original_));
        api_->pltHookCommit();
        hooked_ = original_ != nullptr;
        if (!hooked_) current_ = nullptr;
    } catch (...) { /* Allocation/read failures leave Android's own policy in control. */ }
}

int HmaUidFilter::intercept(int option, unsigned long second, unsigned long third,
    unsigned long fourth, unsigned long fifth) {
    HmaUidFilter* self = current_;
    if (!self || !self->original_) { errno = EINVAL; return -1; }
    const int saved_errno = errno;
    if (option == PR_SET_SECCOMP && second == SECCOMP_MODE_FILTER && third && !self->installed_ && !self->specializationDone_) {
        try {
            const auto& original = *reinterpret_cast<const sock_fprog*>(third);
            std::vector<sock_filter> merged;
            auto install_notify = [&](const char* reason_tag) -> bool {
                merged.clear();
                if (original.len <= BPF_MAXINSNS &&
                    uid_filter::detail::merge_with_budget(original, hma_uid::notification::rule(self->hidden_), merged) &&
                    self->prepareCompanion()) {
                    const int listener = hma_uid::notification::install(merged);
                    if (listener >= 0) {
                        auto delivered = hma_uid::notification::send_listener(self->companion_, listener);
                        if (delivered == hma_uid::notification::Delivery::failed) {
                            close(self->companion_); self->companion_ = -1;
                            if (self->prepareCompanion())
                                delivered = hma_uid::notification::send_listener(self->companion_, listener);
                        }
                        close(listener);
                        if (self->companion_ >= 0) { close(self->companion_); self->companion_ = -1; }
                        self->installed_ = true;
                        __android_log_print(delivered == hma_uid::notification::Delivery::acknowledged ? ANDROID_LOG_INFO : ANDROID_LOG_WARN,
                            "HMA-UID", "uid=%d mode=%s merged=%zu hidden=%zu handoff=%d",
                            self->uid_, reason_tag, merged.size(), self->hidden_.size(), int(delivered));
                        return true;
                    }
                    __android_log_print(ANDROID_LOG_WARN, "HMA-UID", "uid=%d unchanged: notification install errno=%d", self->uid_, errno);
                }
                return false;
            };

            if (self->effectiveMode_ == EngineMode::static_mode) {
                if (original.len <= BPF_MAXINSNS &&
                    uid_filter::detail::merge_with_budget(original, hma_uid::make_rule(self->hidden_), merged)) {
                    sock_fprog program{static_cast<unsigned short>(merged.size()), merged.data()};
                    errno = saved_errno;
                    const int rc = self->original_(option, second, reinterpret_cast<unsigned long>(&program), fourth, fifth);
                    if (rc == 0) {
                        self->installed_ = true;
                        __android_log_print(ANDROID_LOG_INFO, "HMA-UID",
                            "uid=%d mode=static merged=%zu hidden=%zu", self->uid_, merged.size(), self->hidden_.size());
                        return 0;
                    }
                    __android_log_print(ANDROID_LOG_WARN, "HMA-UID",
                        "uid=%d static install failed errno=%d; falling back", self->uid_, errno);
                } else {
                    __android_log_print(ANDROID_LOG_WARN, "HMA-UID",
                        "uid=%d mode=static budget exceeded (hidden=%zu)", self->uid_, self->hidden_.size());
                }
                // In auto mode, fall back to constant-size USER_NOTIF instead of failing open
                // when an unusually large hidden UID set overflows static cBPF budget.
                if (self->mode_ == EngineMode::auto_mode && install_notify("auto->notify")) {
                    errno = saved_errno;
                    return 0;
                }
            } else {
                if (install_notify("notify")) {
                    errno = saved_errno;
                    return 0;
                }
                __android_log_print(ANDROID_LOG_WARN, "HMA-UID", "uid=%d unchanged: policy/budget/install unsupported", self->uid_);
            }
        } catch (...) { }
    }
    errno = saved_errno;
    return self->original_(option, second, third, fourth, fifth);
}

bool HmaUidFilter::finish() noexcept {
    specializationDone_=true;
    if(companion_>=0){close(companion_);companion_=-1;}
    if (!hooked_) return true;
    void* displaced = nullptr;
    api_->pltHookRegister(runtime_.st_dev, runtime_.st_ino, "prctl",
        reinterpret_cast<void*>(original_), &displaced);
    const bool committed = api_->pltHookCommit();
    if (!committed || displaced != reinterpret_cast<void*>(intercept)) {
        // A chained callback may still point here. Keep this DSO mapped.
        if (displaced && displaced != reinterpret_cast<void*>(intercept)) {
            void* ignored = nullptr;
            api_->pltHookRegister(runtime_.st_dev, runtime_.st_ino, "prctl", displaced, &ignored);
            api_->pltHookCommit();
        }
        return false;
    }
    hooked_ = false; current_ = nullptr;
    return true;
}
