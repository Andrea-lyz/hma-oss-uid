#pragma once
#include "tosya_detect.hpp"
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <string>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <utility>
#include <vector>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

namespace hma_uid::media_shm {

constexpr uint32_t kShmMagic = 0x484D414Du; // "HMAM"
constexpr uint32_t kShmVersion = 1u;
constexpr uint32_t kShmFlagTosyaDirGuards = 1u << 0;
constexpr size_t kShmTotalBytes = 4u * 1024u * 1024u; // 4 MiB (2 MiB/slot)
constexpr size_t kHeaderBytes = 64u;
constexpr size_t kSlotBytes = (kShmTotalBytes - kHeaderBytes) / 2u;

struct alignas(64) Header {
    uint32_t magic;
    uint32_t version;
    std::atomic<uint32_t> seq;
    std::atomic<uint32_t> active_slot;
    std::atomic<uint32_t> flags;
    uint32_t reserved[11];
};
static_assert(sizeof(Header) == kHeaderBytes, "Media shm header size");

struct UidRange {
    uint32_t caller_uid;
    uint32_t name_offset;
    uint32_t name_len;
    uint32_t pkg_count;
};

struct SlotHeader {
    uint32_t entry_count;
    uint32_t names_bytes;
    uint32_t reserved[2];
};

struct CallerRules {
    uint32_t caller_uid = 0;
    std::vector<std::string> hidden_pkgs_lower;
};

inline std::string to_lower_ascii(const char* s, size_t len) {
    std::string out(len, '\0');
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        out[i] = (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : static_cast<char>(c);
    }
    return out;
}

inline void write_rules_to_shm(void* base, const std::vector<CallerRules>& rules) noexcept {
    if (!base) return;
    auto* hdr = static_cast<Header*>(base);
    if (hdr->magic != kShmMagic || hdr->version != kShmVersion) {
        memset(base, 0, kShmTotalBytes);
        hdr->magic = kShmMagic;
        hdr->version = kShmVersion;
        hdr->seq.store(0u, std::memory_order_relaxed);
        hdr->active_slot.store(0u, std::memory_order_relaxed);
        hdr->flags.store(0u, std::memory_order_relaxed);
    }

    const uint32_t next_slot = 1u - (hdr->active_slot.load(std::memory_order_relaxed) & 1u);
    auto* slot_base = static_cast<uint8_t*>(base) + kHeaderBytes + size_t(next_slot) * kSlotBytes;
    auto* shdr = reinterpret_cast<SlotHeader*>(slot_base);

    // Sort callers by UID for O(log N) lookup.
    std::vector<const CallerRules*> sorted;
    sorted.reserve(rules.size());
    for (const auto& r : rules) {
        if (!r.hidden_pkgs_lower.empty()) sorted.push_back(&r);
    }
    std::sort(sorted.begin(), sorted.end(), [](const CallerRules* a, const CallerRules* b) {
        return a->caller_uid < b->caller_uid;
    });

    const size_t max_entries = (kSlotBytes - sizeof(SlotHeader)) / (sizeof(UidRange) + 4u);
    if (sorted.size() > max_entries) sorted.resize(max_entries);

    auto* ranges = reinterpret_cast<UidRange*>(slot_base + sizeof(SlotHeader));
    const size_t pool_start = sizeof(SlotHeader) + sorted.size() * sizeof(UidRange);
    char* pool = reinterpret_cast<char*>(slot_base + pool_start);
    const size_t pool_cap = kSlotBytes > pool_start ? (kSlotBytes - pool_start) : 0u;

    size_t pool_used = 0;
    uint32_t written_entries = 0;
    for (const auto* r : sorted) {
        const size_t entry_start = pool_used;
        uint32_t pkg_count = 0;
        for (const auto& pkg : r->hidden_pkgs_lower) {
            if (pkg.empty() || pkg.size() > 255u) continue;
            if (pool_used + pkg.size() + 1u > pool_cap) break;
            memcpy(pool + pool_used, pkg.data(), pkg.size());
            pool[pool_used + pkg.size()] = '\0';
            pool_used += pkg.size() + 1u;
            ++pkg_count;
        }
        if (pkg_count > 0) {
            ranges[written_entries++] = UidRange{
                r->caller_uid,
                static_cast<uint32_t>(entry_start),
                static_cast<uint32_t>(pool_used - entry_start),
                pkg_count,
            };
        }
    }

    shdr->entry_count = written_entries;
    shdr->names_bytes = static_cast<uint32_t>(pool_used);
    shdr->reserved[0] = 0;
    shdr->reserved[1] = 0;

    // Publish via seqlock + slot flip.
    const uint32_t cur = hdr->seq.load(std::memory_order_relaxed);
    hdr->seq.store(cur + 1u, std::memory_order_release);
    hdr->active_slot.store(next_slot, std::memory_order_release);
    hdr->seq.store(cur + 2u, std::memory_order_release);
}

inline void write_shm_flags(void* base, uint32_t flags) noexcept {
    if (!base) return;
    auto* hdr = static_cast<Header*>(base);
    if (hdr->magic != kShmMagic || hdr->version != kShmVersion) return;
    hdr->flags.store(flags, std::memory_order_release);
}

inline bool lookup_in_slot(const uint8_t* slot_base, uint32_t caller_uid,
                           const char* name, size_t name_len, bool* caller_has_any) noexcept {
    const auto* shdr = reinterpret_cast<const SlotHeader*>(slot_base);
    const uint32_t count = shdr->entry_count;
    const size_t header_and_ranges = sizeof(SlotHeader) + size_t(count) * sizeof(UidRange);
    if (count == 0 || header_and_ranges > kSlotBytes) return false;
    const size_t pool_cap = kSlotBytes - header_and_ranges;
    if (shdr->names_bytes > pool_cap) return false;

    const auto* ranges = reinterpret_cast<const UidRange*>(slot_base + sizeof(SlotHeader));
    uint32_t lo = 0, hi = count;
    while (lo < hi) {
        const uint32_t mid = lo + (hi - lo) / 2u;
        if (ranges[mid].caller_uid < caller_uid) lo = mid + 1u;
        else hi = mid;
    }
    if (lo >= count || ranges[lo].caller_uid != caller_uid) return false;
    if (caller_has_any) *caller_has_any = true;
    if (!name || name_len == 0 || name_len > 255u) return false;

    const UidRange& r = ranges[lo];
    if (size_t(r.name_offset) + size_t(r.name_len) > shdr->names_bytes) return false;
    const char* pool = reinterpret_cast<const char*>(slot_base + header_and_ranges);
    const char* cur = pool + r.name_offset;
    const char* end = cur + r.name_len;

    while (cur < end) {
        const char* nul = static_cast<const char*>(memchr(cur, '\0', size_t(end - cur)));
        if (!nul) break;
        const size_t len = size_t(nul - cur);
        if (len == name_len) {
            bool eq = true;
            for (size_t i = 0; i < len; ++i) {
                unsigned char c = static_cast<unsigned char>(name[i]);
                if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c - 'A' + 'a');
                if (c != static_cast<unsigned char>(cur[i])) { eq = false; break; }
            }
            if (eq) return true;
        }
        cur = nul + 1;
    }
    return false;
}

class ShmReader {
    const void* base_ = nullptr;
public:
    void attach(const void* base) noexcept { base_ = base; }
    bool attached() const noexcept { return base_ != nullptr; }

    bool tosya_dir_guards() const noexcept {
        if (!base_) return false;
        const auto* hdr = static_cast<const Header*>(base_);
        if (hdr->magic != kShmMagic || hdr->version != kShmVersion) return false;
        return (hdr->flags.load(std::memory_order_acquire) & kShmFlagTosyaDirGuards) != 0u;
    }

    bool is_hidden(uint32_t caller_uid, const char* name, size_t name_len) const noexcept {
        if (!base_ || caller_uid % 100000u < 10000u) return false;
        const auto* hdr = static_cast<const Header*>(base_);
        if (hdr->magic != kShmMagic || hdr->version != kShmVersion) return false;
        for (int attempt = 0; attempt < 4; ++attempt) {
            const uint32_t s1 = hdr->seq.load(std::memory_order_acquire);
            if (s1 & 1u) continue;
            const uint32_t slot = hdr->active_slot.load(std::memory_order_acquire) & 1u;
            const auto* slot_base = static_cast<const uint8_t*>(base_) + kHeaderBytes + size_t(slot) * kSlotBytes;
            const bool hidden = lookup_in_slot(slot_base, caller_uid, name, name_len, nullptr);
            const uint32_t s2 = hdr->seq.load(std::memory_order_acquire);
            if (s1 == s2) return hidden;
        }
        return false;
    }

    bool has_rules_for(uint32_t caller_uid) const noexcept {
        if (!base_ || caller_uid % 100000u < 10000u) return false;
        const auto* hdr = static_cast<const Header*>(base_);
        if (hdr->magic != kShmMagic || hdr->version != kShmVersion) return false;
        for (int attempt = 0; attempt < 4; ++attempt) {
            const uint32_t s1 = hdr->seq.load(std::memory_order_acquire);
            if (s1 & 1u) continue;
            const uint32_t slot = hdr->active_slot.load(std::memory_order_acquire) & 1u;
            const auto* slot_base = static_cast<const uint8_t*>(base_) + kHeaderBytes + size_t(slot) * kSlotBytes;
            bool has_any = false;
            lookup_in_slot(slot_base, caller_uid, nullptr, 0, &has_any);
            const uint32_t s2 = hdr->seq.load(std::memory_order_acquire);
            if (s1 == s2) return has_any;
        }
        return false;
    }
};

// Companion-side disk reader for /data/misc/hide_my_applist_*/media_scope/.
inline bool load_media_scope_from_disk(std::vector<CallerRules>& out, std::string& out_key,
                                       std::string& out_scope_dir,
                                       const char* misc_root = "/data/misc") {
    out.clear();
    char boot_id[48]{};
    FILE* bf = fopen("/proc/sys/kernel/random/boot_id", "re");
    if (!bf) return false;
    const bool got_boot = fscanf(bf, "%47s", boot_id) == 1;
    fclose(bf);
    if (!got_boot) return false;

    DIR* dir = opendir(misc_root);
    if (!dir) return false;

    bool found_dir = false;
    char path[384]{};
    while (auto* e = readdir(dir)) {
        if (strncmp(e->d_name, "hide_my_applist_", 16) != 0) continue;
        snprintf(path, sizeof(path), "%s/%s/media_scope", misc_root, e->d_name);
        struct stat st{};
        if (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
            out_scope_dir = path;
            found_dir = true;
        }
        snprintf(path, sizeof(path), "%s/%s/media_scope/active", misc_root, e->d_name);
        FILE* active = fopen(path, "re");
        if (!active) continue;
        char policy_boot[48]{};
        char gen[96]{};
        const int n = fscanf(active, "%47s %95s", policy_boot, gen);
        fclose(active);
        if (n == 1 && strcmp(policy_boot, "OFF") == 0) {
            out_key = "OFF";
            closedir(dir);
            return true;
        }
        if (n != 2 || strcmp(policy_boot, boot_id) != 0 || gen[0] != 'm') continue;
        if (strspn(gen, "m0123456789_") != strlen(gen)) continue;

        const std::string key = std::string(e->d_name) + "/" + gen;
        if (key == out_key) {
            closedir(dir);
            return false; // unchanged
        }

        snprintf(path, sizeof(path), "%s/%s/media_scope/%s/rules.txt", misc_root, e->d_name, gen);
        FILE* rf = fopen(path, "re");
        if (!rf) continue;
        char header[32]{};
        bool ok = fgets(header, sizeof(header), rf) != nullptr && strcmp(header, "HMA_MEDIA_1\n") == 0;
        if (ok) {
            std::string line;
            char chunk[1024];
            auto flush_line = [&]() {
                if (line.empty()) return;
                const char* p = line.c_str();
                char* endp = nullptr;
                unsigned long uid_val = strtoul(p, &endp, 10);
                if (endp == p || uid_val == 0 || uid_val > 0xffffffffUL) { line.clear(); return; }
                CallerRules cr;
                cr.caller_uid = static_cast<uint32_t>(uid_val);
                p = endp;
                while (*p) {
                    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
                    if (!*p) break;
                    const char* start = p;
                    while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') ++p;
                    if (p > start) cr.hidden_pkgs_lower.push_back(to_lower_ascii(start, size_t(p - start)));
                }
                if (!cr.hidden_pkgs_lower.empty()) out.push_back(std::move(cr));
                line.clear();
            };
            while (fgets(chunk, sizeof(chunk), rf)) {
                const size_t len = strlen(chunk);
                if (len > 0 && chunk[len - 1] == '\n') {
                    line.append(chunk, len - 1);
                    flush_line();
                } else {
                    line.append(chunk, len);
                }
            }
            flush_line();
        }
        fclose(rf);
        if (ok) {
            out_key = key;
            closedir(dir);
            return true;
        }
        out.clear();
    }
    closedir(dir);
    return found_dir && out_key.empty();
}

inline bool send_shm_fd(int client_sock, int shm_fd) noexcept {
    char tag = 'M';
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(shm_fd))]{};
    iovec iov{&tag, 1};
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);
    auto* cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(shm_fd));
    memcpy(CMSG_DATA(cmsg), &shm_fd, sizeof(shm_fd));
    ssize_t n;
    do { n = sendmsg(client_sock, &msg, MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
    return n == 1;
}

inline int recv_shm_fd(int client_sock) noexcept {
    char tag = 0;
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
    iovec iov{&tag, 1};
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);
    pollfd pfd{client_sock, POLLIN, 0};
    int ready;
    do { ready = poll(&pfd, 1, 3000); } while (ready < 0 && errno == EINTR);
    if (ready <= 0) return -1;
    ssize_t n;
    do { n = recvmsg(client_sock, &msg, MSG_CMSG_CLOEXEC); } while (n < 0 && errno == EINTR);
    auto* cmsg = CMSG_FIRSTHDR(&msg);
    if (n != 1 || tag != 'M' || (msg.msg_flags & MSG_CTRUNC) || !cmsg ||
        cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS ||
        cmsg->cmsg_len != CMSG_LEN(sizeof(int))) {
        return -1;
    }
    int fd = -1;
    memcpy(&fd, CMSG_DATA(cmsg), sizeof(fd));
    return fd;
}

inline bool send_one_byte(int sock, char b) noexcept {
    pollfd pfd{sock, POLLOUT, 0};
    int ready;
    do { ready = poll(&pfd, 1, 3000); } while (ready < 0 && errno == EINTR);
    if (ready <= 0) return false;
    ssize_t n;
    do { n = send(sock, &b, 1, MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
    return n == 1;
}

inline bool recv_one_byte(int sock, char& out) noexcept {
    pollfd pfd{sock, POLLIN, 0};
    int ready;
    do { ready = poll(&pfd, 1, 3000); } while (ready < 0 && errno == EINTR);
    if (ready <= 0) return false;
    ssize_t n;
    do { n = recv(sock, &out, 1, 0); } while (n < 0 && errno == EINTR);
    return n == 1;
}

inline void write_companion_status(const std::string& scope_dir, uint32_t media_pid,
                                   bool armed, size_t caller_count,
                                   bool tosya_guards = false) noexcept {
    if (scope_dir.empty()) return;
    std::string path = scope_dir + "/companion_status";
    FILE* f = fopen(path.c_str(), "we");
    if (!f) return;
    fprintf(f, "pid=%u armed=%d callers=%zu tosya_guards=%d\n",
            media_pid, armed ? 1 : 0, caller_count, tosya_guards ? 1 : 0);
    fclose(f);
    chmod(path.c_str(), 0644);
}

// Root companion handler for MediaProvider: receives the zygote-owned memfd
// (zygote -> root avoids SELinux denying zygote receiving a ksu-labeled fd),
// populates the seqlock buffer, acknowledges readiness, and hot-reloads until
// MediaProvider exits.
inline void serve_media_companion(int client, uint32_t media_pid) noexcept {
    int memfd = recv_shm_fd(client);
    if (memfd < 0) return;

    struct stat st{};
    if (fstat(memfd, &st) != 0 || static_cast<size_t>(st.st_size) < kShmTotalBytes) {
        close(memfd);
        return;
    }

    void* base = mmap(nullptr, kShmTotalBytes, PROT_READ | PROT_WRITE, MAP_SHARED, memfd, 0);
    if (base == MAP_FAILED) {
        close(memfd);
        return;
    }

    std::vector<CallerRules> rules;
    std::string active_key;
    std::string scope_dir;
    load_media_scope_from_disk(rules, active_key, scope_dir);
    write_rules_to_shm(base, rules);
    bool tosya_guards = hma_uid::probe_tosya_netlink_status().has_dir_guards();
    write_shm_flags(base, tosya_guards ? kShmFlagTosyaDirGuards : 0u);

    if (!send_one_byte(client, 'R')) {
        munmap(base, kShmTotalBytes);
        close(memfd);
        return;
    }

    char ack = 'X';
    const bool got_ack = recv_one_byte(client, ack);
    const bool armed = got_ack && ack == 'A';
    write_companion_status(scope_dir, media_pid, armed, rules.size(), tosya_guards);
    shutdown(client, SHUT_RDWR);
    if (!armed) {
        munmap(base, kShmTotalBytes);
        close(memfd);
        return;
    }

    int pidfd = static_cast<int>(syscall(__NR_pidfd_open, media_pid, 0u));
    int ifd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
    int wd_scope = -1;
    if (ifd >= 0 && !scope_dir.empty()) {
        wd_scope = inotify_add_watch(ifd, scope_dir.c_str(), IN_MOVED_TO | IN_CLOSE_WRITE | IN_CREATE);
    }

    char ibuf[1024];
    for (;;) {
        pollfd pfds[2]{};
        nfds_t nfds = 0;
        int pid_idx = -1, ino_idx = -1;
        if (pidfd >= 0) {
            pid_idx = int(nfds);
            pfds[nfds++] = {pidfd, POLLIN, 0};
        }
        if (ifd >= 0 && wd_scope >= 0) {
            ino_idx = int(nfds);
            pfds[nfds++] = {ifd, POLLIN, 0};
        }
        int ready;
        do { ready = poll(pfds, nfds, 3000); } while (ready < 0 && errno == EINTR);
        if (pid_idx >= 0 && (pfds[pid_idx].revents & (POLLIN | POLLHUP | POLLERR))) break;
        if (pidfd < 0 && kill(static_cast<pid_t>(media_pid), 0) != 0 && errno == ESRCH) break;
        if (ino_idx >= 0 && (pfds[ino_idx].revents & POLLIN)) {
            while (read(ifd, ibuf, sizeof(ibuf)) > 0) {}
        }

        std::string prev_dir = scope_dir;
        const bool rules_changed = load_media_scope_from_disk(rules, active_key, scope_dir);
        if (rules_changed) {
            write_rules_to_shm(base, rules);
        }
        const bool next_tosya_guards = hma_uid::probe_tosya_netlink_status().has_dir_guards();
        const bool flags_changed = (next_tosya_guards != tosya_guards);
        if (flags_changed) {
            tosya_guards = next_tosya_guards;
            write_shm_flags(base, tosya_guards ? kShmFlagTosyaDirGuards : 0u);
        }
        if (rules_changed || flags_changed) {
            write_companion_status(scope_dir, media_pid, true, rules.size(), tosya_guards);
        }
        if (ifd >= 0 && !scope_dir.empty() && (wd_scope < 0 || scope_dir != prev_dir)) {
            if (wd_scope >= 0) inotify_rm_watch(ifd, wd_scope);
            wd_scope = inotify_add_watch(ifd, scope_dir.c_str(), IN_MOVED_TO | IN_CLOSE_WRITE | IN_CREATE);
        }
    }

    if (ifd >= 0) close(ifd);
    if (pidfd >= 0) close(pidfd);
    munmap(base, kShmTotalBytes);
    close(memfd);
}

} // namespace hma_uid::media_shm
