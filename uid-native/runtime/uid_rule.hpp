#pragma once
#include <vector>
#include <cstdint>
#include <cstddef>
#include <cerrno>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/resource.h>
#include <map>

namespace hma_uid {

constexpr uint32_t kIoprioWhoUser = 3u;
constexpr uint32_t kIoprioClassNone = 0u;
constexpr uint32_t kIoprioClassBe = 2u;
constexpr uint32_t kIoprioClassIdle = 3u;
constexpr uint32_t kIoprioClassShift = 13u;

// Matches Linux block/ioprio.c ioprio_check_cap() for unprivileged callers:
// only BE, IDLE, or NONE(0) reach find_user(who); RT returns -EPERM and
// invalid classes/levels return -EINVAL before user lookup.
inline bool ioprio_unpriv_valid(uint32_t ioprio) noexcept {
    if (ioprio == 0u) return true;
    const uint32_t cls = ioprio >> kIoprioClassShift;
    return cls == kIoprioClassBe || cls == kIoprioClassIdle;
}

inline std::vector<sock_filter> make_rule(
        const std::vector<uint32_t>& uids,
        uint32_t arch = AUDIT_ARCH_AARCH64,
        uint32_t nr_getprio = 141,
        uint32_t action = SECCOMP_RET_ERRNO | ESRCH,
        uint32_t nr_setprio = 140,
        uint32_t nr_ioprio_set = 30) {
    std::vector<sock_filter> header;
    header.reserve(17);
    auto push = [&](sock_filter f) { header.push_back(f); };
    // 0..2: architecture guard
    push(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)));
    push(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, arch, 1, 0));
    push(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    // 3..6: syscall dispatch (getpriority / setpriority / ioprio_set)
    push(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)));
    push(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr_getprio, 2, 0));     // -> 7
    push(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr_setprio, 1, 0));     // -> 7
    push(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr_ioprio_set, 2, 9));  // yes -> 9, no -> 16 (ALLOW)
    // 7..8: PRIO_USER check for getpriority / setpriority
    push(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[0])));
    push(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PRIO_USER, 8, 7));      // yes -> 17 (UID check), no -> 16 (ALLOW)
    // 9..16: IOPRIO_WHO_USER + unprivileged ioprio_check_cap guard for ioprio_set
    push(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[0])));
    push(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, kIoprioWhoUser, 0, 5)); // yes -> 11, no -> 16 (ALLOW)
    push(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[2])));
    push(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0u, 4, 0));             // NONE(0) -> 17
    push(BPF_STMT(BPF_ALU | BPF_RSH | BPF_K, kIoprioClassShift));
    push(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, kIoprioClassBe, 2, 0));   // BE -> 17
    push(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, kIoprioClassIdle, 1, 0)); // IDLE -> 17
    push(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    // Linear membership variant
    std::vector<sock_filter> code = header;
    code.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[1])));
    for (uint32_t uid : uids) {
        code.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, uid, 0, 1));
        code.push_back(BPF_STMT(BPF_RET | BPF_K, action));
    }
    code.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    // Compact 32-UID bitmap variant with singleton-UID fast checks and last-bucket fallthrough
    std::map<uint32_t, uint32_t> masks;
    for (uint32_t uid : uids) masks[uid >> 5] |= uint32_t{1} << (uid & 31);
    std::vector<uint32_t> singles;
    std::vector<std::pair<uint32_t, uint32_t>> multi;
    for (const auto& [bucket, mask] : masks) {
        if (mask != 0u && (mask & (mask - 1u)) == 0u) {
            uint32_t bit = 0;
            uint32_t m = mask;
            while ((m & 1u) == 0u) { m >>= 1; ++bit; }
            singles.push_back((bucket << 5) | bit);
        } else {
            multi.emplace_back(bucket, mask);
        }
    }
    // Check that singleton jump offsets fit in uint8_t jt (<= 255).
    const size_t multi_tail = multi.empty() ? 1u : (4u + multi.size() * 3u + 3u);
    if (singles.size() + multi_tail > 250u) {
        for (uint32_t uid : singles) multi.emplace_back(uid >> 5, uint32_t{1} << (uid & 31));
        singles.clear();
    }

    std::vector<sock_filter> bitmap = header;
    bitmap.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[1])));
    std::vector<size_t> single_jumps;
    for (uint32_t uid : singles) {
        single_jumps.push_back(bitmap.size());
        bitmap.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, uid, 0, 0));
    }
    if (multi.empty()) {
        bitmap.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    } else {
        bitmap.push_back(BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 31));
        bitmap.push_back(BPF_STMT(BPF_MISC | BPF_TAX, 0));
        bitmap.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[1])));
        bitmap.push_back(BPF_STMT(BPF_ALU | BPF_RSH | BPF_K, 5));
        std::vector<size_t> jumps;
        for (size_t i = 0; i < multi.size(); ++i) {
            const auto [bucket, mask] = multi[i];
            if (i + 1 < multi.size()) {
                bitmap.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, bucket, 0, 2));
                bitmap.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_IMM, mask));
                jumps.push_back(bitmap.size());
                bitmap.push_back(BPF_STMT(BPF_JMP | BPF_JA, 0));
            } else {
                bitmap.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, bucket, 1, 0));
                bitmap.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
                bitmap.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_IMM, mask));
            }
        }
        const size_t found = bitmap.size();
        for (size_t at : jumps) bitmap[at].k = uint32_t(found - at - 1);
        bitmap.push_back(BPF_STMT(BPF_ALU | BPF_RSH | BPF_X, 0));
        bitmap.push_back(BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 1, 1, 0));
        bitmap.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    }
    const size_t hit = bitmap.size();
    for (size_t at : single_jumps) bitmap[at].jt = static_cast<uint8_t>(hit - at - 1);
    bitmap.push_back(BPF_STMT(BPF_RET | BPF_K, action));
    return bitmap.size() < code.size() ? bitmap : code;
}

} // namespace hma_uid
