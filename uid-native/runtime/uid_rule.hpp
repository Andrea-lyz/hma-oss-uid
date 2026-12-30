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
    header.reserve(19);
    auto push = [&](sock_filter f) { header.push_back(f); };
    // 0..2: architecture guard
    push(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)));
    push(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, arch, 1, 0));
    push(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    // 3..6: syscall dispatch (getpriority / setpriority / ioprio_set)
    push(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)));
    push(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr_getprio, 2, 0));    // -> 7
    push(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr_setprio, 1, 0));    // -> 7
    push(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr_ioprio_set, 3, 2)); // yes -> 10, no -> 9 (ALLOW)
    // 7..9: PRIO_USER check for getpriority / setpriority
    push(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[0])));
    push(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PRIO_USER, 10, 0));    // yes -> 19 (UID check), no -> 9
    push(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    // 10..18: IOPRIO_WHO_USER + unprivileged ioprio_check_cap guard for ioprio_set
    push(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[0])));
    push(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, kIoprioWhoUser, 1, 0)); // yes -> 13, no -> 12
    push(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    push(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[2])));
    push(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0u, 4, 0));             // NONE(0) -> 19
    push(BPF_STMT(BPF_ALU | BPF_RSH | BPF_K, kIoprioClassShift));
    push(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, kIoprioClassBe, 2, 0));   // BE -> 19
    push(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, kIoprioClassIdle, 1, 0)); // IDLE -> 19
    push(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    // Linear membership variant
    std::vector<sock_filter> code = header;
    code.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[1])));
    for (uint32_t uid : uids) {
        code.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, uid, 0, 1));
        code.push_back(BPF_STMT(BPF_RET | BPF_K, action));
    }
    code.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    // Compact 32-UID bitmap variant (identical membership test)
    std::map<uint32_t, uint32_t> masks;
    for (uint32_t uid : uids) masks[uid >> 5] |= uint32_t{1} << (uid & 31);
    std::vector<sock_filter> bitmap = header;
    bitmap.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[1])));
    bitmap.push_back(BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 31));
    bitmap.push_back(BPF_STMT(BPF_MISC | BPF_TAX, 0));
    bitmap.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[1])));
    bitmap.push_back(BPF_STMT(BPF_ALU | BPF_RSH | BPF_K, 5));
    std::vector<size_t> jumps;
    for (const auto& [bucket, mask] : masks) {
        bitmap.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, bucket, 0, 2));
        bitmap.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_IMM, mask));
        jumps.push_back(bitmap.size());
        bitmap.push_back(BPF_STMT(BPF_JMP | BPF_JA, 0));
    }
    bitmap.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    const size_t found = bitmap.size();
    for (size_t at : jumps) bitmap[at].k = uint32_t(found - at - 1);
    bitmap.push_back(BPF_STMT(BPF_ALU | BPF_RSH | BPF_X, 0));
    bitmap.push_back(BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 1, 0, 1));
    bitmap.push_back(BPF_STMT(BPF_RET | BPF_K, action));
    bitmap.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    return bitmap.size() < code.size() ? bitmap : code;
}

} // namespace hma_uid
