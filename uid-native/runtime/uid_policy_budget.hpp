#pragma once
#include <algorithm>
#include <climits>
#include <map>

namespace uid_filter::detail {
// The AArch64 kernel converts seccomp cBPF to eBPF before accounting for
// MAX_INSNS_PER_PATH. Count both representations; equal cBPF lengths alone
// do not preserve the amount of policy an application can still install.
inline size_t converted_size(const std::vector<sock_filter>& code) {
    size_t count = 3; // cBPF A/X initialization and context register.
    for (const auto& op : code) {
        if (op.code == (BPF_RET | BPF_K)) { count += 2; continue; }
        if (op.code == (BPF_ALU | BPF_DIV | BPF_X)) { count += 5; continue; }
        if (BPF_CLASS(op.code) == BPF_JMP && BPF_OP(op.code) != BPF_JA) {
            count += 1 + (op.k > INT32_MAX);
            if (op.jf && (op.jt || BPF_OP(op.code) == BPF_JSET)) ++count;
            continue;
        }
        ++count;
    }
    return count;
}

// Accept only Android's architecture dispatch followed by independent,
// forward-only syscall-number policies. Argument-dependent or unfamiliar
// platform policies keep the existing merge path.
inline bool number_policy(const sock_fprog& p, size_t begin, size_t end) {
    if (begin >= end || p.filter[begin].code != (BPF_LD | BPF_W | BPF_ABS)
            || p.filter[begin].k != offsetof(seccomp_data, nr)) return false;
    for (size_t i = begin; i < end; ++i) {
        const auto& op = p.filter[i];
        if (op.code == (BPF_RET | BPF_K)) {
            if (op.k != SECCOMP_RET_ALLOW && op.k != SECCOMP_RET_TRAP) return false;
        } else if (op.code == (BPF_LD | BPF_W | BPF_ABS)) {
            if (op.k != offsetof(seccomp_data, nr) || i + 1 >= end) return false;
        } else if (op.code == (BPF_JMP | BPF_JA)) {
            if (uint64_t(i) + 1 + op.k >= end) return false;
        } else if (op.code == (BPF_JMP | BPF_JEQ | BPF_K)
                || op.code == (BPF_JMP | BPF_JGE | BPF_K)
                || op.code == (BPF_JMP | BPF_JGT | BPF_K)) {
            if (i + 1 + op.jt >= end || i + 1 + op.jf >= end) return false;
        } else return false;
    }
    return p.filter[end - 1].code == (BPF_RET | BPF_K);
}

inline uint32_t evaluate_number(const sock_fprog& p, size_t pc, uint32_t nr) {
    // number_policy has already proved every path ends in a fixed return.
    for (;;) {
        const auto& op = p.filter[pc];
        if (op.code == (BPF_RET | BPF_K)) return op.k;
        if (op.code == (BPF_LD | BPF_W | BPF_ABS)) { ++pc; continue; }
        if (op.code == (BPF_JMP | BPF_JA)) { pc += 1 + op.k; continue; }
        const bool yes = BPF_OP(op.code) == BPF_JEQ ? nr == op.k
            : BPF_OP(op.code) == BPF_JGE ? nr >= op.k : nr > op.k;
        pc += 1 + (yes ? op.jt : op.jf);
    }
}

inline bool build_bitmap_tree(const sock_fprog& p, size_t begin, size_t end,
                              bool jump_to_rule_on_allow,
                              std::vector<sock_filter>& out,
                              std::vector<size_t>& allow_jumps) {
    const auto* f = p.filter;
    std::vector<uint64_t> edges{0, uint64_t{1} << 32};
    for (size_t i = begin; i < end; ++i) {
        if (BPF_CLASS(f[i].code) == BPF_JMP && BPF_OP(f[i].code) != BPF_JA) {
            edges.push_back(f[i].k);
            edges.push_back(uint64_t(f[i].k) + 1);
        }
    }
    std::sort(edges.begin(), edges.end());
    edges.erase(std::unique(edges.begin(), edges.end()), edges.end());
    std::map<uint32_t, uint32_t> masks;
    for (size_t i = 1; i < edges.size(); ++i) {
        const uint64_t first = edges[i - 1], last = edges[i] - 1;
        if (evaluate_number(p, begin, uint32_t(first)) != SECCOMP_RET_ALLOW) continue;
        if ((last >> 5) - (first >> 5) > 128) return false;
        for (uint64_t bucket = first >> 5; bucket <= last >> 5; ++bucket) {
            const uint64_t base = bucket << 5;
            const uint64_t low = std::max(first, base) - base;
            const uint64_t high = std::min(last, base + 31) - base;
            masks[uint32_t(bucket)] |= uint32_t(((uint64_t{1} << (high - low + 1)) - 1) << low);
            if (masks.size() > 128) return false;
        }
    }
    out.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)));
    out.push_back(BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 31));
    out.push_back(BPF_STMT(BPF_MISC | BPF_TAX, 0));
    out.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)));
    out.push_back(BPF_STMT(BPF_ALU | BPF_RSH | BPF_K, 5));
    std::vector<size_t> jumps;
    size_t idx = 0;
    const size_t total_buckets = masks.size();
    for (const auto& [bucket, mask] : masks) {
        ++idx;
        if (idx < total_buckets) {
            out.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, bucket, 0, 2));
            out.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_IMM, mask));
            jumps.push_back(out.size());
            out.push_back(BPF_STMT(BPF_JMP | BPF_JA, 0));
        } else {
            out.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, bucket, 1, 0));
            out.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
            out.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_IMM, mask));
        }
    }
    if (total_buckets == 0) {
        out.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
    }
    const size_t match = out.size();
    for (size_t i : jumps) out[i].k = uint32_t(match - i - 1);
    out.push_back(BPF_STMT(BPF_ALU | BPF_RSH | BPF_X, 0));
    out.push_back(BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 1, 1, 0));
    out.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
    if (jump_to_rule_on_allow) {
        allow_jumps.push_back(out.size());
        out.push_back(BPF_STMT(BPF_JMP | BPF_JA, 0));
    } else {
        out.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    }
    return true;
}

inline bool merge_with_budget(const sock_fprog& p, const std::vector<sock_filter>& rule,
                              std::vector<sock_filter>& output) {
    if (p.len < 8) return false;
    const auto* f = p.filter;
    if (f[0].code != (BPF_LD | BPF_W | BPF_ABS) || f[0].k != offsetof(seccomp_data, arch)
            || f[1].code != (BPF_JMP | BPF_JEQ | BPF_K) || f[1].k != AUDIT_ARCH_AARCH64
            || f[1].jt != 2 || f[1].jf != 0
            || f[2].code != (BPF_JMP | BPF_JEQ | BPF_K) || f[2].k != AUDIT_ARCH_ARM || f[2].jf != 0
            || f[3].code != (BPF_RET | BPF_K) || f[3].k != SECCOMP_RET_TRAP) return false;
    const size_t arm = 3 + f[2].jt;
    if (arm <= 4 || arm >= p.len || !number_policy(p, 4, arm) || !number_policy(p, arm, p.len)) return false;

    // Because rule is only entered from the AArch64 branch, a leading
    // arch==AARCH64 guard (LD arch; JEQ AARCH64, 1, 0; RET ALLOW) is redundant.
    size_t rule_offset = 0;
    if (rule.size() >= 4
            && rule[0].code == (BPF_LD | BPF_W | BPF_ABS) && rule[0].k == offsetof(seccomp_data, arch)
            && rule[1].code == (BPF_JMP | BPF_JEQ | BPF_K) && rule[1].k == AUDIT_ARCH_AARCH64
            && rule[1].jt == 1 && rule[1].jf == 0
            && rule[2].code == (BPF_RET | BPF_K) && rule[2].k == SECCOMP_RET_ALLOW) {
        rule_offset = 3;
    }
    const std::vector<sock_filter> trimmed_rule(rule.begin() + rule_offset, rule.end());
    const size_t original_cost = converted_size(std::vector<sock_filter>(f, f + p.len));

    auto try_assemble = [&](bool compact_arm64) -> bool {
        std::vector<sock_filter> compact(f, f + 4);
        std::vector<size_t> allow_jumps;
        if (compact_arm64) {
            if (!build_bitmap_tree(p, 4, arm, true, compact, allow_jumps)) return false;
            if (compact.size() - 3 > 255) return false;
            compact[2].jt = static_cast<uint8_t>(compact.size() - 3);
        } else {
            compact.insert(compact.end(), f + 4, f + arm);
            for (size_t i = 4; i < arm; ++i) {
                if (compact[i].code == (BPF_RET | BPF_K) && compact[i].k == SECCOMP_RET_ALLOW) {
                    compact[i] = BPF_STMT(BPF_JMP | BPF_JA, 0);
                    allow_jumps.push_back(i);
                }
            }
        }
        std::vector<size_t> unused_arm_jumps;
        if (!build_bitmap_tree(p, arm, p.len, false, compact, unused_arm_jumps)) return false;

        const size_t length = compact.size() + trimmed_rule.size();
        const size_t cost = converted_size(compact) + converted_size(trimmed_rule) - 3;
        #ifdef HMA_UID_POLICY_DIAGNOSTICS
        fprintf(stderr, "budget compact_arm64=%d len=%zu/%u cost=%zu/%zu compact=%zu rule=%zu\n",
                int(compact_arm64), length, p.len, cost, original_cost, compact.size(), trimmed_rule.size());
        #endif
        if (length > p.len || cost > original_cost) return false;
        const size_t padding = p.len - length, missing = original_cost - cost;
        if (missing < padding) return false;
        size_t extra = missing - padding;
        if (extra > 4 * padding || (padding > 0 && extra == 4 * padding - 1)) return false;

        // All compatibility paths have already returned. These unreachable entries
        // reserve exact cBPF and converted eBPF budgets with zero runtime cost:
        // LD_IMM=1 (+0), RET_K=2 (+1), JSET high-k jf=1=3 (+2), DIV_X=5 (+4).
        for (size_t i = 0; i < padding; ++i) {
            if (extra >= 4) {
                compact.push_back(BPF_STMT(BPF_ALU | BPF_DIV | BPF_X, 0));
                extra -= 4;
            } else if (extra >= 2) {
                compact.push_back(BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x80000000U, 0, 1));
                extra -= 2;
            } else if (extra) {
                compact.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
                --extra;
            } else {
                compact.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_IMM, 0));
            }
        }
        const size_t entry = compact.size();
        for (size_t i : allow_jumps) {
            compact[i].k = uint32_t(entry - i - 1);
        }
        compact.insert(compact.end(), trimmed_rule.begin(), trimmed_rule.end());
        if (compact.size() != p.len || converted_size(compact) != original_cost) return false;
        output.swap(compact);
        return true;
    };

    return try_assemble(false) || try_assemble(true);
}
}
