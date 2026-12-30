#pragma once
#include <linux/fuse.h>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace hma_uid::media_fuse {

static_assert(sizeof(fuse_in_header) == 40, "Linux FUSE in_header ABI");
static_assert(sizeof(fuse_out_header) == 16, "Linux FUSE out_header ABI");
static_assert(sizeof(fuse_entry_out) == 128, "Linux FUSE entry_out ABI");

// Android FUSE-BPF UAPI constants/layout (from <linux/android_fuse.h>).
constexpr uint32_t kFusePostfilter = 0x20000u;
constexpr uint64_t kFuseActionRemove = 1u;

struct FuseEntryBpfOut {
    uint64_t backing_action;
    uint64_t backing_fd;
    uint64_t bpf_action;
    uint64_t bpf_fd;
};
static_assert(sizeof(FuseEntryBpfOut) == 32, "Android fuse_entry_bpf_out ABI");

inline bool eq_icase_ascii(const char* a, size_t alen, const char* b) noexcept {
    const size_t blen = strlen(b);
    if (alen != blen) return false;
    for (size_t i = 0; i < alen; ++i) {
        unsigned char ca = static_cast<unsigned char>(a[i]);
        unsigned char cb = static_cast<unsigned char>(b[i]);
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
        if (ca != cb) return false;
    }
    return true;
}

inline bool is_android_pkg_bucket(const char* name, size_t len) noexcept {
    return eq_icase_ascii(name, len, "media") ||
           eq_icase_ascii(name, len, "data") ||
           eq_icase_ascii(name, len, "obb");
}

inline bool is_all_digits(const char* s, size_t len) noexcept {
    if (len == 0 || len > 10) return false;
    for (size_t i = 0; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
    }
    return true;
}

inline std::string lower_ascii(const char* s, size_t len) {
    std::string out(len, '\0');
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        out[i] = (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : static_cast<char>(c);
    }
    return out;
}

inline bool extract_cstr(const char* base, size_t avail, const char*& out_str, size_t& out_len) noexcept {
    if (!base || avail == 0) return false;
    const void* nul = memchr(base, '\0', avail);
    if (!nul) return false;
    out_str = base;
    out_len = static_cast<size_t>(static_cast<const char*>(nul) - base);
    return out_len > 0;
}

// Pure FUSE wire-protocol filter for hiding /storage/.../Android/{media,data,obb}/<pkg>.
// Uses only stable Linux UAPI <linux/fuse.h> messages; independent of MediaProvider internals.
template <typename PolicyPredicate>
class FuseMediaFilter {
public:
    enum class NodeRole : uint8_t {
        unknown = 0,
        user_dir,
        android_dir,
        media_dir,    // Android/media
        app_data_dir, // Android/data, Android/obb
        pkg_dir,
    };

    static bool is_pkg_bucket_role(NodeRole role) noexcept {
        return role == NodeRole::media_dir || role == NodeRole::app_data_dir;
    }

    struct NodeInfo {
        NodeRole role = NodeRole::unknown;
        std::string pkg_lower;
        uint64_t nlookup = 0;
    };

    struct PendingReq {
        uint32_t opcode = 0;
        uint32_t uid = 0;
        uint64_t parent_nodeid = 0;
        NodeRole parent_role = NodeRole::unknown;
        std::string name_lower;
        bool is_postfilter = false;
    };

    struct ReadDecision {
        bool synth_error = false;
        int32_t error_code = 0; // positive errno (e.g. ENOENT, EACCES)
        uint64_t unique = 0;
    };

    explicit FuseMediaFilter(PolicyPredicate predicate) : policy_(predicate) {}

    // If a dropped READDIRPLUS entry left a refcounted node in FuseDaemon, emit a
    // synthetic FUSE_FORGET request so FuseDaemon releases its lookup refcount.
    size_t pop_synthetic_forget(void* buf, size_t count) {
        if (forget_count_.load(std::memory_order_acquire) == 0) return 0;
        constexpr size_t kForgetLen = sizeof(fuse_in_header) + sizeof(fuse_forget_in);
        if (!buf || count < kForgetLen) return 0;

        uint64_t nodeid = 0;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (pending_forgets_.empty()) {
                forget_count_.store(0, std::memory_order_release);
                return 0;
            }
            nodeid = pending_forgets_.front();
            pending_forgets_.pop_front();
            forget_count_.store(static_cast<uint32_t>(pending_forgets_.size()), std::memory_order_release);
        }

        auto* hdr = static_cast<fuse_in_header*>(buf);
        memset(hdr, 0, kForgetLen);
        hdr->len = static_cast<uint32_t>(kForgetLen);
        hdr->opcode = FUSE_FORGET;
        hdr->unique = 0;
        hdr->nodeid = nodeid;
        auto* body = reinterpret_cast<fuse_forget_in*>(hdr + 1);
        body->nlookup = 1;
        return kForgetLen;
    }

    // Inspect an incoming FUSE request just read from /dev/fuse.
    // Returns synth_error=true when the request must be answered immediately with -error_code
    // without passing it to FuseDaemon.
    ReadDecision on_request(const void* buf, size_t nbytes) {
        ReadDecision dec{};
        if (!buf || nbytes < sizeof(fuse_in_header)) return dec;
        const auto* in = static_cast<const fuse_in_header*>(buf);
        if (in->len < sizeof(fuse_in_header) || in->len > nbytes) return dec;

        const char* payload = reinterpret_cast<const char*>(in + 1);
        const size_t payload_len = in->len - sizeof(fuse_in_header);
        // Android fuse-bpf sets FUSE_PREFILTER (0x10000) / FUSE_POSTFILTER (0x20000)
        // in the upper 16 bits of in->opcode; libfuse masks with 0xffff for dispatch.
        const uint32_t op = in->opcode & 0xffffu;

        if (op == FUSE_DESTROY) {
            std::lock_guard<std::mutex> lock(mu_);
            nodes_.clear();
            pending_.clear();
            pending_forgets_.clear();
            pending_count_.store(0, std::memory_order_release);
            forget_count_.store(0, std::memory_order_release);
            return dec;
        }

        if (op == FUSE_FORGET) {
            if (payload_len >= sizeof(fuse_forget_in)) {
                const auto* f = reinterpret_cast<const fuse_forget_in*>(payload);
                std::lock_guard<std::mutex> lock(mu_);
                forget_node_locked(in->nodeid, f->nlookup);
            }
            return dec;
        }

        if (op == FUSE_BATCH_FORGET) {
            if (payload_len >= sizeof(fuse_batch_forget_in)) {
                const auto* bf = reinterpret_cast<const fuse_batch_forget_in*>(payload);
                const size_t avail = (payload_len - sizeof(fuse_batch_forget_in)) / sizeof(fuse_forget_one);
                const size_t cnt = bf->count < avail ? bf->count : avail;
                const auto* items = reinterpret_cast<const fuse_forget_one*>(payload + sizeof(fuse_batch_forget_in));
                std::lock_guard<std::mutex> lock(mu_);
                for (size_t i = 0; i < cnt; ++i) {
                    forget_node_locked(items[i].nodeid, items[i].nlookup);
                }
            }
            return dec;
        }

        NodeRole node_role = NodeRole::unknown;
        std::string node_pkg;
        bool is_root = (in->nodeid == FUSE_ROOT_ID);
        if (!is_root) {
            std::lock_guard<std::mutex> lock(mu_);
            auto it = nodes_.find(in->nodeid);
            if (it != nodes_.end()) {
                node_role = it->second.role;
                node_pkg = it->second.pkg_lower;
            }
        }

        // Direct operations on an already-known Android/media/<pkg> inode.
        if (node_role == NodeRole::pkg_dir &&
            (op == FUSE_LOOKUP || op == FUSE_GETATTR || op == FUSE_SETATTR ||
             op == FUSE_ACCESS || op == FUSE_OPENDIR || op == FUSE_OPEN ||
             op == FUSE_READDIR || op == FUSE_READDIRPLUS || op == FUSE_MKDIR ||
             op == FUSE_CREATE || op == FUSE_MKNOD || op == FUSE_UNLINK || op == FUSE_RMDIR)) {
            if (policy_.is_hidden(in->uid, node_pkg.data(), node_pkg.size())) {
                dec.synth_error = true;
                dec.error_code = ENOENT;
                dec.unique = in->unique;
                return dec;
            }
            return dec;
        }

        // Lookup under ROOT / user_dir / android_dir / media_dir / app_data_dir.
        if (op == FUSE_LOOKUP) {
            const char* name = nullptr;
            size_t name_len = 0;
            if (!extract_cstr(payload, payload_len, name, name_len)) return dec;
            const bool is_postfilter = (in->opcode & kFusePostfilter) != 0u;

            if (is_pkg_bucket_role(node_role)) {
                if (policy_.is_hidden(in->uid, name, name_len)) {
                    dec.synth_error = true;
                    dec.error_code = ENOENT;
                    dec.unique = in->unique;
                    return dec;
                }
                track_pending(in->unique, PendingReq{op, in->uid, in->nodeid, node_role, lower_ascii(name, name_len), is_postfilter});
                return dec;
            }

            if (is_root && (is_all_digits(name, name_len) || eq_icase_ascii(name, name_len, "Android"))) {
                track_pending(in->unique, PendingReq{op, in->uid, in->nodeid, NodeRole::unknown, lower_ascii(name, name_len), is_postfilter});
            } else if (node_role == NodeRole::user_dir && eq_icase_ascii(name, name_len, "Android")) {
                track_pending(in->unique, PendingReq{op, in->uid, in->nodeid, node_role, "android", is_postfilter});
            } else if (node_role == NodeRole::android_dir && is_android_pkg_bucket(name, name_len)) {
                track_pending(in->unique, PendingReq{op, in->uid, in->nodeid, node_role, lower_ascii(name, name_len), is_postfilter});
            }
            return dec;
        }

        // Directory listing on ROOT / user_dir / android_dir / media_dir / app_data_dir:
        // - ROOT/user_dir/android_dir READDIRPLUS can populate Android and bucket inodes without FUSE_LOOKUP.
        // - media_dir/app_data_dir READDIRPLUS must be tracked for ALL callers to zero entry_valid and prevent dcache leaks.
        if (op == FUSE_READDIRPLUS &&
            (is_root || node_role == NodeRole::user_dir ||
             node_role == NodeRole::android_dir || is_pkg_bucket_role(node_role))) {
            track_pending(in->unique, PendingReq{op, in->uid, in->nodeid, node_role, ""});
            return dec;
        }
        if (op == FUSE_READDIR && is_pkg_bucket_role(node_role) && policy_.has_rules_for(in->uid)) {
            track_pending(in->unique, PendingReq{op, in->uid, in->nodeid, node_role, ""});
            return dec;
        }

        // Match stock fuse-bpf baseline across Android/{media,data,obb}:
        // mkdir/create/mknod/symlink/link -> EACCES, unlink/rmdir -> ENOENT.
        if (is_pkg_bucket_role(node_role)) {
            const int32_t create_err = EACCES;
            const char* name = nullptr;
            size_t name_len = 0;
            int32_t deny_err = 0;
            if (op == FUSE_MKDIR && payload_len > sizeof(fuse_mkdir_in)) {
                if (extract_cstr(payload + sizeof(fuse_mkdir_in), payload_len - sizeof(fuse_mkdir_in), name, name_len))
                    deny_err = create_err;
            } else if (op == FUSE_CREATE && payload_len > sizeof(fuse_create_in)) {
                if (extract_cstr(payload + sizeof(fuse_create_in), payload_len - sizeof(fuse_create_in), name, name_len))
                    deny_err = create_err;
            } else if (op == FUSE_MKNOD && payload_len > sizeof(fuse_mknod_in)) {
                if (extract_cstr(payload + sizeof(fuse_mknod_in), payload_len - sizeof(fuse_mknod_in), name, name_len))
                    deny_err = create_err;
            } else if (op == FUSE_SYMLINK && payload_len > 0) {
                if (extract_cstr(payload, payload_len, name, name_len))
                    deny_err = create_err;
            } else if (op == FUSE_LINK && payload_len > sizeof(fuse_link_in)) {
                if (extract_cstr(payload + sizeof(fuse_link_in), payload_len - sizeof(fuse_link_in), name, name_len))
                    deny_err = create_err;
            } else if ((op == FUSE_UNLINK || op == FUSE_RMDIR) && payload_len > 0) {
                if (extract_cstr(payload, payload_len, name, name_len))
                    deny_err = ENOENT;
            }
            if (deny_err != 0 && name && policy_.is_hidden(in->uid, name, name_len)) {
                dec.synth_error = true;
                dec.error_code = deny_err;
                dec.unique = in->unique;
                return dec;
            }
            // When fuse-bpf is detached on Android/data or Android/obb (non-Tosya fallback),
            // track non-hidden app MKDIR requests so absent-package -ENOENT replies can be
            // rewritten to -EACCES to match stock fuse-bpf (Rookie Detector BLOCK 8 parity).
            if (op == FUSE_MKDIR && name && node_role == NodeRole::app_data_dir &&
                !policy_.keep_app_data_bpf() && (in->uid % 100000u) >= 10000u) {
                track_pending(in->unique, PendingReq{op, in->uid, in->nodeid, node_role, lower_ascii(name, name_len), false});
            }
        }

        // Prevent rename probes into or out of Android/{media,data,obb}/<hidden>.
        if (op == FUSE_RENAME || op == FUSE_RENAME2) {
            const size_t hdr_sz = (op == FUSE_RENAME) ? sizeof(fuse_rename_in) : sizeof(fuse_rename2_in);
            if (payload_len > hdr_sz) {
                uint64_t newdir = 0;
                memcpy(&newdir, payload, sizeof(newdir));
                const char* oldname = nullptr;
                size_t oldlen = 0;
                if (extract_cstr(payload + hdr_sz, payload_len - hdr_sz, oldname, oldlen)) {
                    if (is_pkg_bucket_role(node_role) && policy_.is_hidden(in->uid, oldname, oldlen)) {
                        dec.synth_error = true;
                        dec.error_code = ENOENT;
                        dec.unique = in->unique;
                        return dec;
                    }
                    const size_t next_off = hdr_sz + oldlen + 1;
                    const char* newname = nullptr;
                    size_t newlen = 0;
                    if (next_off < payload_len &&
                        extract_cstr(payload + next_off, payload_len - next_off, newname, newlen)) {
                        NodeRole new_role = NodeRole::unknown;
                        {
                            std::lock_guard<std::mutex> lock(mu_);
                            auto it = nodes_.find(newdir);
                            if (it != nodes_.end()) new_role = it->second.role;
                        }
                        if (is_pkg_bucket_role(new_role) && policy_.is_hidden(in->uid, newname, newlen)) {
                            dec.synth_error = true;
                            dec.error_code = EACCES;
                            dec.unique = in->unique;
                            return dec;
                        }
                    }
                }
            }
        }

        return dec;
    }

    // Inspect an outgoing FUSE reply about to be written to /dev/fuse.
    // Returns true if `rewritten` holds a modified reply that must be sent instead of `orig`.
    bool on_reply(const uint8_t* orig, size_t orig_len, std::vector<uint8_t>& rewritten) {
        if (pending_count_.load(std::memory_order_acquire) == 0) return false;
        if (!orig || orig_len < sizeof(fuse_out_header)) return false;

        fuse_out_header out_hdr{};
        memcpy(&out_hdr, orig, sizeof(out_hdr));
        if (out_hdr.unique == 0) return false;

        PendingReq req{};
        {
            std::lock_guard<std::mutex> lock(mu_);
            auto it = pending_.find(out_hdr.unique);
            if (it == pending_.end()) return false;
            req = std::move(it->second);
            pending_.erase(it);
            pending_count_.store(static_cast<uint32_t>(pending_.size()), std::memory_order_release);
        }

        // Match stock fuse-bpf EACCES ("Permission denied") for absent-package mkdir
        // under Android/data and Android/obb when fuse-bpf is detached.
        if (req.opcode == FUSE_MKDIR && req.parent_role == NodeRole::app_data_dir && out_hdr.error == -ENOENT) {
            rewritten.assign(orig, orig + orig_len);
            reinterpret_cast<fuse_out_header*>(rewritten.data())->error = -EACCES;
            return true;
        }

        if (out_hdr.error != 0) return false;
        const uint8_t* body = orig + sizeof(fuse_out_header);
        const size_t body_len = orig_len - sizeof(fuse_out_header);

        if (req.opcode == FUSE_LOOKUP && body_len >= sizeof(fuse_entry_out)) {
            fuse_entry_out entry{};
            memcpy(&entry, body, sizeof(entry));
            if (entry.nodeid == 0) return false;

            NodeRole child_role = NodeRole::unknown;
            std::string child_pkg;
            if (req.parent_nodeid == FUSE_ROOT_ID) {
                if (req.name_lower == "android") child_role = NodeRole::android_dir;
                else if (is_all_digits(req.name_lower.data(), req.name_lower.size())) child_role = NodeRole::user_dir;
            } else if (req.parent_role == NodeRole::user_dir && req.name_lower == "android") {
                child_role = NodeRole::android_dir;
            } else if (req.parent_role == NodeRole::android_dir && req.name_lower == "media") {
                child_role = NodeRole::media_dir;
            } else if (req.parent_role == NodeRole::android_dir &&
                       (req.name_lower == "data" || req.name_lower == "obb")) {
                child_role = NodeRole::app_data_dir;
            } else if (is_pkg_bucket_role(req.parent_role)) {
                child_role = NodeRole::pkg_dir;
                child_pkg = req.name_lower;
            }

            if (child_role != NodeRole::unknown) {
                std::lock_guard<std::mutex> lock(mu_);
                record_node_locked(entry.nodeid, child_role, child_pkg, 1);
            }

            // When Tosya v12+ kernel directory guards are active, keep native fuse-bpf
            // attached on Android/data and Android/obb so stock EACCES semantics stay intact.
            // Without Tosya, detach fuse-bpf from Android/data and Android/obb parent dirs
            // so child lookups take plain FUSE (while FUSE_MKDIR replies map -ENOENT -> -EACCES).
            if (child_role == NodeRole::app_data_dir) {
                if (policy_.keep_app_data_bpf()) {
                    return false;
                }
                constexpr size_t kBaseLen = sizeof(fuse_out_header) + sizeof(fuse_entry_out);
                if (req.is_postfilter) {
                    const FuseEntryBpfOut remove_bpf{kFuseActionRemove, 0, kFuseActionRemove, 0};
                    rewritten.resize(kBaseLen + sizeof(FuseEntryBpfOut));
                    memcpy(rewritten.data(), orig, kBaseLen);
                    memcpy(rewritten.data() + kBaseLen, &remove_bpf, sizeof(remove_bpf));
                    reinterpret_cast<fuse_out_header*>(rewritten.data())->len =
                        static_cast<uint32_t>(rewritten.size());
                    return true;
                }
                if (body_len > sizeof(fuse_entry_out)) {
                    rewritten.assign(orig, orig + kBaseLen);
                    reinterpret_cast<fuse_out_header*>(rewritten.data())->len =
                        static_cast<uint32_t>(rewritten.size());
                    return true;
                }
                return false;
            }

            // Disable kernel dentry/attr caching for Android/media/<pkg> so every
            // subsequent app must query FuseDaemon with its own req->ctx.uid.
            if (child_role == NodeRole::pkg_dir) {
                rewritten.assign(orig, orig + orig_len);
                auto* out_entry = reinterpret_cast<fuse_entry_out*>(rewritten.data() + sizeof(fuse_out_header));
                out_entry->entry_valid = 0;
                out_entry->entry_valid_nsec = 0;
                out_entry->attr_valid = 0;
                out_entry->attr_valid_nsec = 0;
                return true;
            }
            return false;
        }

        if (req.opcode == FUSE_READDIR && body_len > 0) {
            rewritten.clear();
            rewritten.reserve(orig_len);
            rewritten.insert(rewritten.end(), orig, orig + sizeof(fuse_out_header));

            size_t pos = 0;
            bool modified = false;
            while (pos + FUSE_NAME_OFFSET <= body_len) {
                fuse_dirent de{};
                memcpy(&de, body + pos, FUSE_NAME_OFFSET);
                const size_t rec_size = FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET + de.namelen);
                if (rec_size == 0 || pos + rec_size > body_len) {
                    // Malformed stream; keep original untouched.
                    return false;
                }
                const char* name = reinterpret_cast<const char*>(body + pos + FUSE_NAME_OFFSET);
                if (policy_.is_hidden(req.uid, name, de.namelen)) {
                    modified = true;
                } else {
                    rewritten.insert(rewritten.end(), body + pos, body + pos + rec_size);
                }
                pos += rec_size;
            }
            if (!modified) return false;
            auto* hdr = reinterpret_cast<fuse_out_header*>(rewritten.data());
            hdr->len = static_cast<uint32_t>(rewritten.size());
            return true;
        }

        if (req.opcode == FUSE_READDIRPLUS && body_len > 0) {
            // Structural parent READDIRPLUS (ROOT / user_dir / android_dir): passively learn node IDs
            // without rewriting the reply.
            if (!is_pkg_bucket_role(req.parent_role)) {
                size_t pos = 0;
                std::vector<std::pair<uint64_t, NodeRole>> learned;
                while (pos + FUSE_NAME_OFFSET_DIRENTPLUS <= body_len) {
                    fuse_direntplus dp{};
                    memcpy(&dp, body + pos, FUSE_NAME_OFFSET_DIRENTPLUS);
                    const size_t rec_size = FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET_DIRENTPLUS + dp.dirent.namelen);
                    if (rec_size == 0 || pos + rec_size > body_len) break;
                    if (dp.entry_out.nodeid != 0) {
                        const char* name = reinterpret_cast<const char*>(body + pos + FUSE_NAME_OFFSET_DIRENTPLUS);
                        if (req.parent_nodeid == FUSE_ROOT_ID) {
                            if (eq_icase_ascii(name, dp.dirent.namelen, "Android"))
                                learned.emplace_back(dp.entry_out.nodeid, NodeRole::android_dir);
                            else if (is_all_digits(name, dp.dirent.namelen))
                                learned.emplace_back(dp.entry_out.nodeid, NodeRole::user_dir);
                        } else if (req.parent_role == NodeRole::user_dir &&
                                   eq_icase_ascii(name, dp.dirent.namelen, "Android")) {
                            learned.emplace_back(dp.entry_out.nodeid, NodeRole::android_dir);
                        } else if (req.parent_role == NodeRole::android_dir &&
                                   eq_icase_ascii(name, dp.dirent.namelen, "media")) {
                            learned.emplace_back(dp.entry_out.nodeid, NodeRole::media_dir);
                        } else if (req.parent_role == NodeRole::android_dir &&
                                   (eq_icase_ascii(name, dp.dirent.namelen, "data") ||
                                    eq_icase_ascii(name, dp.dirent.namelen, "obb"))) {
                            learned.emplace_back(dp.entry_out.nodeid, NodeRole::app_data_dir);
                        }
                    }
                    pos += rec_size;
                }
                if (!learned.empty()) {
                    std::lock_guard<std::mutex> lock(mu_);
                    for (const auto& [nid, role] : learned) {
                        record_node_locked(nid, role, "", 1);
                    }
                }
                return false;
            }

            rewritten.clear();
            rewritten.reserve(orig_len);
            rewritten.insert(rewritten.end(), orig, orig + sizeof(fuse_out_header));

            size_t pos = 0;
            bool modified = false;
            std::vector<uint64_t> dropped_nodeids;
            std::vector<std::pair<uint64_t, std::string>> kept_nodes;

            while (pos + FUSE_NAME_OFFSET_DIRENTPLUS <= body_len) {
                fuse_direntplus dp{};
                memcpy(&dp, body + pos, FUSE_NAME_OFFSET_DIRENTPLUS);
                const size_t rec_size = FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET_DIRENTPLUS + dp.dirent.namelen);
                if (rec_size == 0 || pos + rec_size > body_len) {
                    return false;
                }
                const char* name = reinterpret_cast<const char*>(body + pos + FUSE_NAME_OFFSET_DIRENTPLUS);
                const bool is_dot = (dp.dirent.namelen == 1 && name[0] == '.') ||
                                    (dp.dirent.namelen == 2 && name[0] == '.' && name[1] == '.');
                if (!is_dot && policy_.is_hidden(req.uid, name, dp.dirent.namelen)) {
                    modified = true;
                    if (dp.entry_out.nodeid != 0) dropped_nodeids.push_back(dp.entry_out.nodeid);
                } else {
                    const size_t dst = rewritten.size();
                    rewritten.insert(rewritten.end(), body + pos, body + pos + rec_size);
                    if (!is_dot && dp.entry_out.nodeid != 0) {
                        auto* out_dp = reinterpret_cast<fuse_direntplus*>(rewritten.data() + dst);
                        if (out_dp->entry_out.entry_valid != 0 || out_dp->entry_out.entry_valid_nsec != 0 ||
                            out_dp->entry_out.attr_valid != 0 || out_dp->entry_out.attr_valid_nsec != 0) {
                            out_dp->entry_out.entry_valid = 0;
                            out_dp->entry_out.entry_valid_nsec = 0;
                            out_dp->entry_out.attr_valid = 0;
                            out_dp->entry_out.attr_valid_nsec = 0;
                            modified = true;
                        }
                        kept_nodes.emplace_back(dp.entry_out.nodeid, lower_ascii(name, dp.dirent.namelen));
                    }
                }
                pos += rec_size;
            }

            if (!kept_nodes.empty() || !dropped_nodeids.empty()) {
                std::lock_guard<std::mutex> lock(mu_);
                for (const auto& [nid, pkg] : kept_nodes) {
                    record_node_locked(nid, NodeRole::pkg_dir, pkg, 1);
                }
                for (uint64_t nid : dropped_nodeids) {
                    if (pending_forgets_.size() < 4096) pending_forgets_.push_back(nid);
                }
                forget_count_.store(static_cast<uint32_t>(pending_forgets_.size()), std::memory_order_release);
            }

            if (!modified) return false;
            auto* hdr = reinterpret_cast<fuse_out_header*>(rewritten.data());
            hdr->len = static_cast<uint32_t>(rewritten.size());
            return true;
        }

        return false;
    }

private:
    void track_pending(uint64_t unique, PendingReq req) {
        std::lock_guard<std::mutex> lock(mu_);
        if (pending_.size() >= 4096) pending_.clear();
        pending_[unique] = std::move(req);
        pending_count_.store(static_cast<uint32_t>(pending_.size()), std::memory_order_release);
    }

    void record_node_locked(uint64_t nodeid, NodeRole role, const std::string& pkg, uint64_t delta) {
        auto it = nodes_.find(nodeid);
        if (it == nodes_.end()) {
            if (nodes_.size() >= 8192) {
                // Evict pkg_dir entries first; keep structural directories (user/android/media).
                for (auto p = nodes_.begin(); p != nodes_.end();) {
                    if (p->second.role == NodeRole::pkg_dir) p = nodes_.erase(p);
                    else ++p;
                }
            }
            nodes_.emplace(nodeid, NodeInfo{role, pkg, delta});
        } else {
            it->second.role = role;
            it->second.pkg_lower = pkg;
            it->second.nlookup += delta;
        }
    }

    void forget_node_locked(uint64_t nodeid, uint64_t nlookup) {
        auto it = nodes_.find(nodeid);
        if (it == nodes_.end()) return;
        if (it->second.nlookup <= nlookup) {
            nodes_.erase(it);
        } else {
            it->second.nlookup -= nlookup;
        }
    }

    PolicyPredicate policy_;
    std::mutex mu_;
    std::unordered_map<uint64_t, NodeInfo> nodes_;
    std::unordered_map<uint64_t, PendingReq> pending_;
    std::deque<uint64_t> pending_forgets_;
    std::atomic<uint32_t> pending_count_{0};
    std::atomic<uint32_t> forget_count_{0};
};

} // namespace hma_uid::media_fuse
