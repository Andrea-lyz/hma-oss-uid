#include "media_fuse_hook.hpp"
#include "media_fuse_protocol.hpp"
#include "media_scope_shm.hpp"
#include "uid_notification.hpp"

#include <android/dlext.h>
#include <android/log.h>
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <linux/fuse.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace {

constexpr const char* kTag = "HMA-MediaFUSE";

using ReadFn = ssize_t (*)(int, void*, size_t);
using ReadChkFn = ssize_t (*)(int, void*, size_t, size_t);
using WriteFn = ssize_t (*)(int, const void*, size_t);
using WriteChkFn = ssize_t (*)(int, const void*, size_t, size_t);
using WritevFn = ssize_t (*)(int, const struct iovec*, int);
using CloseFn = int (*)(int);
using IoctlFn = int (*)(int, int, ...);
using DlopenExtFn = void* (*)(const char*, int, const android_dlextinfo*);
using DlopenFn = void* (*)(const char*, int);

struct PolicyAdapter {
    hma_uid::media_shm::ShmReader* reader;
    bool is_hidden(uint32_t uid, const char* name, size_t len) const noexcept {
        return reader && reader->is_hidden(uid, name, len);
    }
    bool has_rules_for(uint32_t uid) const noexcept {
        return reader && reader->has_rules_for(uid);
    }
    bool keep_app_data_bpf() const noexcept {
        return reader && reader->tosya_dir_guards();
    }
};

hma_uid::media_shm::ShmReader g_shm_reader;
hma_uid::media_fuse::FuseMediaFilter<PolicyAdapter> g_filter{PolicyAdapter{&g_shm_reader}};

std::atomic<bool> g_fuse_patched{false};
std::mutex g_fd_mu;
// fd -> true (is /dev/fuse), false (non-fuse)
std::unordered_map<int, bool> g_fd_cache;

ReadFn g_orig_read = nullptr;
ReadChkFn g_orig_read_chk = nullptr;
WriteFn g_orig_write = nullptr;
WriteChkFn g_orig_write_chk = nullptr;
WritevFn g_orig_writev = nullptr;
CloseFn g_orig_close = nullptr;
IoctlFn g_orig_ioctl = nullptr;
DlopenExtFn g_orig_android_dlopen_ext = nullptr;
DlopenFn g_orig_dlopen = nullptr;

bool check_is_fuse_fd(int fd) noexcept {
    if (fd < 0) return false;
    {
        std::lock_guard<std::mutex> lock(g_fd_mu);
        auto it = g_fd_cache.find(fd);
        if (it != g_fd_cache.end()) return it->second;
    }
    char link_path[64];
    char target[128]{};
    snprintf(link_path, sizeof(link_path), "/proc/self/fd/%d", fd);
    const ssize_t n = readlink(link_path, target, sizeof(target) - 1);
    const bool is_fuse = (n == 9 && memcmp(target, "/dev/fuse", 9) == 0);
    {
        std::lock_guard<std::mutex> lock(g_fd_mu);
        if (g_fd_cache.size() > 1024) g_fd_cache.clear();
        g_fd_cache[fd] = is_fuse;
    }
    return is_fuse;
}

void mark_fuse_fd(int fd) noexcept {
    if (fd < 0) return;
    std::lock_guard<std::mutex> lock(g_fd_mu);
    if (g_fd_cache.size() > 1024) g_fd_cache.clear();
    g_fd_cache[fd] = true;
}

void forget_fd(int fd) noexcept {
    if (fd < 0) return;
    std::lock_guard<std::mutex> lock(g_fd_mu);
    g_fd_cache.erase(fd);
}

void reply_fuse_error(int fd, uint64_t unique, int32_t positive_errno) noexcept {
    fuse_out_header out{};
    out.len = sizeof(out);
    out.error = -positive_errno;
    out.unique = unique;
    WriteFn w = g_orig_write ? g_orig_write : ::write;
    ssize_t rc;
    do { rc = w(fd, &out, sizeof(out)); } while (rc < 0 && errno == EINTR);
}

ssize_t hooked_read(int fd, void* buf, size_t count) {
    ReadFn r = g_orig_read ? g_orig_read : ::read;
    if (!g_shm_reader.attached() || !check_is_fuse_fd(fd)) {
        return r(fd, buf, count);
    }

    if (const size_t synth = g_filter.pop_synthetic_forget(buf, count); synth > 0) {
        return static_cast<ssize_t>(synth);
    }

    for (;;) {
        const ssize_t n = r(fd, buf, count);
        if (n <= 0) return n;
        const auto dec = g_filter.on_request(buf, static_cast<size_t>(n));
        if (!dec.synth_error) return n;
        reply_fuse_error(fd, dec.unique, dec.error_code);
        if (const size_t synth = g_filter.pop_synthetic_forget(buf, count); synth > 0) {
            return static_cast<ssize_t>(synth);
        }
    }
}

ssize_t hooked_read_chk(int fd, void* buf, size_t count, size_t buf_size) {
    auto do_read = [&]() -> ssize_t {
        if (g_orig_read_chk) return g_orig_read_chk(fd, buf, count, buf_size);
        ReadFn r = g_orig_read ? g_orig_read : ::read;
        return r(fd, buf, count);
    };
    if (!g_shm_reader.attached() || !check_is_fuse_fd(fd)) {
        return do_read();
    }
    const size_t safe_cap = count <= buf_size ? count : buf_size;
    if (const size_t synth = g_filter.pop_synthetic_forget(buf, safe_cap); synth > 0) {
        return static_cast<ssize_t>(synth);
    }
    for (;;) {
        const ssize_t n = do_read();
        if (n <= 0) return n;
        const auto dec = g_filter.on_request(buf, static_cast<size_t>(n));
        if (!dec.synth_error) return n;
        reply_fuse_error(fd, dec.unique, dec.error_code);
        if (const size_t synth = g_filter.pop_synthetic_forget(buf, safe_cap); synth > 0) {
            return static_cast<ssize_t>(synth);
        }
    }
}

ssize_t hooked_writev(int fd, const struct iovec* iov, int iovcnt) {
    WritevFn wv = g_orig_writev ? g_orig_writev : ::writev;
    if (!g_shm_reader.attached() || !iov || iovcnt <= 0 || !check_is_fuse_fd(fd)) {
        return wv(fd, iov, iovcnt);
    }

    size_t total = 0;
    for (int i = 0; i < iovcnt; ++i) total += iov[i].iov_len;
    if (total < sizeof(fuse_out_header) || total > 131072u) {
        return wv(fd, iov, iovcnt);
    }

    // Fast path: if only one iovec, inspect directly without copying unless rewritten.
    std::vector<uint8_t> linear;
    const uint8_t* ptr = nullptr;
    if (iovcnt == 1) {
        ptr = static_cast<const uint8_t*>(iov[0].iov_base);
    } else {
        linear.resize(total);
        size_t off = 0;
        for (int i = 0; i < iovcnt; ++i) {
            if (iov[i].iov_len > 0 && iov[i].iov_base) {
                memcpy(linear.data() + off, iov[i].iov_base, iov[i].iov_len);
                off += iov[i].iov_len;
            }
        }
        ptr = linear.data();
    }

    std::vector<uint8_t> rewritten;
    if (!g_filter.on_reply(ptr, total, rewritten)) {
        return wv(fd, iov, iovcnt);
    }

    iovec mod{rewritten.data(), rewritten.size()};
    const ssize_t rc = wv(fd, &mod, 1);
    // libfuse expects the return value to match the original byte count it asked to write.
    return (rc == static_cast<ssize_t>(rewritten.size())) ? static_cast<ssize_t>(total) : rc;
}

ssize_t hooked_write(int fd, const void* buf, size_t count) {
    WriteFn w = g_orig_write ? g_orig_write : ::write;
    if (!g_shm_reader.attached() || !buf || count < sizeof(fuse_out_header) || count > 131072u || !check_is_fuse_fd(fd)) {
        return w(fd, buf, count);
    }
    std::vector<uint8_t> rewritten;
    if (!g_filter.on_reply(static_cast<const uint8_t*>(buf), count, rewritten)) {
        return w(fd, buf, count);
    }
    const ssize_t rc = w(fd, rewritten.data(), rewritten.size());
    return (rc == static_cast<ssize_t>(rewritten.size())) ? static_cast<ssize_t>(count) : rc;
}

ssize_t hooked_write_chk(int fd, const void* buf, size_t count, size_t buf_size) {
    auto do_write = [&](const void* ptr, size_t len, size_t cap) -> ssize_t {
        if (g_orig_write_chk) return g_orig_write_chk(fd, ptr, len, cap);
        WriteFn w = g_orig_write ? g_orig_write : ::write;
        return w(fd, ptr, len);
    };
    if (!g_shm_reader.attached() || !buf || count < sizeof(fuse_out_header) || count > 131072u || !check_is_fuse_fd(fd)) {
        return do_write(buf, count, buf_size);
    }
    std::vector<uint8_t> rewritten;
    if (!g_filter.on_reply(static_cast<const uint8_t*>(buf), count, rewritten)) {
        return do_write(buf, count, buf_size);
    }
    const ssize_t rc = do_write(rewritten.data(), rewritten.size(), rewritten.size());
    return (rc == static_cast<ssize_t>(rewritten.size())) ? static_cast<ssize_t>(count) : rc;
}

int hooked_close(int fd) {
    forget_fd(fd);
    CloseFn c = g_orig_close ? g_orig_close : ::close;
    return c(fd);
}

int hooked_ioctl(int fd, int request, ...) {
    va_list ap;
    va_start(ap, request);
    void* arg = va_arg(ap, void*);
    va_end(ap);
    const int rc = g_orig_ioctl ? g_orig_ioctl(fd, request, arg) : ::ioctl(fd, request, arg);
#ifdef FUSE_DEV_IOC_CLONE
    if (rc == 0 && static_cast<unsigned long>(request) == static_cast<unsigned long>(FUSE_DEV_IOC_CLONE)) {
        mark_fuse_fd(fd);
    }
#endif
    return rc;
}

// Self-contained ELF64 GOT/PLT patcher restricted strictly to libfuse_jni.so.
struct GotTarget {
    const char* name;
    void* replacement;
    void** original_out;
};

bool replace_got_slot(void** slot, void* replacement, void** original_out) noexcept {
    if (!slot || !replacement) return false;
    void* current = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (current == replacement) return false; // already patched
    const long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) return false;
    const uintptr_t addr = reinterpret_cast<uintptr_t>(slot);
    const uintptr_t page = addr & ~(static_cast<uintptr_t>(page_size) - 1u);
    if (mprotect(reinterpret_cast<void*>(page), static_cast<size_t>(page_size), PROT_READ | PROT_WRITE) != 0) {
        return false;
    }
    if (original_out && *original_out == nullptr && current != replacement) {
        *original_out = current;
    }
    __atomic_store_n(slot, replacement, __ATOMIC_RELEASE);
    mprotect(reinterpret_cast<void*>(page), static_cast<size_t>(page_size), PROT_READ);
    return true;
}

int patch_elf_got(struct dl_phdr_info* info, GotTarget* targets, size_t target_count) noexcept {
    const ElfW(Addr) base = info->dlpi_addr;
    const ElfW(Dyn)* dyn = nullptr;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dyn = reinterpret_cast<const ElfW(Dyn)*>(base + info->dlpi_phdr[i].p_vaddr);
            break;
        }
    }
    if (!dyn) return 0;

    const ElfW(Sym)* symtab = nullptr;
    const char* strtab = nullptr;
    const ElfW(Rela)* jmprel = nullptr;
    size_t jmprel_sz = 0;
    const ElfW(Rela)* rela = nullptr;
    size_t rela_sz = 0;

    for (const ElfW(Dyn)* d = dyn; d->d_tag != DT_NULL; ++d) {
        switch (d->d_tag) {
            case DT_SYMTAB: symtab = reinterpret_cast<const ElfW(Sym)*>(base + d->d_un.d_ptr); break;
            case DT_STRTAB: strtab = reinterpret_cast<const char*>(base + d->d_un.d_ptr); break;
            case DT_JMPREL: jmprel = reinterpret_cast<const ElfW(Rela)*>(base + d->d_un.d_ptr); break;
            case DT_PLTRELSZ: jmprel_sz = d->d_un.d_val; break;
            case DT_RELA: rela = reinterpret_cast<const ElfW(Rela)*>(base + d->d_un.d_ptr); break;
            case DT_RELASZ: rela_sz = d->d_un.d_val; break;
            default: break;
        }
    }
    if (!symtab || !strtab) return 0;

    int patched = 0;
    auto scan_table = [&](const ElfW(Rela)* table, size_t bytes) {
        if (!table || bytes == 0) return;
        const size_t count = bytes / sizeof(ElfW(Rela));
        for (size_t i = 0; i < count; ++i) {
            const uint32_t sym_idx = ELF64_R_SYM(table[i].r_info);
            const uint32_t rtype = ELF64_R_TYPE(table[i].r_info);
#if defined(__aarch64__)
            if (rtype != R_AARCH64_JUMP_SLOT && rtype != R_AARCH64_GLOB_DAT) continue;
#endif
            const char* name = strtab + symtab[sym_idx].st_name;
            for (size_t ti = 0; ti < target_count; ++ti) {
                if (strcmp(name, targets[ti].name) == 0) {
                    auto** slot = reinterpret_cast<void**>(base + table[i].r_offset);
                    if (replace_got_slot(slot, targets[ti].replacement, targets[ti].original_out)) {
                        ++patched;
                    }
                    break;
                }
            }
        }
    };

    scan_table(jmprel, jmprel_sz);
    scan_table(rela, rela_sz);
    return patched;
}

struct FusePatchResult {
    int libfuse_patched = 0;
    int libfuse_jni_patched = 0;
};

int patch_libfuse_callback(struct dl_phdr_info* info, size_t, void* data) {
    if (!info || !info->dlpi_name) return 0;
    const bool is_libfuse = strstr(info->dlpi_name, "libfuse.so") != nullptr;
    const bool is_libfuse_jni = strstr(info->dlpi_name, "libfuse_jni.so") != nullptr;
    if (!is_libfuse && !is_libfuse_jni) return 0;

    GotTarget targets[] = {
        {"read", reinterpret_cast<void*>(hooked_read), reinterpret_cast<void**>(&g_orig_read)},
        {"__read_chk", reinterpret_cast<void*>(hooked_read_chk), reinterpret_cast<void**>(&g_orig_read_chk)},
        {"writev", reinterpret_cast<void*>(hooked_writev), reinterpret_cast<void**>(&g_orig_writev)},
        {"write", reinterpret_cast<void*>(hooked_write), reinterpret_cast<void**>(&g_orig_write)},
        {"__write_chk", reinterpret_cast<void*>(hooked_write_chk), reinterpret_cast<void**>(&g_orig_write_chk)},
        {"close", reinterpret_cast<void*>(hooked_close), reinterpret_cast<void**>(&g_orig_close)},
        {"ioctl", reinterpret_cast<void*>(hooked_ioctl), reinterpret_cast<void**>(&g_orig_ioctl)},
    };
    const int n = patch_elf_got(info, targets, sizeof(targets) / sizeof(targets[0]));
    auto* res = static_cast<FusePatchResult*>(data);
    if (is_libfuse) res->libfuse_patched += n;
    if (is_libfuse_jni) res->libfuse_jni_patched += n;
    // Continue iterating so BOTH libfuse.so and libfuse_jni.so are patched.
    return 0;
}

void try_patch_libfuse() noexcept {
    FusePatchResult res{};
    dl_iterate_phdr(patch_libfuse_callback, &res);
    const int total = res.libfuse_patched + res.libfuse_jni_patched;
    if (total > 0) {
        g_fuse_patched.store(true, std::memory_order_release);
        __android_log_print(ANDROID_LOG_INFO, kTag,
            "Patched FUSE GOT/PLT slots: libfuse.so=%d libfuse_jni.so=%d",
            res.libfuse_patched, res.libfuse_jni_patched);
    }
}

void* hooked_android_dlopen_ext(const char* filename, int flag, const android_dlextinfo* extinfo) {
    void* handle = g_orig_android_dlopen_ext
        ? g_orig_android_dlopen_ext(filename, flag, extinfo)
        : nullptr;
    if (handle && filename && strstr(filename, "libfuse")) {
        try_patch_libfuse();
    }
    return handle;
}

void* hooked_dlopen(const char* filename, int flag) {
    void* handle = g_orig_dlopen ? g_orig_dlopen(filename, flag) : nullptr;
    if (handle && filename && strstr(filename, "libfuse")) {
        try_patch_libfuse();
    }
    return handle;
}

bool find_lib_in_maps(const char* needle, dev_t& dev_out, ino_t& ino_out) noexcept {
    FILE* f = fopen("/proc/self/maps", "re");
    if (!f) return false;
    char line[1024];
    bool found = false;
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, needle)) continue;
        unsigned int maj = 0, min = 0;
        unsigned long long ino = 0;
        if (sscanf(line, "%*x-%*x %*4s %*x %x:%x %llu", &maj, &min, &ino) == 3 && ino != 0) {
            dev_out = makedev(maj, min);
            ino_out = static_cast<ino_t>(ino);
            found = true;
            break;
        }
    }
    fclose(f);
    return found;
}

int patch_nativeloader_direct_cb(struct dl_phdr_info* info, size_t, void* data) {
    if (!info || !info->dlpi_name || !strstr(info->dlpi_name, "libnativeloader.so")) return 0;
    GotTarget targets[] = {
        {"android_dlopen_ext", reinterpret_cast<void*>(hooked_android_dlopen_ext),
            reinterpret_cast<void**>(&g_orig_android_dlopen_ext)},
        {"dlopen", reinterpret_cast<void*>(hooked_dlopen),
            reinterpret_cast<void**>(&g_orig_dlopen)},
    };
    *static_cast<int*>(data) += patch_elf_got(info, targets, sizeof(targets) / sizeof(targets[0]));
    return 0;
}

} // namespace

bool HmaMediaFuseHook::isMediaProviderPackage(const char* package_name) noexcept {
    if (!package_name) return false;
    return strcmp(package_name, "com.android.providers.media.module") == 0 ||
           strcmp(package_name, "com.google.android.providers.media.module") == 0 ||
           strcmp(package_name, "com.android.providers.media") == 0;
}

void HmaMediaFuseHook::prepare(zygisk::Api* api, const char* package_name) noexcept {
    if (active_ || !api || !isMediaProviderPackage(package_name)) return;
    try {
        // Create the memfd inside zygote (zygote_tmpfs label) and send it to the
        // root companion — the reverse direction is rejected by SELinux on KernelSU
        // because zygote cannot receive an O_RDWR fd labeled u:r:ksu:s0.
        int memfd = static_cast<int>(syscall(__NR_memfd_create, "hma_media", MFD_CLOEXEC));
        if (memfd < 0) {
            __android_log_print(ANDROID_LOG_WARN, kTag, "memfd_create failed errno=%d", errno);
            return;
        }
        if (ftruncate(memfd, static_cast<off_t>(hma_uid::media_shm::kShmTotalBytes)) != 0) {
            __android_log_print(ANDROID_LOG_WARN, kTag, "ftruncate memfd failed errno=%d", errno);
            close(memfd);
            return;
        }
        void* mapping = mmap(nullptr, hma_uid::media_shm::kShmTotalBytes, PROT_READ, MAP_SHARED, memfd, 0);
        if (mapping == MAP_FAILED) {
            __android_log_print(ANDROID_LOG_WARN, kTag, "mmap shm failed errno=%d", errno);
            close(memfd);
            return;
        }

        int sock = api->connectCompanion();
        if (sock < 0) {
            __android_log_print(ANDROID_LOG_WARN, kTag, "connectCompanion failed for %s", package_name);
            close(memfd);
            munmap(mapping, hma_uid::media_shm::kShmTotalBytes);
            return;
        }

        hma_uid::notification::Hello hello{
            hma_uid::notification::kVersionMediaShm,
            static_cast<uint32_t>(getpid()),
            static_cast<uint32_t>(gettid()),
            0u,
            0u,
        };
        const bool sent_hello = hma_uid::notification::transfer(sock, &hello, sizeof(hello), true);
        const bool sent_fd = sent_hello && hma_uid::media_shm::send_shm_fd(sock, memfd);
        close(memfd); // Zero open shm FD left before postAppSpecialize.

        char ready = 0;
        const bool companion_ready = sent_fd && hma_uid::media_shm::recv_one_byte(sock, ready) && ready == 'R';
        if (!companion_ready) {
            __android_log_print(ANDROID_LOG_WARN, kTag,
                "companion handshake failed for %s (hello=%d fd=%d ready=%d)",
                package_name, int(sent_hello), int(sent_fd), int(ready));
            close(sock);
            munmap(mapping, hma_uid::media_shm::kShmTotalBytes);
            return;
        }

        g_shm_reader.attach(mapping);

        // Primary path: hook android_dlopen_ext in libnativeloader.so via Zygisk PLT hook
        // using exact /proc/self/maps dev/ino (APEX mounts can differ from stat()).
        dev_t nl_dev = 0;
        ino_t nl_ino = 0;
        if (find_lib_in_maps("/libnativeloader.so", nl_dev, nl_ino)) {
            api->pltHookRegister(nl_dev, nl_ino, "android_dlopen_ext",
                reinterpret_cast<void*>(hooked_android_dlopen_ext),
                reinterpret_cast<void**>(&g_orig_android_dlopen_ext));
            const bool committed = api->pltHookCommit();
            if (committed && g_orig_android_dlopen_ext) {
                active_ = true;
                __android_log_print(ANDROID_LOG_INFO, kTag,
                    "Armed Zygisk PLT hook on libnativeloader.so for %s", package_name);
            }
        }

        // Fallback path: direct ELF64 GOT/PLT patch on libnativeloader.so if Zygisk PLT hook skipped APEX.
        if (!active_) {
            int direct_patched = 0;
            dl_iterate_phdr(patch_nativeloader_direct_cb, &direct_patched);
            if (direct_patched > 0 && (g_orig_android_dlopen_ext || g_orig_dlopen)) {
                active_ = true;
                __android_log_print(ANDROID_LOG_INFO, kTag,
                    "Armed direct GOT/PLT hook (%d) on libnativeloader.so for %s", direct_patched, package_name);
            }
        }

        hma_uid::media_shm::send_one_byte(sock, active_ ? 'A' : 'X');
        close(sock);

        if (!active_) {
            __android_log_print(ANDROID_LOG_WARN, kTag,
                "Failed to arm libnativeloader hook for %s; releasing shm", package_name);
            munmap(mapping, hma_uid::media_shm::kShmTotalBytes);
            g_shm_reader.attach(nullptr);
        }
    } catch (...) {
        active_ = false;
    }
}

void HmaMediaFuseHook::postSpecialize() noexcept {
    if (active_) {
        try_patch_libfuse();
    }
}
