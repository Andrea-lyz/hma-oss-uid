// Comprehensive host Linux kernel & protocol tests for all gap fixes:
//   1. Static cBPF: getpriority + setpriority + ioprio_set (BE/IDLE/NONE/RT/invalid)
//      + [B6] ru_nvcsw voluntary context switch = 0/32 across all probes!
//   2. Enhanced USER_NOTIF uid_broker: setpriority, ioprio_set, TSYNC (single & multi-thread
//      no fail-open!), isolatedProcess UID (99012), and Tosya companion probe!
//   3. MediaProvider FUSE wire protocol + shared memfd seqlock hot-reload:
//      LOOKUP, READDIRPLUS discovery, case-insensitive hiding, entry_valid=0 anti-dcache,
//      ACCESS/GETATTR/OPENDIR/MKDIR/RENAME2 blocking, READDIRPLUS filtering + synthetic FUSE_FORGET,
//      and node eviction on FUSE_FORGET!
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/fuse.h>
#include <linux/seccomp.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "../runtime/uid_rule.hpp"
#include "../runtime/uid_policy_budget.hpp"
#include "../runtime/uid_notification.hpp"
#include "../runtime/media_scope_shm.hpp"
#include "../runtime/media_fuse_protocol.hpp"

static void check(bool ok, const char* what) {
    if (!ok) {
        fprintf(stderr, "FAIL: %s (errno=%d)\n", what, errno);
        _exit(1);
    }
}

static int call_getprio(int which, uint32_t who) {
    errno = 0;
    long r = syscall(SYS_getpriority, which, who);
    return r == -1 ? -errno : int(r);
}

static int call_setprio(int which, uint32_t who, int niceval) {
    errno = 0;
    long r = syscall(SYS_setpriority, which, who, niceval);
    return r == -1 ? -errno : int(r);
}

static int call_ioprio_set(int which, uint32_t who, uint32_t ioprio) {
    errno = 0;
    long r = syscall(SYS_ioprio_set, which, who, ioprio);
    return r == -1 ? -errno : int(r);
}

static long get_thread_nvcsw() {
    rusage ru{};
    check(getrusage(RUSAGE_THREAD, &ru) == 0, "getrusage(RUSAGE_THREAD)");
    return ru.ru_nvcsw;
}

// =========================================================================
// Test 1: Static cBPF [B6] consistency + zero vol_ctx + ioprio_set ABI
// =========================================================================
static void test_static_b6(uint32_t hidden_uid, uint32_t visible_uid) {
    pid_t child = fork();
    check(child >= 0, "fork static_b6");
    if (!child) {
        // Drop to unprivileged caller UID 10050 so setpriority/ioprio_set RT behave like Android app.
        check(setuid(10050) == 0, "setuid(10050)");
        check(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0, "NNP");

        // Baseline BEFORE installing filter: hidden_uid has active process -> getpriority>=0, setpriority=-EPERM, ioprio_set(BE)=-EPERM.
        check(call_getprio(PRIO_USER, hidden_uid) >= 0, "baseline getpriority hidden active");
        check(call_setprio(PRIO_USER, hidden_uid, -20) == -EPERM, "baseline setpriority hidden EPERM");
        check(call_ioprio_set(hma_uid::kIoprioWhoUser, hidden_uid, (2u << 13) | 4u) == -EPERM, "baseline ioprio_set BE hidden EPERM");

        // Install production make_rule on x86_64 host syscalls.
        auto rule = hma_uid::make_rule({hidden_uid}, AUDIT_ARCH_X86_64,
                                       SYS_getpriority, SECCOMP_RET_ERRNO | ESRCH,
                                       SYS_setpriority, SYS_ioprio_set);
        sock_fprog prog{static_cast<unsigned short>(rule.size()), rule.data()};
        check(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0, "install static cBPF");

        // 1) Bidirectional ABI consistency on hidden UID:
        check(call_getprio(PRIO_USER, hidden_uid) == -ESRCH, "static getpriority hidden -> ESRCH");
        check(call_setprio(PRIO_USER, hidden_uid, -20) == -ESRCH, "static setpriority(-20) hidden -> ESRCH (gpSpMismatch=0)");
        check(call_setprio(PRIO_USER, hidden_uid, 0) == -ESRCH, "static setpriority(0) hidden -> ESRCH");

        // 2) ioprio_set ABI accuracy on hidden UID:
        check(call_ioprio_set(hma_uid::kIoprioWhoUser, hidden_uid, (2u << 13) | 4u) == -ESRCH, "static ioprio_set BE -> ESRCH");
        check(call_ioprio_set(hma_uid::kIoprioWhoUser, hidden_uid, (3u << 13)) == -ESRCH, "static ioprio_set IDLE -> ESRCH");
        check(call_ioprio_set(hma_uid::kIoprioWhoUser, hidden_uid, 0u) == -ESRCH, "static ioprio_set NONE(0) -> ESRCH");
        check(call_ioprio_set(hma_uid::kIoprioWhoUser, hidden_uid, (1u << 13) | 0u) == -EPERM, "static ioprio_set RT keeps kernel EPERM");
        check(call_ioprio_set(hma_uid::kIoprioWhoUser, hidden_uid, (7u << 13)) == -EINVAL, "static ioprio_set invalid class keeps kernel EINVAL");

        // 3) Non-hidden active UID and self (who=0) remain untouched:
        check(call_getprio(PRIO_USER, 0) >= 0, "static self(who=0) getpriority preserved");
        check(call_setprio(PRIO_USER, 0, -20) == -EACCES, "static self(who=0) setpriority(-20) returns EACCES");
        check(call_getprio(PRIO_USER, visible_uid) >= 0, "static visible UID getpriority preserved");
        check(call_setprio(PRIO_USER, visible_uid, -20) == -EPERM, "static visible UID setpriority preserved");
        check(call_getprio(PRIO_PROCESS, 0) >= 0, "static PRIO_PROCESS preserved");

        // 4) [B6] ru_nvcsw check: 32 calls each for ctrl, gp_lo, gp_hi, sp_hi, AND hidden_uid!
        auto measure_32 = [&](auto fn) -> long {
            long before = get_thread_nvcsw();
            for (int i = 0; i < 32; ++i) fn();
            return get_thread_nvcsw() - before;
        };
        long d_ctrl = measure_32([&] { call_getprio(PRIO_PROCESS, 0); });
        long d_gplo = measure_32([&] { call_getprio(PRIO_USER, visible_uid); });
        long d_gphi = measure_32([&] { call_getprio(PRIO_USER, 49998); });
        long d_sphi = measure_32([&] { call_setprio(PRIO_USER, 49998, -20); });
        long d_hid_gp = measure_32([&] { call_getprio(PRIO_USER, hidden_uid); });
        long d_hid_sp = measure_32([&] { call_setprio(PRIO_USER, hidden_uid, -20); });
        printf("STATIC_B6 vol_ctx/32: ctrl=%ld gp_lo=%ld gp_hi=%ld sp_hi=%ld hid_gp=%ld hid_sp=%ld\n",
               d_ctrl, d_gplo, d_gphi, d_sphi, d_hid_gp, d_hid_sp);
        check(d_ctrl == 0 && d_gplo == 0 && d_gphi == 0 && d_sphi == 0 && d_hid_gp == 0 && d_hid_sp == 0,
              "static cBPF has 0/32 voluntary context switches across all B6 probes");
        _exit(0);
    }
    int status = 0;
    check(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0, "static_b6 child");
    puts("PASS test_static_b6");
}

// =========================================================================
// Test 2: Enhanced USER_NOTIF broker (setpriority, ioprio_set, TSYNC, isolated, Tosya probe)
// =========================================================================
static void run_broker_case(uint32_t caller_uid, uint32_t hidden_uid, uint32_t visible_uid, int mode) {
    int pair[2];
    check(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0, "socketpair");
    pid_t child = fork();
    check(child >= 0, "fork broker client");
    if (!child) {
        close(pair[0]);
        if (mode == 99) {
            // Tosya companion probe test
            bool present = hma_uid::notification::query_tosya_via_companion(pair[1]);
            check(!present, "Tosya absent on WSL host");
            close(pair[1]);
            _exit(0);
        }
        check(setuid(caller_uid) == 0, "setuid caller");
        check(hma_uid::notification::prepare(pair[1], caller_uid, {hidden_uid}), "companion prepare");
        check(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0, "NNP");
        int listener = hma_uid::notification::install(hma_uid::notification::rule({hidden_uid}));
        check(listener >= 0, "install notify filter");
        check(hma_uid::notification::send_listener(pair[1], listener) == hma_uid::notification::Delivery::acknowledged, "send listener");
        close(listener);
        close(pair[1]);

        check(call_getprio(PRIO_USER, hidden_uid) == -ESRCH, "notify getpriority hidden -> ESRCH");
        check(call_setprio(PRIO_USER, hidden_uid, -20) == -ESRCH, "notify setpriority hidden -> ESRCH");
        check(call_ioprio_set(hma_uid::kIoprioWhoUser, hidden_uid, (2u << 13) | 4u) == -ESRCH, "notify ioprio_set BE -> ESRCH");
        check(call_ioprio_set(hma_uid::kIoprioWhoUser, hidden_uid, (3u << 13)) == -ESRCH, "notify ioprio_set IDLE -> ESRCH");
        check(call_ioprio_set(hma_uid::kIoprioWhoUser, hidden_uid, 0u) == -ESRCH, "notify ioprio_set NONE(0) -> ESRCH");
        check(call_ioprio_set(hma_uid::kIoprioWhoUser, hidden_uid, (1u << 13)) == -EPERM, "notify ioprio_set RT -> EPERM");
        check(call_ioprio_set(hma_uid::kIoprioWhoUser, hidden_uid, (7u << 13)) == -EINVAL, "notify ioprio_set invalid -> EINVAL");
        check(call_getprio(PRIO_USER, 0) >= 0, "notify self(who=0) getpriority preserved");
        check(call_setprio(PRIO_USER, 0, -20) == -EACCES, "notify self(who=0) setpriority(-20) EACCES");
        check(call_getprio(PRIO_USER, visible_uid) >= 0, "notify visible UID preserved");
        check(call_setprio(PRIO_USER, visible_uid, -20) == -EPERM, "notify visible UID setpriority EPERM");

        if (mode == 1) {
            // TSYNC attack test (multi-threaded): detector installs ALLOW-all with TSYNC hoping to trigger Fail-Open!
            std::atomic<bool> ready{false}, go{false};
            std::atomic<int> sib_gp{0}, sib_sp{0}, sib_io{0};
            std::thread sibling([&] {
                ready.store(true);
                while (!go.load()) usleep(1000);
                sib_gp.store(call_getprio(PRIO_USER, hidden_uid));
                sib_sp.store(call_setprio(PRIO_USER, hidden_uid, -20));
                sib_io.store(call_ioprio_set(hma_uid::kIoprioWhoUser, hidden_uid, (2u << 13) | 4u));
            });
            while (!ready.load()) usleep(1000);
            sock_filter allow_all = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
            sock_fprog p{1, &allow_all};
            check(syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &p) == 0, "TSYNC allow_all succeeds");
            go.store(true);
            sibling.join();
            // Both main thread and sibling MUST stay hidden (NO Fail-Open!).
            check(call_getprio(PRIO_USER, hidden_uid) == -ESRCH, "main thread still hidden after TSYNC");
            check(call_setprio(PRIO_USER, hidden_uid, -20) == -ESRCH, "main thread setpriority still hidden after TSYNC");
            check(call_ioprio_set(hma_uid::kIoprioWhoUser, hidden_uid, (2u << 13) | 4u) == -ESRCH, "main thread ioprio_set still hidden after TSYNC");
            check(sib_gp.load() == -ESRCH && sib_sp.load() == -ESRCH && sib_io.load() == -ESRCH,
                  "sibling thread still hidden after TSYNC");
        }
        _exit(0);
    }
    close(pair[1]);
    int status = 0;
    pid_t reaped = -1;
    std::thread reaper([&] { reaped = waitpid(child, &status, 0); });
    hma_uid::notification::companion(pair[0]);
    close(pair[0]);
    reaper.join();
    check(reaped == child && WIFEXITED(status) && WEXITSTATUS(status) == 0, "broker client completion");
}

// =========================================================================
// Test 3: MediaProvider FUSE wire protocol + shared memfd seqlock hot-reload
// =========================================================================
static std::vector<uint8_t> make_lookup_req(uint64_t unique, uint64_t parent, uint32_t uid, const char* name) {
    const size_t nlen = strlen(name) + 1;
    std::vector<uint8_t> buf(sizeof(fuse_in_header) + nlen, 0);
    auto* hdr = reinterpret_cast<fuse_in_header*>(buf.data());
    hdr->len = static_cast<uint32_t>(buf.size());
    hdr->opcode = FUSE_LOOKUP;
    hdr->unique = unique;
    hdr->nodeid = parent;
    hdr->uid = uid;
    memcpy(buf.data() + sizeof(fuse_in_header), name, nlen);
    return buf;
}

static std::vector<uint8_t> make_lookup_reply(uint64_t unique, uint64_t nodeid) {
    std::vector<uint8_t> buf(sizeof(fuse_out_header) + sizeof(fuse_entry_out), 0);
    auto* hdr = reinterpret_cast<fuse_out_header*>(buf.data());
    hdr->len = static_cast<uint32_t>(buf.size());
    hdr->error = 0;
    hdr->unique = unique;
    auto* entry = reinterpret_cast<fuse_entry_out*>(buf.data() + sizeof(fuse_out_header));
    entry->nodeid = nodeid;
    entry->entry_valid = 999999;
    entry->entry_valid_nsec = 123456;
    entry->attr_valid = 999999;
    entry->attr_valid_nsec = 654321;
    return buf;
}

static void append_direntplus(std::vector<uint8_t>& buf, uint64_t nodeid, const char* name) {
    const uint32_t namelen = static_cast<uint32_t>(strlen(name));
    const size_t rec_size = FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET_DIRENTPLUS + namelen);
    const size_t start = buf.size();
    buf.resize(start + rec_size, 0);
    auto* dp = reinterpret_cast<fuse_direntplus*>(buf.data() + start);
    dp->entry_out.nodeid = nodeid;
    dp->entry_out.entry_valid = 999999;
    dp->entry_out.attr_valid = 999999;
    dp->dirent.ino = nodeid;
    dp->dirent.namelen = namelen;
    dp->dirent.type = 4; // DT_DIR
    memcpy(buf.data() + start + FUSE_NAME_OFFSET_DIRENTPLUS, name, namelen);
}

static void test_media_fuse_protocol() {
    using namespace hma_uid::media_shm;
    using namespace hma_uid::media_fuse;

    int memfd = static_cast<int>(syscall(__NR_memfd_create, "hma_media_test", MFD_CLOEXEC));
    check(memfd >= 0, "memfd_create");
    check(ftruncate(memfd, kShmTotalBytes) == 0, "ftruncate memfd");
    void* rw = mmap(nullptr, kShmTotalBytes, PROT_READ | PROT_WRITE, MAP_SHARED, memfd, 0);
    void* ro = mmap(nullptr, kShmTotalBytes, PROT_READ, MAP_SHARED, memfd, 0);
    close(memfd);
    check(rw != MAP_FAILED && ro != MAP_FAILED, "mmap memfd");

    write_rules_to_shm(rw, {
        CallerRules{10050, {"com.hidden.app", "com.secret.tool"}},
    });

    ShmReader reader;
    reader.attach(ro);
    struct Adapter {
        ShmReader* r;
        bool is_hidden(uint32_t u, const char* n, size_t l) const { return r->is_hidden(u, n, l); }
        bool has_rules_for(uint32_t u) const { return r->has_rules_for(u); }
    };
    FuseMediaFilter<Adapter> filter{Adapter{&reader}};
    std::vector<uint8_t> rewritten;

    // 1) Discover ROOT -> "0" (100) -> "Android" (200) -> "media" (300)
    auto req1 = make_lookup_req(1, FUSE_ROOT_ID, 10060, "0");
    check(!filter.on_request(req1.data(), req1.size()).synth_error, "lookup 0");
    auto rep1 = make_lookup_reply(1, 100);
    check(!filter.on_reply(rep1.data(), rep1.size(), rewritten), "reply 0 untouched");

    auto req2 = make_lookup_req(2, 100, 10060, "Android");
    check(!filter.on_request(req2.data(), req2.size()).synth_error, "lookup Android");
    auto rep2 = make_lookup_reply(2, 200);
    check(!filter.on_reply(rep2.data(), rep2.size(), rewritten), "reply Android untouched");

    auto req3 = make_lookup_req(3, 200, 10060, "media");
    check(!filter.on_request(req3.data(), req3.size()).synth_error, "lookup media");
    auto rep3 = make_lookup_reply(3, 300);
    check(!filter.on_reply(rep3.data(), rep3.size(), rewritten), "reply media untouched");

    // 2) Unscoped caller 10060 looks up com.hidden.app -> allowed, BUT entry_valid & attr_valid MUST be zeroed!
    auto req4 = make_lookup_req(4, 300, 10060, "com.hidden.app");
    check(!filter.on_request(req4.data(), req4.size()).synth_error, "unscoped lookup allowed");
    auto rep4 = make_lookup_reply(4, 401);
    check(filter.on_reply(rep4.data(), rep4.size(), rewritten), "pkg_dir reply rewritten to disable dcache");
    const auto* e4 = reinterpret_cast<const fuse_entry_out*>(rewritten.data() + sizeof(fuse_out_header));
    check(e4->entry_valid == 0 && e4->entry_valid_nsec == 0 && e4->attr_valid == 0 && e4->attr_valid_nsec == 0,
          "Android/media/<pkg> kernel dentry cache disabled");

    // 3) Scoped caller 10050 looks up COM.HIDDEN.APP (case-insensitive!) -> immediate ENOENT!
    auto req5 = make_lookup_req(5, 300, 10050, "COM.HIDDEN.APP");
    auto dec5 = filter.on_request(req5.data(), req5.size());
    check(dec5.synth_error && dec5.error_code == ENOENT && dec5.unique == 5, "case-insensitive lookup -> ENOENT");

    // 4) Direct FUSE_ACCESS / FUSE_GETATTR / FUSE_OPENDIR on pkg_dir node 401 by 10050 -> ENOENT!
    for (uint32_t op : {uint32_t(FUSE_ACCESS), uint32_t(FUSE_GETATTR), uint32_t(FUSE_OPENDIR)}) {
        fuse_in_header h{};
        h.len = sizeof(h); h.opcode = op; h.unique = 10 + op; h.nodeid = 401; h.uid = 10050;
        auto dec = filter.on_request(&h, sizeof(h));
        check(dec.synth_error && dec.error_code == ENOENT, "direct op on hidden pkg_dir -> ENOENT");
    }

    // 5) FUSE_MKDIR on media_dir for com.hidden.app by 10050 -> EACCES (prevents EEXIST oracle!)
    {
        const char* name = "com.hidden.app";
        std::vector<uint8_t> mk(sizeof(fuse_in_header) + sizeof(fuse_mkdir_in) + strlen(name) + 1, 0);
        auto* h = reinterpret_cast<fuse_in_header*>(mk.data());
        h->len = static_cast<uint32_t>(mk.size()); h->opcode = FUSE_MKDIR; h->unique = 70; h->nodeid = 300; h->uid = 10050;
        memcpy(mk.data() + sizeof(fuse_in_header) + sizeof(fuse_mkdir_in), name, strlen(name) + 1);
        auto dec = filter.on_request(mk.data(), mk.size());
        check(dec.synth_error && dec.error_code == EACCES, "mkdir on hidden media pkg -> EACCES");
    }

    // 6) FUSE_READDIRPLUS on media_dir for 10050: strips com.hidden.app & com.secret.tool,
    //    keeps ., .., com.visible.app (with entry_valid=0), and queues 2 synthetic FUSE_FORGETs!
    {
        fuse_in_header rd{};
        rd.len = sizeof(rd); rd.opcode = FUSE_READDIRPLUS; rd.unique = 80; rd.nodeid = 300; rd.uid = 10050;
        check(!filter.on_request(&rd, sizeof(rd)).synth_error, "readdirplus request tracked");

        std::vector<uint8_t> rep(sizeof(fuse_out_header), 0);
        append_direntplus(rep, 300, ".");
        append_direntplus(rep, 200, "..");
        append_direntplus(rep, 501, "com.visible.app");
        append_direntplus(rep, 502, "com.hidden.app");
        append_direntplus(rep, 503, "com.secret.tool");
        auto* oh = reinterpret_cast<fuse_out_header*>(rep.data());
        oh->len = static_cast<uint32_t>(rep.size()); oh->error = 0; oh->unique = 80;

        check(filter.on_reply(rep.data(), rep.size(), rewritten), "readdirplus reply filtered");
        const auto* out_h = reinterpret_cast<const fuse_out_header*>(rewritten.data());
        check(out_h->len == rewritten.size(), "rewritten out_header len matches");

        std::vector<std::string> names;
        size_t pos = sizeof(fuse_out_header);
        while (pos < rewritten.size()) {
            const auto* dp = reinterpret_cast<const fuse_direntplus*>(rewritten.data() + pos);
            std::string nm(reinterpret_cast<const char*>(rewritten.data() + pos + FUSE_NAME_OFFSET_DIRENTPLUS), dp->dirent.namelen);
            if (nm == "com.visible.app") {
                check(dp->entry_out.entry_valid == 0 && dp->entry_out.attr_valid == 0, "visible direntplus entry_valid zeroed");
            }
            names.push_back(nm);
            pos += FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET_DIRENTPLUS + dp->dirent.namelen);
        }
        check(names.size() == 3 && names[0] == "." && names[1] == ".." && names[2] == "com.visible.app",
              "readdirplus filtered out both hidden packages");

        // Verify 2 synthetic FUSE_FORGET packets emitted for dropped nodeids 502 and 503!
        uint8_t fbuf[128]{};
        std::vector<uint64_t> forgotten;
        while (size_t fn = filter.pop_synthetic_forget(fbuf, sizeof(fbuf))) {
            check(fn == sizeof(fuse_in_header) + sizeof(fuse_forget_in), "synthetic forget length");
            const auto* fh = reinterpret_cast<const fuse_in_header*>(fbuf);
            check(fh->opcode == FUSE_FORGET, "synthetic forget opcode");
            forgotten.push_back(fh->nodeid);
        }
        check(forgotten.size() == 2 && forgotten[0] == 502 && forgotten[1] == 503, "2 synthetic FUSE_FORGET emitted");
    }

    // 7) FUSE_FORGET evicts node 401 so recycled inode is never misclassified as hidden pkg_dir!
    {
        std::vector<uint8_t> fg(sizeof(fuse_in_header) + sizeof(fuse_forget_in), 0);
        auto* h = reinterpret_cast<fuse_in_header*>(fg.data());
        h->len = static_cast<uint32_t>(fg.size()); h->opcode = FUSE_FORGET; h->nodeid = 401;
        auto* b = reinterpret_cast<fuse_forget_in*>(h + 1);
        b->nlookup = 1;
        filter.on_request(fg.data(), fg.size());

        fuse_in_header ga{};
        ga.len = sizeof(ga); ga.opcode = FUSE_GETATTR; ga.unique = 99; ga.nodeid = 401; ga.uid = 10050;
        check(!filter.on_request(&ga, sizeof(ga)).synth_error, "forgotten nodeid cleanly evicted");
    }

    // 8) Hot-reload shared memory removing com.hidden.app -> 10050 immediately allowed!
    write_rules_to_shm(rw, {CallerRules{10050, {"com.secret.tool"}}});
    auto req6 = make_lookup_req(90, 300, 10050, "com.hidden.app");
    check(!filter.on_request(req6.data(), req6.size()).synth_error, "hot-reloaded shm un-hides package immediately");

    munmap(ro, kShmTotalBytes);
    munmap(rw, kShmTotalBytes);
    puts("PASS test_media_fuse_protocol");
}

// =========================================================================
// Test 4: merge_with_budget exact cBPF + converted eBPF parity for both
//         expanded static make_rule() and 29-insn notification::rule()
// =========================================================================
static uint32_t eval_cbpf(const std::vector<sock_filter>& code, const seccomp_data& data) {
    uint32_t a = 0, x = 0;
    for (size_t pc = 0; pc < code.size(); ++pc) {
        const auto op = code[pc];
        if (op.code == (BPF_RET | BPF_K)) return op.k;
        if (op.code == (BPF_LD | BPF_W | BPF_ABS)) {
            check(op.k + 4 <= sizeof(data), "cbpf load bounds");
            memcpy(&a, reinterpret_cast<const char*>(&data) + op.k, 4);
        } else if (op.code == (BPF_LD | BPF_W | BPF_IMM)) {
            a = op.k;
        } else if (op.code == (BPF_MISC | BPF_TAX)) {
            x = a;
        } else if (op.code == (BPF_ALU | BPF_AND | BPF_K)) {
            a &= op.k;
        } else if (op.code == (BPF_ALU | BPF_RSH | BPF_K)) {
            a >>= op.k;
        } else if (op.code == (BPF_ALU | BPF_RSH | BPF_X)) {
            a >>= (x & 31);
        } else if (op.code == (BPF_JMP | BPF_JA)) {
            pc += op.k;
        } else if (BPF_CLASS(op.code) == BPF_JMP) {
            bool yes = false;
            switch (BPF_OP(op.code)) {
                case BPF_JEQ: yes = a == op.k; break;
                case BPF_JGE: yes = a >= op.k; break;
                case BPF_JGT: yes = a > op.k; break;
                case BPF_JSET: yes = (a & op.k) != 0; break;
                default: check(false, "cbpf unknown jmp");
            }
            pc += yes ? op.jt : op.jf;
        } else {
            check(false, "cbpf unknown op");
        }
    }
    check(false, "cbpf unterminated");
    return 0;
}

static void test_merge_with_budget_parity() {
    // Build a realistic AOSP-shaped dual-arch (AArch64 + ARM32 compat) policy.
    std::vector<sock_filter> policy{
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_ARM, 0, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
    };
    // AArch64 whitelist covering key Android syscalls + blocked ranges
    for (uint32_t nr : {29u, 30u, 56u, 57u, 63u, 64u, 140u, 141u, 167u, 220u, 277u, 435u}) {
        policy.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
        policy.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    }
    policy.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
    policy[2].jt = static_cast<uint8_t>(policy.size() - 3);
    // ARM32 compat whitelist (~120 single-nr checks like AOSP arm_app_filter)
    policy.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)));
    for (uint32_t nr = 1; nr < 360; nr += 3) {
        policy.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
        policy.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    }
    policy.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));

    sock_fprog prog{static_cast<unsigned short>(policy.size()), policy.data()};
    const size_t orig_conv = uid_filter::detail::converted_size(policy);

    // 1) Static make_rule (1, 16, 64, 128 hidden UIDs)
    for (int count : {1, 16, 64, 128}) {
        std::vector<uint32_t> hidden;
        for (int i = 0; i < count; ++i) hidden.push_back(10011u + uint32_t(i * 3));
        auto rule = hma_uid::make_rule(hidden);
        std::vector<sock_filter> merged;
        check(uid_filter::detail::merge_with_budget(prog, rule, merged), "static merge_with_budget fits");
        check(merged.size() == policy.size(), "static merged cBPF length == original");
        check(uid_filter::detail::converted_size(merged) == orig_conv, "static merged eBPF cost == original");

        // Verify getpriority/setpriority/ioprio_set hidden vs visible vs RT vs invalid
        seccomp_data d{};
        d.arch = AUDIT_ARCH_AARCH64;
        d.nr = 141; d.args[0] = PRIO_USER; d.args[1] = hidden[0];
        check(eval_cbpf(merged, d) == (SECCOMP_RET_ERRNO | ESRCH), "merged static getpriority hidden");
        d.nr = 140; d.args[0] = PRIO_USER; d.args[1] = hidden[0]; d.args[2] = uint64_t(-20);
        check(eval_cbpf(merged, d) == (SECCOMP_RET_ERRNO | ESRCH), "merged static setpriority hidden");
        d.nr = 30; d.args[0] = hma_uid::kIoprioWhoUser; d.args[1] = hidden[0]; d.args[2] = (2u << 13) | 4u;
        check(eval_cbpf(merged, d) == (SECCOMP_RET_ERRNO | ESRCH), "merged static ioprio_set BE hidden");
        d.args[2] = (1u << 13);
        check(eval_cbpf(merged, d) == SECCOMP_RET_ALLOW, "merged static ioprio_set RT falls through");
        d.args[1] = 10099; d.args[2] = (2u << 13) | 4u;
        check(eval_cbpf(merged, d) == SECCOMP_RET_ALLOW, "merged static visible UID allowed");
        // Verify ARM32 compat policy preserved identically
        for (uint32_t nr = 0; nr < 400; ++nr) {
            seccomp_data arm{}; arm.arch = AUDIT_ARCH_ARM; arm.nr = nr;
            check(eval_cbpf(merged, arm) == eval_cbpf(policy, arm), "ARM32 compat preserved");
        }
    }

    // 2) Notification rule (29 insns, virtual AArch64 nr substitution)
    auto nrule = hma_uid::notification::rule({10011});
    nrule[1].k = AUDIT_ARCH_AARCH64;
    nrule[4].k = 220; nrule[5].k = 435; nrule[6].k = 277; nrule[7].k = 167;
    nrule[12].k = 29; nrule[20].k = 141; nrule[21].k = 140; nrule[22].k = 30;
    std::vector<sock_filter> nmerged;
    check(uid_filter::detail::merge_with_budget(prog, nrule, nmerged), "notify merge_with_budget fits");
    check(nmerged.size() == policy.size(), "notify merged cBPF length == original");
    check(uid_filter::detail::converted_size(nmerged) == orig_conv, "notify merged eBPF cost == original");
    for (uint32_t nr : {140u, 141u}) {
        seccomp_data d{}; d.arch = AUDIT_ARCH_AARCH64; d.nr = nr; d.args[0] = PRIO_USER; d.args[1] = 10011;
        check(eval_cbpf(nmerged, d) == SECCOMP_RET_USER_NOTIF, "merged notify prio -> USER_NOTIF");
    }
    {
        seccomp_data d{}; d.arch = AUDIT_ARCH_AARCH64; d.nr = 30; d.args[0] = hma_uid::kIoprioWhoUser; d.args[1] = 10011;
        check(eval_cbpf(nmerged, d) == SECCOMP_RET_USER_NOTIF, "merged notify ioprio_set -> USER_NOTIF");
    }
    puts("PASS test_merge_with_budget_parity");
}

int main() {
    check(getuid() == 0, "run gap_fixes_host_test as root inside WSL");
    int hold[2], ready[2];
    check(pipe(hold) == 0 && pipe(ready) == 0, "pipes");
    auto spawn_victim = [&](uint32_t uid) -> pid_t {
        pid_t p = fork();
        check(p >= 0, "fork victim");
        if (!p) {
            close(hold[1]); close(ready[0]);
            check(setuid(uid) == 0, "victim setuid");
            char ok = 1;
            check(write(ready[1], &ok, 1) == 1, "victim ready");
            close(ready[1]);
            char stop;
            (void)read(hold[0], &stop, 1);
            _exit(0);
        }
        return p;
    };
    pid_t victim_hidden = spawn_victim(10011);
    pid_t victim_visible = spawn_victim(10022);
    close(hold[0]); close(ready[1]);
    char ok[2]{};
    check(read(ready[0], &ok[0], 1) == 1 && read(ready[0], &ok[1], 1) == 1, "wait victims");
    close(ready[0]);

    test_static_b6(10011, 10022);
    run_broker_case(10050, 10011, 10022, 0); // standard USER_NOTIF: setpriority + ioprio_set
    puts("PASS broker_standard_setprio_ioprio");
    run_broker_case(10050, 10011, 10022, 1); // TSYNC multi-thread no fail-open!
    puts("PASS broker_tsync_no_fail_open");
    run_broker_case(99012, 10011, 10022, 0); // isolatedProcess UID 99012!
    puts("PASS broker_isolated_process_uid");
    run_broker_case(10050, 10011, 10022, 99); // Tosya companion probe!
    puts("PASS broker_tosya_probe");
    test_media_fuse_protocol();
    test_merge_with_budget_parity();

    close(hold[1]);
    int st1 = 0, st2 = 0;
    check(waitpid(victim_hidden, &st1, 0) == victim_hidden && WIFEXITED(st1) && WEXITSTATUS(st1) == 0, "victim_hidden exit");
    check(waitpid(victim_visible, &st2, 0) == victim_visible && WIFEXITED(st2) && WEXITSTATUS(st2) == 0, "victim_visible exit");
    puts("ALL GAP FIX HOST TESTS PASSED!");
    return 0;
}
