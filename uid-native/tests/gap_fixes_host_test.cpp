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
#include "../runtime/tosya_detect.hpp"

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
        bool keep_app_data_bpf() const { return r->tosya_dir_guards(); }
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

    // 8) Android/data (310) and Android/obb (320) buckets via lookup + structural READDIRPLUS
    {
        auto req_d = make_lookup_req(100, 200, 10060, "data");
        check(!filter.on_request(req_d.data(), req_d.size()).synth_error, "lookup Android/data");
        auto rep_d = make_lookup_reply(100, 310);
        check(!filter.on_reply(rep_d.data(), rep_d.size(), rewritten), "reply Android/data untouched");

        auto req_o = make_lookup_req(101, 200, 10060, "obb");
        check(!filter.on_request(req_o.data(), req_o.size()).synth_error, "lookup Android/obb");
        auto rep_o = make_lookup_reply(101, 320);
        check(!filter.on_reply(rep_o.data(), rep_o.size(), rewritten), "reply Android/obb untouched");

        // Also verify structural learning of "data" (330) and "obb" (340) via READDIRPLUS on "Android" (200)
        fuse_in_header arp{};
        arp.len = sizeof(arp); arp.opcode = FUSE_READDIRPLUS; arp.unique = 102; arp.nodeid = 200; arp.uid = 10060;
        check(!filter.on_request(&arp, sizeof(arp)).synth_error, "android readdirplus tracked");
        std::vector<uint8_t> arep(sizeof(fuse_out_header), 0);
        append_direntplus(arep, 200, ".");
        append_direntplus(arep, 100, "..");
        append_direntplus(arep, 330, "Data");
        append_direntplus(arep, 340, "OBB");
        auto* aoh = reinterpret_cast<fuse_out_header*>(arep.data());
        aoh->len = static_cast<uint32_t>(arep.size()); aoh->error = 0; aoh->unique = 102;
        check(!filter.on_reply(arep.data(), arep.size(), rewritten), "android readdirplus reply untouched");

        uint64_t next_unique = 110;
        for (uint64_t bucket_nid : {uint64_t(310), uint64_t(320), uint64_t(330), uint64_t(340)}) {
            // Unscoped caller lookup succeeds but disables kernel dcache.
            auto u_req = make_lookup_req(next_unique, bucket_nid, 10060, "com.hidden.app");
            check(!filter.on_request(u_req.data(), u_req.size()).synth_error, "unscoped bucket lookup allowed");
            auto u_rep = make_lookup_reply(next_unique, 600 + bucket_nid);
            check(filter.on_reply(u_rep.data(), u_rep.size(), rewritten), "bucket pkg_dir disables dcache");
            const auto* ue = reinterpret_cast<const fuse_entry_out*>(rewritten.data() + sizeof(fuse_out_header));
            check(ue->entry_valid == 0 && ue->entry_valid_nsec == 0 && ue->attr_valid == 0 && ue->attr_valid_nsec == 0,
                  "bucket pkg_dir zeroed timeouts");
            ++next_unique;

            // Scoped caller case-insensitive lookup -> ENOENT.
            auto s_req = make_lookup_req(next_unique++, bucket_nid, 10050, "COM.HIDDEN.APP");
            auto s_dec = filter.on_request(s_req.data(), s_req.size());
            check(s_dec.synth_error && s_dec.error_code == ENOENT, "scoped bucket lookup -> ENOENT");

            // FUSE_MKDIR hidden -> EACCES (matches stock fuse-bpf baseline); non-hidden -> passthrough (tracked for -ENOENT -> -EACCES rewrite).
            const char* hname = "com.hidden.app";
            std::vector<uint8_t> mk_h(sizeof(fuse_in_header) + sizeof(fuse_mkdir_in) + strlen(hname) + 1, 0);
            auto* mkh = reinterpret_cast<fuse_in_header*>(mk_h.data());
            mkh->len = static_cast<uint32_t>(mk_h.size()); mkh->opcode = FUSE_MKDIR; mkh->unique = next_unique++; mkh->nodeid = bucket_nid; mkh->uid = 10050;
            memcpy(mk_h.data() + sizeof(fuse_in_header) + sizeof(fuse_mkdir_in), hname, strlen(hname) + 1);
            auto mk_h_dec = filter.on_request(mk_h.data(), mk_h.size());
            check(mk_h_dec.synth_error && mk_h_dec.error_code == EACCES, "bucket mkdir hidden -> EACCES");

            const char* vname = "com.visible.app";
            const uint64_t mk_v_unique = next_unique++;
            std::vector<uint8_t> mk_v(sizeof(fuse_in_header) + sizeof(fuse_mkdir_in) + strlen(vname) + 1, 0);
            auto* mkv = reinterpret_cast<fuse_in_header*>(mk_v.data());
            mkv->len = static_cast<uint32_t>(mk_v.size()); mkv->opcode = FUSE_MKDIR; mkv->unique = mk_v_unique; mkv->nodeid = bucket_nid; mkv->uid = 10050;
            memcpy(mk_v.data() + sizeof(fuse_in_header) + sizeof(fuse_mkdir_in), vname, strlen(vname) + 1);
            check(!filter.on_request(mk_v.data(), mk_v.size()).synth_error, "bucket mkdir visible passes through");
            {
                // Absent-package -ENOENT reply from MediaProvider is rewritten to -EACCES.
                fuse_out_header enoent_rep{sizeof(fuse_out_header), -ENOENT, mk_v_unique};
                check(filter.on_reply(reinterpret_cast<const uint8_t*>(&enoent_rep), sizeof(enoent_rep), rewritten),
                      "bucket mkdir absent -ENOENT rewritten");
                check(rewritten.size() == sizeof(fuse_out_header) &&
                      reinterpret_cast<const fuse_out_header*>(rewritten.data())->error == -EACCES,
                      "bucket mkdir absent -ENOENT -> -EACCES");
            }
            // Owner mkdir returning 0 or -EEXIST stays untouched.
            for (int32_t owner_err : {int32_t(0), int32_t(-EEXIST)}) {
                const uint64_t own_u = next_unique++;
                mkv->unique = own_u;
                check(!filter.on_request(mk_v.data(), mk_v.size()).synth_error, "owner mkdir passes through");
                fuse_out_header orep{sizeof(fuse_out_header), owner_err, own_u};
                check(!filter.on_reply(reinterpret_cast<const uint8_t*>(&orep), sizeof(orep), rewritten),
                      "owner mkdir reply untouched");
            }

            if (bucket_nid == 310 || bucket_nid == 320) {
                // FUSE_CREATE -> EACCES
                std::vector<uint8_t> cr(sizeof(fuse_in_header) + sizeof(fuse_create_in) + strlen(hname) + 1, 0);
                auto* crh = reinterpret_cast<fuse_in_header*>(cr.data());
                crh->len = static_cast<uint32_t>(cr.size()); crh->opcode = FUSE_CREATE; crh->unique = next_unique++; crh->nodeid = bucket_nid; crh->uid = 10050;
                memcpy(cr.data() + sizeof(fuse_in_header) + sizeof(fuse_create_in), hname, strlen(hname) + 1);
                auto cr_dec = filter.on_request(cr.data(), cr.size());
                check(cr_dec.synth_error && cr_dec.error_code == EACCES, "bucket create hidden -> EACCES");

                // FUSE_SYMLINK -> EACCES (<name>\0<target>\0)
                const char* target = "/tmp/x";
                std::vector<uint8_t> sy(sizeof(fuse_in_header) + strlen(hname) + 1 + strlen(target) + 1, 0);
                auto* syh = reinterpret_cast<fuse_in_header*>(sy.data());
                syh->len = static_cast<uint32_t>(sy.size()); syh->opcode = FUSE_SYMLINK; syh->unique = next_unique++; syh->nodeid = bucket_nid; syh->uid = 10050;
                memcpy(sy.data() + sizeof(fuse_in_header), hname, strlen(hname) + 1);
                memcpy(sy.data() + sizeof(fuse_in_header) + strlen(hname) + 1, target, strlen(target) + 1);
                auto sy_dec = filter.on_request(sy.data(), sy.size());
                check(sy_dec.synth_error && sy_dec.error_code == EACCES, "bucket symlink hidden -> EACCES");

                // FUSE_LINK -> EACCES (fuse_link_in + <newname>\0)
                std::vector<uint8_t> lk(sizeof(fuse_in_header) + sizeof(fuse_link_in) + strlen(hname) + 1, 0);
                auto* lkh = reinterpret_cast<fuse_in_header*>(lk.data());
                lkh->len = static_cast<uint32_t>(lk.size()); lkh->opcode = FUSE_LINK; lkh->unique = next_unique++; lkh->nodeid = bucket_nid; lkh->uid = 10050;
                memcpy(lk.data() + sizeof(fuse_in_header) + sizeof(fuse_link_in), hname, strlen(hname) + 1);
                auto lk_dec = filter.on_request(lk.data(), lk.size());
                check(lk_dec.synth_error && lk_dec.error_code == EACCES, "bucket link hidden -> EACCES");

                // FUSE_UNLINK & FUSE_RMDIR -> ENOENT
                for (uint32_t rmop : {uint32_t(FUSE_UNLINK), uint32_t(FUSE_RMDIR)}) {
                    std::vector<uint8_t> rm(sizeof(fuse_in_header) + strlen(hname) + 1, 0);
                    auto* rmh = reinterpret_cast<fuse_in_header*>(rm.data());
                    rmh->len = static_cast<uint32_t>(rm.size()); rmh->opcode = rmop; rmh->unique = next_unique++; rmh->nodeid = bucket_nid; rmh->uid = 10050;
                    memcpy(rm.data() + sizeof(fuse_in_header), hname, strlen(hname) + 1);
                    auto rm_dec = filter.on_request(rm.data(), rm.size());
                    check(rm_dec.synth_error && rm_dec.error_code == ENOENT, "bucket unlink/rmdir hidden -> ENOENT");
                }
            }
        }

        // FUSE_RENAME2 destination: Android/data (310) -> EACCES, Android/media (300) -> EACCES
        {
            const char* oldn = "src.tmp";
            const char* newn = "com.hidden.app";
            for (const auto& [dst_nid, expected_err] : {std::pair<uint64_t, int32_t>{310, EACCES}, {300, EACCES}}) {
                std::vector<uint8_t> rn(sizeof(fuse_in_header) + sizeof(fuse_rename2_in) + strlen(oldn) + 1 + strlen(newn) + 1, 0);
                auto* rh = reinterpret_cast<fuse_in_header*>(rn.data());
                rh->len = static_cast<uint32_t>(rn.size()); rh->opcode = FUSE_RENAME2; rh->unique = next_unique++; rh->nodeid = 999; rh->uid = 10050;
                uint64_t newdir = dst_nid;
                memcpy(rn.data() + sizeof(fuse_in_header), &newdir, sizeof(newdir));
                memcpy(rn.data() + sizeof(fuse_in_header) + sizeof(fuse_rename2_in), oldn, strlen(oldn) + 1);
                memcpy(rn.data() + sizeof(fuse_in_header) + sizeof(fuse_rename2_in) + strlen(oldn) + 1, newn, strlen(newn) + 1);
                auto rdec = filter.on_request(rn.data(), rn.size());
                check(rdec.synth_error && rdec.error_code == expected_err, "rename2 dst errno matches bucket baseline");
            }
        }

        // FUSE_READDIRPLUS on Android/data (310): strips hidden packages, zeroes kept timeouts, emits FUSE_FORGET.
        fuse_in_header drd{};
        drd.len = sizeof(drd); drd.opcode = FUSE_READDIRPLUS; drd.unique = 190; drd.nodeid = 310; drd.uid = 10050;
        check(!filter.on_request(&drd, sizeof(drd)).synth_error, "data readdirplus tracked");
        std::vector<uint8_t> drep(sizeof(fuse_out_header), 0);
        append_direntplus(drep, 310, ".");
        append_direntplus(drep, 200, "..");
        append_direntplus(drep, 701, "com.visible.app");
        append_direntplus(drep, 702, "com.hidden.app");
        auto* doh = reinterpret_cast<fuse_out_header*>(drep.data());
        doh->len = static_cast<uint32_t>(drep.size()); doh->error = 0; doh->unique = 190;
        check(filter.on_reply(drep.data(), drep.size(), rewritten), "data readdirplus filtered");
        std::vector<std::string> dnames;
        size_t dpos = sizeof(fuse_out_header);
        while (dpos < rewritten.size()) {
            const auto* dp = reinterpret_cast<const fuse_direntplus*>(rewritten.data() + dpos);
            std::string nm(reinterpret_cast<const char*>(rewritten.data() + dpos + FUSE_NAME_OFFSET_DIRENTPLUS), dp->dirent.namelen);
            if (nm == "com.visible.app") {
                check(dp->entry_out.entry_valid == 0 && dp->entry_out.attr_valid == 0, "data visible entry_valid zeroed");
            }
            dnames.push_back(nm);
            dpos += FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET_DIRENTPLUS + dp->dirent.namelen);
        }
        check(dnames.size() == 3 && dnames[2] == "com.visible.app", "data readdirplus stripped hidden pkg");
        uint8_t dfbuf[128]{};
        size_t dfn = filter.pop_synthetic_forget(dfbuf, sizeof(dfbuf));
        check(dfn == sizeof(fuse_in_header) + sizeof(fuse_forget_in), "data synthetic forget emitted");
        const auto* dfh = reinterpret_cast<const fuse_in_header*>(dfbuf);
        check(dfh->opcode == FUSE_FORGET && dfh->nodeid == 702, "data synthetic forget targets 702");
        check(filter.pop_synthetic_forget(dfbuf, sizeof(dfbuf)) == 0, "no extra forget left");
    }

    // 9) Android fuse-bpf FUSE_POSTFILTER (0x20000) opcode masking:
    //    do_lookup_postfilter sends <name>\0 + fuse_entry_out(128) + fuse_entry_bpf_out(32)
    {
        constexpr uint32_t kFusePostfilter = 0x20000u;
        constexpr size_t kBpfOutBytes = 32u;
        auto make_bpf_lookup_req = [&](uint64_t unique, uint64_t parent, uint32_t uid, const char* name) {
            const size_t nlen = strlen(name) + 1;
            std::vector<uint8_t> req(sizeof(fuse_in_header) + nlen + sizeof(fuse_entry_out) + kBpfOutBytes, 0);
            auto* h = reinterpret_cast<fuse_in_header*>(req.data());
            h->len = static_cast<uint32_t>(req.size());
            h->opcode = FUSE_LOOKUP | kFusePostfilter;
            h->unique = unique;
            h->nodeid = parent;
            h->uid = uid;
            memcpy(req.data() + sizeof(fuse_in_header), name, nlen);
            return req;
        };
        auto make_bpf_lookup_reply = [&](uint64_t unique, uint64_t nodeid, uint8_t marker) {
            std::vector<uint8_t> rep(sizeof(fuse_out_header) + sizeof(fuse_entry_out) + kBpfOutBytes, 0);
            auto* oh = reinterpret_cast<fuse_out_header*>(rep.data());
            oh->len = static_cast<uint32_t>(rep.size());
            oh->error = 0;
            oh->unique = unique;
            auto* e = reinterpret_cast<fuse_entry_out*>(rep.data() + sizeof(fuse_out_header));
            e->nodeid = nodeid;
            e->entry_valid = 60;
            e->entry_valid_nsec = 123;
            e->attr_valid = 60;
            e->attr_valid_nsec = 456;
            memset(rep.data() + sizeof(fuse_out_header) + sizeof(fuse_entry_out), marker, kBpfOutBytes);
            return rep;
        };
        auto append_dirent = [](std::vector<uint8_t>& buf, uint64_t ino, const char* name) {
            const uint32_t namelen = static_cast<uint32_t>(strlen(name));
            const size_t rec = FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET + namelen);
            const size_t start = buf.size();
            buf.resize(start + rec, 0);
            auto* de = reinterpret_cast<fuse_dirent*>(buf.data() + start);
            de->ino = ino;
            de->off = 1;
            de->namelen = namelen;
            de->type = 4;
            memcpy(buf.data() + start + FUSE_NAME_OFFSET, name, namelen);
        };

        // Learn 0(1000) -> Android(1001) -> data(1002) and obb(1003) via FUSE_LOOKUP | FUSE_POSTFILTER
        auto r0 = make_bpf_lookup_req(200, FUSE_ROOT_ID, 10060, "0");
        check(!filter.on_request(r0.data(), r0.size()).synth_error, "bpf lookup 0");
        auto p0 = make_bpf_lookup_reply(200, 1000, 0xA0);
        check(!filter.on_reply(p0.data(), p0.size(), rewritten), "bpf reply 0 untouched");

        auto r1 = make_bpf_lookup_req(201, 1000, 10060, "Android");
        check(!filter.on_request(r1.data(), r1.size()).synth_error, "bpf lookup Android");
        auto p1 = make_bpf_lookup_reply(201, 1001, 0xA1);
        check(!filter.on_reply(p1.data(), p1.size(), rewritten), "bpf reply Android untouched");

        auto rd = make_bpf_lookup_req(202, 1001, 10060, "data");
        check(!filter.on_request(rd.data(), rd.size()).synth_error, "bpf lookup data");
        auto pd = make_bpf_lookup_reply(202, 1002, 0xA2);
        check(filter.on_reply(pd.data(), pd.size(), rewritten), "bpf reply data detaches fuse-bpf");
        {
            constexpr size_t kBaseLen = sizeof(fuse_out_header) + sizeof(fuse_entry_out);
            check(rewritten.size() == kBaseLen + sizeof(FuseEntryBpfOut), "bpf data reply size");
            const auto* oh = reinterpret_cast<const fuse_out_header*>(rewritten.data());
            check(oh->len == rewritten.size(), "bpf data out_hdr len");
            FuseEntryBpfOut bo{};
            memcpy(&bo, rewritten.data() + kBaseLen, sizeof(bo));
            check(bo.backing_action == kFuseActionRemove && bo.backing_fd == 0 &&
                  bo.bpf_action == kFuseActionRemove && bo.bpf_fd == 0,
                  "bpf data reply sets FUSE_ACTION_REMOVE");
        }

        // Also verify postfilter reply with only 128B fuse_entry_out appends 32B FUSE_ACTION_REMOVE
        auto rd2 = make_bpf_lookup_req(206, 1001, 10060, "data");
        check(!filter.on_request(rd2.data(), rd2.size()).synth_error, "bpf lookup data short reply");
        auto pd2 = make_lookup_reply(206, 1002);
        check(filter.on_reply(pd2.data(), pd2.size(), rewritten), "bpf short data reply appends remove");
        {
            constexpr size_t kBaseLen = sizeof(fuse_out_header) + sizeof(fuse_entry_out);
            check(rewritten.size() == kBaseLen + sizeof(FuseEntryBpfOut), "bpf short data reply size");
            const auto* oh = reinterpret_cast<const fuse_out_header*>(rewritten.data());
            check(oh->len == rewritten.size(), "bpf short data out_hdr len");
            FuseEntryBpfOut bo{};
            memcpy(&bo, rewritten.data() + kBaseLen, sizeof(bo));
            check(bo.backing_action == kFuseActionRemove && bo.backing_fd == 0 &&
                  bo.bpf_action == kFuseActionRemove && bo.bpf_fd == 0,
                  "bpf short data reply sets FUSE_ACTION_REMOVE");
        }

        auto ro = make_bpf_lookup_req(203, 1001, 10060, "obb");
        check(!filter.on_request(ro.data(), ro.size()).synth_error, "bpf lookup obb");
        auto po = make_bpf_lookup_reply(203, 1003, 0xA3);
        check(filter.on_reply(po.data(), po.size(), rewritten), "bpf reply obb detaches fuse-bpf");
        {
            constexpr size_t kBaseLen = sizeof(fuse_out_header) + sizeof(fuse_entry_out);
            check(rewritten.size() == kBaseLen + sizeof(FuseEntryBpfOut), "bpf obb reply size");
            const auto* oh = reinterpret_cast<const fuse_out_header*>(rewritten.data());
            check(oh->len == rewritten.size(), "bpf obb out_hdr len");
            FuseEntryBpfOut bo{};
            memcpy(&bo, rewritten.data() + kBaseLen, sizeof(bo));
            check(bo.backing_action == kFuseActionRemove && bo.backing_fd == 0 &&
                  bo.bpf_action == kFuseActionRemove && bo.bpf_fd == 0,
                  "bpf obb reply sets FUSE_ACTION_REMOVE");
        }

        // Plain FUSE_LOOKUP (without 0x20000) for "data" with trailing 32B fuse_entry_bpf_out strips tail
        auto rplain = make_lookup_req(207, 1001, 10060, "data");
        check(!filter.on_request(rplain.data(), rplain.size()).synth_error, "plain lookup data");
        auto pplain = make_bpf_lookup_reply(207, 1002, 0xC3);
        check(filter.on_reply(pplain.data(), pplain.size(), rewritten), "plain data reply strips bpf_out");
        {
            constexpr size_t kBaseLen = sizeof(fuse_out_header) + sizeof(fuse_entry_out);
            check(rewritten.size() == kBaseLen, "plain data stripped size == 144");
            const auto* oh = reinterpret_cast<const fuse_out_header*>(rewritten.data());
            check(oh->len == kBaseLen, "plain data stripped out_hdr len == 144");
        }

        // Unscoped lookup on data/com.hidden.app zeroes timeouts while preserving fuse_entry_bpf_out verbatim
        auto ru = make_bpf_lookup_req(204, 1002, 10060, "com.hidden.app");
        check(!filter.on_request(ru.data(), ru.size()).synth_error, "bpf unscoped data lookup allowed");
        auto pu = make_bpf_lookup_reply(204, 1004, 0x5B);
        check(filter.on_reply(pu.data(), pu.size(), rewritten), "bpf pkg_dir disables dcache");
        check(rewritten.size() == pu.size(), "bpf reply size preserved");
        const auto* be = reinterpret_cast<const fuse_entry_out*>(rewritten.data() + sizeof(fuse_out_header));
        check(be->entry_valid == 0 && be->entry_valid_nsec == 0 && be->attr_valid == 0 && be->attr_valid_nsec == 0,
              "bpf pkg_dir zeroed timeouts");
        const uint8_t* tail = rewritten.data() + sizeof(fuse_out_header) + sizeof(fuse_entry_out);
        for (size_t i = 0; i < kBpfOutBytes; ++i) {
            check(tail[i] == 0x5B, "bpf trailing fuse_entry_bpf_out preserved");
        }

        // Scoped lookup on data/COM.HIDDEN.APP -> ENOENT
        auto rs = make_bpf_lookup_req(205, 1002, 10050, "COM.HIDDEN.APP");
        auto ds = filter.on_request(rs.data(), rs.size());
        check(ds.synth_error && ds.error_code == ENOENT, "bpf scoped lookup -> ENOENT");

        // Scoped FUSE_MKDIR on data/com.hidden.app and obb/com.hidden.app -> EACCES
        for (uint64_t bnid : {uint64_t(1002), uint64_t(1003)}) {
            const char* hname = "com.hidden.app";
            std::vector<uint8_t> mk(sizeof(fuse_in_header) + sizeof(fuse_mkdir_in) + strlen(hname) + 1, 0);
            auto* mh = reinterpret_cast<fuse_in_header*>(mk.data());
            mh->len = static_cast<uint32_t>(mk.size());
            mh->opcode = FUSE_MKDIR;
            mh->unique = 210 + bnid;
            mh->nodeid = bnid;
            mh->uid = 10050;
            memcpy(mk.data() + sizeof(fuse_in_header) + sizeof(fuse_mkdir_in), hname, strlen(hname) + 1);
            auto mdec = filter.on_request(mk.data(), mk.size());
            check(mdec.synth_error && mdec.error_code == EACCES, "bpf bucket mkdir hidden -> EACCES");
        }

        // FUSE_READDIR | FUSE_POSTFILTER on data (1002) strips hidden entries
        fuse_in_header rdr{};
        rdr.len = sizeof(rdr);
        rdr.opcode = FUSE_READDIR | kFusePostfilter;
        rdr.unique = 220;
        rdr.nodeid = 1002;
        rdr.uid = 10050;
        check(!filter.on_request(&rdr, sizeof(rdr)).synth_error, "bpf readdir tracked");
        std::vector<uint8_t> rrep(sizeof(fuse_out_header), 0);
        append_dirent(rrep, 1002, ".");
        append_dirent(rrep, 1001, "..");
        append_dirent(rrep, 1010, "com.visible.app");
        append_dirent(rrep, 1011, "com.hidden.app");
        auto* roh = reinterpret_cast<fuse_out_header*>(rrep.data());
        roh->len = static_cast<uint32_t>(rrep.size());
        roh->error = 0;
        roh->unique = 220;
        check(filter.on_reply(rrep.data(), rrep.size(), rewritten), "bpf readdir filtered");
        std::vector<std::string> rnames;
        size_t rpos = sizeof(fuse_out_header);
        while (rpos < rewritten.size()) {
            const auto* de = reinterpret_cast<const fuse_dirent*>(rewritten.data() + rpos);
            rnames.emplace_back(reinterpret_cast<const char*>(rewritten.data() + rpos + FUSE_NAME_OFFSET), de->namelen);
            rpos += FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET + de->namelen);
        }
        check(rnames.size() == 3 && rnames[0] == "." && rnames[1] == ".." && rnames[2] == "com.visible.app",
              "bpf readdir stripped hidden package");

        // 9b) Tosya v12+ active (kShmFlagTosyaDirGuards): keep fuse-bpf attached on Android/data and Android/obb
        //     while Android/media hiding remains active.
        write_shm_flags(rw, kShmFlagTosyaDirGuards);
        check(reader.tosya_dir_guards(), "shm tosya_dir_guards flag visible");
        auto rd_tosya = make_bpf_lookup_req(230, 1001, 10060, "data");
        check(!filter.on_request(rd_tosya.data(), rd_tosya.size()).synth_error, "tosya lookup data");
        auto pd_tosya = make_bpf_lookup_reply(230, 1002, 0xD1);
        check(!filter.on_reply(pd_tosya.data(), pd_tosya.size(), rewritten), "tosya keeps fuse-bpf on Android/data");
        auto ro_tosya = make_bpf_lookup_req(231, 1001, 10060, "obb");
        check(!filter.on_request(ro_tosya.data(), ro_tosya.size()).synth_error, "tosya lookup obb");
        auto po_tosya = make_bpf_lookup_reply(231, 1003, 0xD2);
        check(!filter.on_reply(po_tosya.data(), po_tosya.size(), rewritten), "tosya keeps fuse-bpf on Android/obb");
        auto rm_tosya = make_lookup_req(232, 300, 10050, "com.hidden.app");
        auto dm_tosya = filter.on_request(rm_tosya.data(), rm_tosya.size());
        check(dm_tosya.synth_error && dm_tosya.error_code == ENOENT, "tosya keeps Android/media hiding active");

        // Clear flag for subsequent tests; verify rules write preserves flags when set.
        write_rules_to_shm(rw, {CallerRules{10050, {"com.hidden.app", "com.secret.tool"}}});
        check(reader.tosya_dir_guards(), "write_rules_to_shm preserves flags");
        write_shm_flags(rw, 0u);
        check(!reader.tosya_dir_guards(), "shm tosya_dir_guards flag cleared");
    }

    // 10) Hot-reload shared memory removing com.hidden.app -> 10050 immediately allowed!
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

static void test_tosya_genl_version_parsing() {
    auto build_reply = [](uint32_t family_version) -> std::vector<uint8_t> {
        const char fam[] = "tosya";
        const size_t attr_name_len = NLA_HDRLEN + sizeof(fam);
        const size_t attr_name_aligned = NLA_ALIGN(attr_name_len);
        const size_t attr_ver_len = NLA_HDRLEN + sizeof(uint32_t);
        const size_t attr_ver_aligned = NLA_ALIGN(attr_ver_len);
        const size_t total = NLMSG_HDRLEN + GENL_HDRLEN + attr_name_aligned + attr_ver_aligned;
        std::vector<uint8_t> buf(total, 0);
        nlmsghdr nl{};
        nl.nlmsg_len = static_cast<uint32_t>(total);
        nl.nlmsg_type = GENL_ID_CTRL;
        memcpy(buf.data(), &nl, sizeof(nl));
        genlmsghdr genl{};
        genl.cmd = CTRL_CMD_NEWFAMILY;
        genl.version = 1;
        memcpy(buf.data() + NLMSG_HDRLEN, &genl, sizeof(genl));
        nlattr an{};
        an.nla_len = static_cast<uint16_t>(attr_name_len);
        an.nla_type = CTRL_ATTR_FAMILY_NAME;
        memcpy(buf.data() + NLMSG_HDRLEN + GENL_HDRLEN, &an, sizeof(an));
        memcpy(buf.data() + NLMSG_HDRLEN + GENL_HDRLEN + NLA_HDRLEN, fam, sizeof(fam));
        const size_t ver_off = NLMSG_HDRLEN + GENL_HDRLEN + attr_name_aligned;
        nlattr av{};
        av.nla_len = static_cast<uint16_t>(attr_ver_len);
        av.nla_type = CTRL_ATTR_VERSION;
        memcpy(buf.data() + ver_off, &av, sizeof(av));
        memcpy(buf.data() + ver_off + NLA_HDRLEN, &family_version, sizeof(family_version));
        return buf;
    };

    auto v11 = build_reply(11u);
    hma_uid::TosyaStatus s11{hma_uid::TosyaProbe::present, hma_uid::parse_genl_family_version(v11.data(), v11.size())};
    check(s11.version == 11u && !s11.has_dir_guards(), "tosya v11 has_dir_guards == false");

    auto v12 = build_reply(12u);
    hma_uid::TosyaStatus s12{hma_uid::TosyaProbe::present, hma_uid::parse_genl_family_version(v12.data(), v12.size())};
    check(s12.version == 12u && s12.has_dir_guards(), "tosya v12 has_dir_guards == true");

    check(hma_uid::parse_genl_family_version(nullptr, 0) == 0u, "tosya null buffer safe");
    check(hma_uid::parse_genl_family_version(v12.data(), NLMSG_HDRLEN) == 0u, "tosya truncated buffer safe");
    puts("PASS test_tosya_genl_version_parsing");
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
    test_tosya_genl_version_parsing();
    test_merge_with_budget_parity();

    close(hold[1]);
    int st1 = 0, st2 = 0;
    check(waitpid(victim_hidden, &st1, 0) == victim_hidden && WIFEXITED(st1) && WEXITSTATUS(st1) == 0, "victim_hidden exit");
    check(waitpid(victim_visible, &st2, 0) == victim_visible && WIFEXITED(st2) && WEXITSTATUS(st2) == 0, "victim_visible exit");
    puts("ALL GAP FIX HOST TESTS PASSED!");
    return 0;
}
