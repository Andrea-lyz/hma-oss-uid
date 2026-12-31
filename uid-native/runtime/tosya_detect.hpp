#pragma once
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace hma_uid {

enum class TosyaProbe { absent, present, denied };

struct TosyaStatus {
    TosyaProbe probe = TosyaProbe::absent;
    uint32_t version = 0;

    bool has_dir_guards() const noexcept {
        return probe == TosyaProbe::present && version >= 12u;
    }
};

// Parse CTRL_ATTR_VERSION from a Generic Netlink CTRL_CMD_NEWFAMILY reply.
inline uint32_t parse_genl_family_version(const uint8_t* buf, size_t n) noexcept {
    if (!buf || n < NLMSG_HDRLEN + GENL_HDRLEN) return 0u;
    nlmsghdr nl{};
    memcpy(&nl, buf, sizeof(nl));
    if (nl.nlmsg_type != GENL_ID_CTRL || nl.nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN) return 0u;
    genlmsghdr genl{};
    memcpy(&genl, buf + NLMSG_HDRLEN, sizeof(genl));
    if (genl.cmd != CTRL_CMD_NEWFAMILY) return 0u;

    const size_t msg_end = nl.nlmsg_len < n ? static_cast<size_t>(nl.nlmsg_len) : n;
    size_t off = NLMSG_HDRLEN + GENL_HDRLEN;
    while (off + NLA_HDRLEN <= msg_end) {
        nlattr attr{};
        memcpy(&attr, buf + off, sizeof(attr));
        if (attr.nla_len < NLA_HDRLEN || static_cast<size_t>(attr.nla_len) > msg_end - off) break;
        const uint16_t type = static_cast<uint16_t>(attr.nla_type & NLA_TYPE_MASK);
        if (type == CTRL_ATTR_VERSION && attr.nla_len >= NLA_HDRLEN + sizeof(uint32_t)) {
            uint32_t version = 0;
            memcpy(&version, buf + off + NLA_HDRLEN, sizeof(version));
            return version;
        }
        const size_t step = NLA_ALIGN(attr.nla_len);
        if (step == 0 || step > msg_end - off) break;
        off += step;
    }
    return 0u;
}

// Read-only Generic Netlink CTRL_CMD_GETFAMILY query for the "tosya" family.
// Tosya hides from /sys/module and /proc/modules (kobject_del + list_del), so
// probing its registered genl family is the reliable kernel-presence check.
inline TosyaStatus probe_tosya_netlink_status() noexcept {
    TosyaStatus status{};
    int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (fd < 0) {
        status.probe = (errno == EACCES || errno == EPERM) ? TosyaProbe::denied : TosyaProbe::absent;
        return status;
    }

    timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 100000; // 100ms
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct alignas(4) Req {
        nlmsghdr nl;
        genlmsghdr genl;
        nlattr attr;
        char name[8]; // "tosya\0" padded to 4-byte alignment
    } req{};

    constexpr char kFamily[] = "tosya";
    req.nl.nlmsg_len = sizeof(req);
    req.nl.nlmsg_type = GENL_ID_CTRL;
    req.nl.nlmsg_flags = NLM_F_REQUEST;
    req.nl.nlmsg_seq = 1;
    req.nl.nlmsg_pid = 0;
    req.genl.cmd = CTRL_CMD_GETFAMILY;
    req.genl.version = 1;
    req.attr.nla_len = static_cast<uint16_t>(NLA_HDRLEN + sizeof(kFamily));
    req.attr.nla_type = CTRL_ATTR_FAMILY_NAME;
    memcpy(req.name, kFamily, sizeof(kFamily));

    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    kernel.nl_pid = 0;
    kernel.nl_groups = 0;

    ssize_t sent;
    do {
        sent = sendto(fd, &req, sizeof(req), 0, reinterpret_cast<const sockaddr*>(&kernel), sizeof(kernel));
    } while (sent < 0 && errno == EINTR);
    if (sent != static_cast<ssize_t>(sizeof(req))) {
        const int err = errno;
        close(fd);
        status.probe = (err == EACCES || err == EPERM) ? TosyaProbe::denied : TosyaProbe::absent;
        return status;
    }

    alignas(4) uint8_t buf[1024]{};
    ssize_t n;
    do {
        n = recv(fd, buf, sizeof(buf), 0);
    } while (n < 0 && errno == EINTR);
    close(fd);

    if (n < static_cast<ssize_t>(NLMSG_HDRLEN + GENL_HDRLEN)) {
        return status;
    }
    const auto* nl = reinterpret_cast<const nlmsghdr*>(buf);
    if (nl->nlmsg_type == NLMSG_ERROR || nl->nlmsg_type != GENL_ID_CTRL) {
        return status;
    }
    const auto* genl = reinterpret_cast<const genlmsghdr*>(buf + NLMSG_HDRLEN);
    if (genl->cmd == CTRL_CMD_NEWFAMILY) {
        status.probe = TosyaProbe::present;
        status.version = parse_genl_family_version(buf, static_cast<size_t>(n));
    }
    return status;
}

inline TosyaProbe probe_tosya_netlink() noexcept {
    return probe_tosya_netlink_status().probe;
}

} // namespace hma_uid
