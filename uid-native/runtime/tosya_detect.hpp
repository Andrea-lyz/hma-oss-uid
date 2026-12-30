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

// Read-only Generic Netlink CTRL_CMD_GETFAMILY query for the "tosya" family.
// Tosya hides from /sys/module and /proc/modules (kobject_del + list_del), so
// probing its registered genl family is the reliable kernel-presence check.
inline TosyaProbe probe_tosya_netlink() noexcept {
    int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (fd < 0) {
        return (errno == EACCES || errno == EPERM) ? TosyaProbe::denied : TosyaProbe::absent;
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
        return (err == EACCES || err == EPERM) ? TosyaProbe::denied : TosyaProbe::absent;
    }

    alignas(4) uint8_t buf[1024]{};
    ssize_t n;
    do {
        n = recv(fd, buf, sizeof(buf), 0);
    } while (n < 0 && errno == EINTR);
    close(fd);

    if (n < static_cast<ssize_t>(NLMSG_HDRLEN + GENL_HDRLEN)) {
        return TosyaProbe::absent;
    }
    const auto* nl = reinterpret_cast<const nlmsghdr*>(buf);
    if (nl->nlmsg_type == NLMSG_ERROR || nl->nlmsg_type != GENL_ID_CTRL) {
        return TosyaProbe::absent;
    }
    const auto* genl = reinterpret_cast<const genlmsghdr*>(buf + NLMSG_HDRLEN);
    return genl->cmd == CTRL_CMD_NEWFAMILY ? TosyaProbe::present : TosyaProbe::absent;
}

} // namespace hma_uid
