#pragma once
#include "uid_rule.hpp"
#include <poll.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <unistd.h>
#include <cstring>

// Protocol/notification strategy adapted from longze777/UID- 32b9924,
// Apache-2.0. Target membership remains the caller's own HMA snapshot.
namespace hma_uid::notification {
constexpr uint32_t kVersionUidBroker = 3u;
constexpr uint32_t kVersionTosyaProbe = 0x54535941u; // "TSYA"
constexpr uint32_t kVersionMediaShm = 0x4D454431u;   // "MED1"

struct Hello { uint32_t version=kVersionUidBroker, pid=0, tid=0, uid=0, hiddenCount=0; };
inline bool transfer(int socket, void* data, size_t size, bool sending) {
    auto* bytes=static_cast<char*>(data);
    while(size) {
        pollfd descriptor{socket,static_cast<short>(sending?POLLOUT:POLLIN),0};
        int ready;do{ready=poll(&descriptor,1,3000);}while(ready<0&&errno==EINTR);
        if(ready<=0)return false;
        const ssize_t n=sending?send(socket,bytes,size,MSG_NOSIGNAL):recv(socket,bytes,size,0);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)return false;
        bytes+=n;size-=size_t(n);
    }
    return true;
}
inline bool prepare(int socket,uint32_t uid,const std::vector<uint32_t>& hidden={}) {
    Hello hello{kVersionUidBroker,uint32_t(getpid()),uint32_t(gettid()),uid,uint32_t(hidden.size())};char ready=0;
    return transfer(socket,&hello,sizeof(hello),true)&&
        (hidden.empty()||transfer(socket,const_cast<uint32_t*>(hidden.data()),hidden.size()*sizeof(uint32_t),true))&&
        transfer(socket,&ready,1,false)&&ready=='R';
}
inline bool query_tosya_via_companion(int socket) {
    Hello hello{kVersionTosyaProbe,uint32_t(getpid()),uint32_t(gettid()),0,0};
    char answer=0;
    return transfer(socket,&hello,sizeof(hello),true)&&
        transfer(socket,&answer,1,false)&&answer=='Y';
}
enum class Delivery { failed, sent, acknowledged };
inline Delivery send_listener(int socket,int fd) {
    char byte='F';alignas(cmsghdr) char control[CMSG_SPACE(sizeof(fd))]{};
    iovec payload{&byte,1};msghdr message{};
    message.msg_iov=&payload;message.msg_iovlen=1;message.msg_control=control;message.msg_controllen=sizeof(control);
    auto* header=CMSG_FIRSTHDR(&message);header->cmsg_level=SOL_SOCKET;header->cmsg_type=SCM_RIGHTS;
    header->cmsg_len=CMSG_LEN(sizeof(fd));memcpy(CMSG_DATA(header),&fd,sizeof(fd));
    ssize_t result;do{result=sendmsg(socket,&message,MSG_NOSIGNAL);}while(result<0&&errno==EINTR);
    if(result!=1)return Delivery::failed;
    char attached=0;
    return transfer(socket,&attached,1,false)&&attached=='A' ? Delivery::acknowledged : Delivery::sent;
}
inline std::vector<sock_filter> rule(const std::vector<uint32_t>& hidden) {
#if defined(__aarch64__)
    constexpr uint32_t arch=AUDIT_ARCH_AARCH64;
#elif defined(__x86_64__)
    constexpr uint32_t arch=AUDIT_ARCH_X86_64; // host behavioural tests only
#else
#error Unsupported notification ABI
#endif
    (void)hidden; // Membership is checked in the root companion, not globally denied.
    std::vector<sock_filter> code={
        /* 0  */ BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(seccomp_data,arch)),
        /* 1  */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,arch,1,0),
        /* 2  */ BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        /* 3  */ BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(seccomp_data,nr)),
        /* 4  */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,__NR_clone,6,0),
        /* 5  */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,__NR_clone3,5,0),
        /* 6  */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,__NR_seccomp,4,0),
        /* 7  */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,__NR_prctl,0,4),
        /* 8  */ BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(seccomp_data,args[0])),
        /* 9  */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,PR_SET_SECCOMP,1,0),
        /* 10 */ BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        /* 11 */ BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF),
        // A still holds nr when jumping from index 7 -> 12.
        /* 12 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,__NR_ioctl,0,7),
        /* 13 */ BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(seccomp_data,args[1])),
        /* 14 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SECCOMP_IOCTL_NOTIF_RECV,4,0),
        /* 15 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SECCOMP_IOCTL_NOTIF_SEND,3,0),
        /* 16 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SECCOMP_IOCTL_NOTIF_ID_VALID,2,0),
        /* 17 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SECCOMP_IOCTL_NOTIF_ADDFD,1,0),
        /* 18 */ BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        /* 19 */ BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF),
        // A still holds nr when jumping from index 12 -> 20.
        // Intercept getpriority/setpriority (PRIO_USER) and ioprio_set (IOPRIO_WHO_USER).
        /* 20 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,__NR_getpriority,2,0),
        /* 21 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,__NR_setpriority,1,0),
        /* 22 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,__NR_ioprio_set,2,5),
        /* 23 */ BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(seccomp_data,args[0])),
        /* 24 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,PRIO_USER,2,3),
        /* 25 */ BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(seccomp_data,args[0])),
        /* 26 */ BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,hma_uid::kIoprioWhoUser,0,1),
        /* 27 */ BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF),
        /* 28 */ BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
    };
    return code;
}
inline int install(const std::vector<sock_filter>& code) {
    sock_fprog program{static_cast<unsigned short>(code.size()),const_cast<sock_filter*>(code.data())};
    return syscall(__NR_seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_NEW_LISTENER,&program);
}
void companion(int client);
}
