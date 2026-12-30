#ifndef QLINQ_FD_CLOEXEC_H
#define QLINQ_FD_CLOEXEC_H
#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
static inline int qlinq_fd_cloexec(int fd) {
  int flags = fcntl(fd, F_GETFD);
  return flags < 0 ? -1 : fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
}
static inline int qlinq_socket_cloexec(int family, int type, int protocol) {
  int fd;
#ifdef SOCK_CLOEXEC
  fd = socket(family, type | SOCK_CLOEXEC, protocol);
  if (fd >= 0 || (errno != EINVAL && errno != EPROTONOSUPPORT))
    return fd;
#endif
  fd = socket(family, type, protocol);
  if (fd >= 0 && qlinq_fd_cloexec(fd)) {
    int error = errno;
    close(fd);
    errno = error;
    return -1;
  }
  return fd;
}
static inline int qlinq_pipe_cloexec(int fds[2]) {
#if defined(__linux__) && defined(_GNU_SOURCE)
  if (pipe2(fds, O_CLOEXEC) == 0)
    return 0;
  if (errno != ENOSYS && errno != EINVAL)
    return -1;
#endif
  if (pipe(fds))
    return -1;
  if (qlinq_fd_cloexec(fds[0]) || qlinq_fd_cloexec(fds[1])) {
    int error = errno;
    close(fds[0]);
    close(fds[1]);
    fds[0] = fds[1] = -1;
    errno = error;
    return -1;
  }
  return 0;
}
#else
#define qlinq_socket_cloexec socket
#define qlinq_pipe_cloexec pipe
#endif
#endif
