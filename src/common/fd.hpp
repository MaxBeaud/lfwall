#pragma once

// Descripteur de fichier possédé (RAII), et verrou exclusif sur fichier.

#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

#include <utility>

namespace fw {

class Fd {
public:
    explicit Fd(int fd = -1) noexcept : fd_(fd) {}
    Fd(Fd&& o) noexcept : fd_(std::exchange(o.fd_, -1)) {}
    Fd& operator=(Fd&& o) noexcept {
        if (this != &o) {
            reset();
            fd_ = std::exchange(o.fd_, -1);
        }
        return *this;
    }
    Fd(const Fd&) = delete("un descripteur a un propriétaire unique");
    Fd& operator=(const Fd&) = delete("un descripteur a un propriétaire unique");
    ~Fd() { reset(); }

    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] explicit operator bool() const noexcept { return fd_ >= 0; }

private:
    void reset() noexcept {
        if (fd_ >= 0)
            ::close(fd_);
        fd_ = -1;
    }
    int fd_;
};

} // namespace fw
